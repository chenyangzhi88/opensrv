use crate::packet_writer::PacketWriter;
use crate::{NetworkSettings, NetworkSettingsSnapshot};
use std::io::{self, Write};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::io::AsyncWrite;

#[tokio::test]
async fn emitted_packet_owner_exposes_next_sequence_after_actual_wrapping_continuations() {
    let payload = vec![7; crate::U24_MAX];
    let mut output = Vec::new();
    let mut writer = PacketWriter::new(&mut output);
    writer.set_seq(255);
    writer.write_all(&payload).unwrap();
    writer.end_packet().await.unwrap();
    writer.flush_all().await.unwrap();
    assert_eq!(writer.sequence(), 1); // full 255 plus mandatory empty 0
    drop(writer);
    let mut reader = crate::packet_reader::PacketReader::new(output.as_slice());
    let (last, actual) = reader.next_async_in_exchange(255).await.unwrap().unwrap();
    assert_eq!(last, 0);
    assert_eq!(actual.as_ref(), payload.as_slice());
    assert!(reader.next_async().await.unwrap().is_none());
    let mut output = Vec::new();
    let mut writer = PacketWriter::new(&mut output);
    writer.enable_compression();
    writer.set_compressed_sequence(255);
    writer.write_all(b"z").unwrap();
    writer.end_packet().await.unwrap();
    writer.flush_all().await.unwrap();
    assert_eq!(writer.compressed_sequence(), 0);
    drop(writer);
    assert_eq!(output[3], 255);
}

#[test]
fn ready_packets_reuse_capacity_and_need_no_timer_or_live_settings() {
    use futures::FutureExt;

    let ledger = Arc::new(Mutex::new((0, 8192, 0, false)));
    let reads = Arc::new(AtomicUsize::new(0));
    let mut output = Vec::new();
    let mut writer = PacketWriter::new(&mut output);
    writer.set_allocation_admission(Some(packet_capacity_admission(&ledger)));
    writer.set_network_settings(Some({
        let reads = reads.clone();
        Arc::new(move || {
            assert_eq!(reads.fetch_add(1, Ordering::Relaxed), 0);
            Ok(NetworkSettingsSnapshot {
                buffer_length: 1024,
                read_timeout: Duration::from_secs(1),
                write_timeout: Duration::from_secs(1),
                retry_count: 1,
            })
        })
    }));
    writer.set_seq(254);
    writer.end_packet().now_or_never().unwrap().unwrap();
    writer.write_all(b"first").unwrap();
    ledger.lock().unwrap().3 = true;
    writer.end_packet().now_or_never().unwrap().unwrap();
    assert_eq!(ledger.lock().unwrap().0, 1024);

    writer.write_all(b"second").unwrap();
    writer.end_packet().now_or_never().unwrap().unwrap();
    writer.flush_all().now_or_never().unwrap().unwrap();
    assert_eq!(writer.sequence(), 0);
    assert_eq!(reads.load(Ordering::Relaxed), 1);
    drop(writer);
    assert_eq!(ledger.lock().unwrap().0, 0);
    assert_eq!(output.as_slice(), b"\x05\0\0\xfefirst\x06\0\0\xffsecond");
}

#[tokio::test]
async fn pending_io_reads_current_network_settings_and_propagates_owner_close() {
    let closed = Arc::new(AtomicBool::new(false));
    let mut writer = PacketWriter::new(InterruptWriter {
        interrupts: 0,
        interrupt_after_bytes: 0,
        bytes: Arc::new(Mutex::new(Vec::new())),
        pending: true,
    });
    writer.set_network_settings(Some({
        let closed = closed.clone();
        Arc::new(move || {
            if closed.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "closed owner"));
            }
            Ok(NetworkSettingsSnapshot {
                buffer_length: 1024,
                read_timeout: Duration::from_secs(1),
                write_timeout: Duration::from_secs(1),
                retry_count: 1,
            })
        })
    }));
    writer.write_all(b"first").unwrap();
    closed.store(true, Ordering::Relaxed);
    assert_eq!(
        writer.end_packet().await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert_eq!(
        writer.flush_all().await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
}

struct InterruptWriter {
    interrupts: usize,
    interrupt_after_bytes: usize,
    bytes: Arc<Mutex<Vec<u8>>>,
    pending: bool,
}
impl AsyncWrite for InterruptWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.pending {
            return std::task::Poll::Pending;
        }
        let written = self.bytes.lock().unwrap().len();
        if self.interrupts != 0 && written >= self.interrupt_after_bytes {
            self.interrupts -= 1;
            return std::task::Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        let size = bytes.len().min(2);
        self.bytes.lock().unwrap().extend_from_slice(&bytes[..size]);
        std::task::Poll::Ready(Ok(size))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.pending {
            return std::task::Poll::Pending;
        }
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn actual_write_retries_only_interrupted_and_preserves_partial_packet_prefixes() {
    let settings: NetworkSettings = Arc::new(|| {
        Ok(NetworkSettingsSnapshot {
            buffer_length: 1024,
            read_timeout: Duration::from_millis(2),
            write_timeout: Duration::from_millis(2),
            retry_count: 1,
        })
    });
    for (interrupts, interrupt_after_bytes, expected) in [
        (1, 0, None),
        (2, 0, Some(io::ErrorKind::Interrupted)),
        // Inject after two actual header bytes, not only before the first write.
        (1, 2, None),
        // Inject after the header and two actual payload bytes as well.
        (1, 6, None),
    ] {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let mut writer = PacketWriter::new(InterruptWriter {
            interrupts,
            interrupt_after_bytes,
            bytes: bytes.clone(),
            pending: false,
        });
        writer.set_network_settings(Some(settings.clone()));
        writer.set_seq(7);
        writer.write_all(b"abc").unwrap();
        match expected {
            None => {
                writer.end_packet().await.unwrap();
                assert_eq!(
                    bytes.lock().unwrap().as_slice(),
                    b"\x03\0\0\x07abc",
                    "actual packet must contain its complete header, sequence and payload exactly once after {interrupts} interrupt(s) at prefix {interrupt_after_bytes}"
                );
            }
            Some(kind) => {
                assert_eq!(writer.end_packet().await.unwrap_err().kind(), kind);
                assert!(bytes.lock().unwrap().is_empty());
            }
        }
    }
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let mut writer = PacketWriter::new(InterruptWriter {
        interrupts: 0,
        interrupt_after_bytes: 0,
        bytes: bytes.clone(),
        pending: true,
    });
    writer.set_network_settings(Some(settings));
    writer.write_all(b"abc").unwrap();
    for error in [
        writer.end_packet().await.unwrap_err(),
        writer.flush_all().await.unwrap_err(),
    ] {
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "MySQL NET write timeout");
    }
    assert!(bytes.lock().unwrap().is_empty());
}

struct PacketCapacityLease {
    ledger: Arc<Mutex<(usize, usize, usize, bool)>>,
    bytes: usize,
}

impl Drop for PacketCapacityLease {
    fn drop(&mut self) {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.0 = ledger.0.checked_sub(self.bytes).unwrap();
    }
}

fn packet_capacity_admission(
    ledger: &Arc<Mutex<(usize, usize, usize, bool)>>,
) -> crate::CommandAllocationAdmission {
    let ledger = Arc::clone(ledger);
    Arc::new(move |bytes| {
        let mut state = ledger.lock().unwrap();
        if state.3
            || state
                .0
                .checked_add(bytes)
                .is_none_or(|total| total > state.1)
        {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "actual packet capacity refusal",
            ));
        }
        state.0 += bytes;
        state.2 = state.2.max(state.0);
        drop(state);
        Ok(Arc::new(PacketCapacityLease {
            ledger: Arc::clone(&ledger),
            bytes,
        }) as crate::CommandAllocation)
    })
}

#[test]
fn same_packet_buffer_keeps_capacity_permit_across_clear_and_failed_replacement() {
    let ledger = Arc::new(Mutex::new((0, 24, 0, false)));
    let mut buffer = crate::packet_writer::PacketBuilder::with_admission(Some(
        packet_capacity_admission(&ledger),
    ));
    buffer.write_all(b"original").unwrap();
    assert_eq!(ledger.lock().unwrap().0, 8);
    let original = buffer.as_slice().as_ptr();
    ledger.lock().unwrap().1 = 23; // old 8 plus selected replacement 16 minus one
    assert_eq!(
        buffer.write(b"!").unwrap_err().kind(),
        io::ErrorKind::OutOfMemory
    );
    assert_eq!(buffer.as_slice(), b"original");
    assert_eq!(buffer.as_slice().as_ptr(), original);
    assert_eq!(
        ledger.lock().unwrap().0,
        8,
        "failure preserves the old grant"
    );
    ledger.lock().unwrap().1 = 24;
    buffer.write_all(b"!").unwrap();
    assert_eq!(buffer.as_slice(), b"original!");
    assert_eq!(ledger.lock().unwrap().0, 16);
    assert_eq!(
        ledger.lock().unwrap().2,
        24,
        "both allocations overlap before replacement"
    );
    buffer.clear();
    assert!(buffer.as_slice().is_empty());
    assert_eq!(
        ledger.lock().unwrap().0,
        16,
        "clear does not release live capacity"
    );
    ledger.lock().unwrap().3 = true;
    buffer.write_all(b"reuse").unwrap();
    assert_eq!(
        buffer.as_slice(),
        b"reuse",
        "no new allocation on capacity reuse"
    );
    assert_eq!(
        buffer.reserve(usize::MAX).unwrap_err().kind(),
        io::ErrorKind::OutOfMemory
    );
    assert_eq!(buffer.as_slice(), b"reuse");
    drop(buffer);
    assert_eq!(ledger.lock().unwrap().0, 0);
}

#[tokio::test]
async fn real_packet_transport_failure_and_cancel_retire_all_inflight_buffer_permits() {
    for compression in [0, 1, 2] {
        let ledger = Arc::new(Mutex::new((0, 1 << 20, 0, false)));
        let state = Arc::new(Mutex::new(Vec::new()));
        let output = InterruptWriter {
            interrupts: 0,
            interrupt_after_bytes: usize::MAX,
            bytes: state,
            pending: true,
        };
        let mut writer = PacketWriter::new(output);
        writer.set_allocation_admission(Some(packet_capacity_admission(&ledger)));
        if compression == 1 {
            writer.enable_compression();
        }
        if compression == 2 {
            writer.enable_zstd_compression(3);
        }
        writer.write_all(&[0xff, 0, b'x']).unwrap();
        let raw_capacity = if compression == 0 { 8 } else { 4 };
        assert_eq!(ledger.lock().unwrap().0, raw_capacity);
        {
            let future = writer.end_packet();
            futures::pin_mut!(future);
            assert!(
                futures::poll!(future.as_mut()).is_pending(),
                "actual I/O is pending"
            );
            let admitted = ledger.lock().unwrap().0;
            if compression == 0 {
                assert_eq!(admitted, raw_capacity, "only the original buffer is live");
            } else {
                assert!(admitted > raw_capacity, "framing and encoded buffers are also admitted");
            }
        }
        assert_eq!(
            ledger.lock().unwrap().0,
            0,
            "cancel retires the actual in-flight bytes"
        );
        writer.write_all(b"next").unwrap();
        assert_eq!(
            ledger.lock().unwrap().0,
            raw_capacity,
            "same writer can own its next independent buffer"
        );
        drop(writer);
        assert_eq!(ledger.lock().unwrap().0, 0);
    }
    let ledger = Arc::new(Mutex::new((0, 64, 0, false)));
    let mut writer = PacketWriter::new(tokio::io::sink());
    writer.set_allocation_admission(Some(packet_capacity_admission(&ledger)));
    writer.enable_compression();
    writer.write_all(b"raw").unwrap();
    ledger.lock().unwrap().3 = true;
    assert_eq!(
        writer.end_packet().await.unwrap_err().kind(),
        io::ErrorKind::OutOfMemory
    );
    assert_eq!(
        ledger.lock().unwrap().0,
        0,
        "framing refusal drops bytes before their grants"
    );
}

#[tokio::test]
async fn large_plain_packet_releases_capacity_and_preserves_continuation_sequence() {
    let payload = vec![7; crate::U24_MAX + 1];
    let ledger = Arc::new(Mutex::new((0, 1 << 27, 0, false)));
    let mut output = Vec::new();
    let mut writer = PacketWriter::new(&mut output);
    writer.set_allocation_admission(Some(packet_capacity_admission(&ledger)));
    writer.set_seq(254);
    writer.write_all(&payload).unwrap();
    writer.end_packet().await.unwrap();
    assert_eq!(ledger.lock().unwrap().0, 0);
    assert_eq!(writer.sequence(), 0);
    writer.write_all(b"next").unwrap();
    writer.end_packet().await.unwrap();
    drop(writer);

    assert_eq!(&output[..4], &[0xff, 0xff, 0xff, 254]);
    let tail = &output[4 + crate::U24_MAX..];
    assert_eq!(tail, b"\x01\0\0\xff\x07\x04\0\0\0next");
}

#[tokio::test]
async fn compressed_packets_preserve_classic_frames_and_outer_sequence() {
    for (zstd, buffered) in [(false, false), (true, false), (false, true), (true, true)] {
        let payload = [b'x'; 4096];
        let mut output = Vec::new();
        let mut writer = PacketWriter::new(&mut output);
        writer.set_buffer_responses(buffered);
        if zstd {
            writer.enable_zstd_compression(3);
        } else {
            writer.enable_compression();
        }
        writer.set_seq(255);
        writer.write_all(&payload).unwrap();
        writer.end_packet().await.unwrap();
        writer.write_all(b"end").unwrap();
        writer.end_packet().await.unwrap();
        assert_eq!(writer.compressed_sequence(), 2);
        assert_eq!(writer.sequence(), 1);
        writer.flush_all().await.unwrap();
        drop(writer);
        assert_ne!(&output[4..7], &[0, 0, 0], "first frame uses compression");
        let mut reader = crate::packet_reader::PacketReader::new(output.as_slice());
        if zstd {
            reader.enable_zstd_compression();
        } else {
            reader.enable_compression();
        }
        for (seq, expected) in [(255, payload.as_slice()), (0, b"end".as_slice())] {
            let (last, packet) = reader.next_async_in_exchange(seq).await.unwrap().unwrap();
            assert_eq!(last, seq);
            assert_eq!(packet.as_ref(), expected);
        }
        assert!(reader.next_async().await.unwrap().is_none());
    }
}

#[tokio::test]
async fn buffered_flush_keeps_the_active_packet_and_preserves_completed_sequences() {
    let written = Arc::new(Mutex::new(Vec::new()));
    let mut writer = PacketWriter::new(InterruptWriter {
        interrupts: 0,
        interrupt_after_bytes: 0,
        bytes: written.clone(),
        pending: false,
    });
    writer.set_buffer_responses(true);
    writer.set_seq(255);
    for payload in [b"one", b"two"] {
        writer.write_all(payload).unwrap();
        writer.end_packet().await.unwrap();
    }
    assert!(written.lock().unwrap().is_empty());

    writer.write_all(b"three").unwrap();
    writer.flush_all().await.unwrap();
    assert_eq!(
        written.lock().unwrap().as_slice(),
        b"\x03\0\0\xffone\x03\0\0\0two"
    );

    writer.end_packet().await.unwrap();
    writer.flush_all().await.unwrap();
    assert_eq!(
        written.lock().unwrap().as_slice(),
        b"\x03\0\0\xffone\x03\0\0\0two\x05\0\0\x01three",
    );
}

#[test]
fn ready_zero_write_preserves_the_network_error() {
    use futures::FutureExt;

    let mut output = [0u8; 0];
    let mut writer = PacketWriter::new(io::Cursor::new(output.as_mut_slice()));
    writer.write_all(b"x").unwrap();
    let error = writer.end_packet().now_or_never().unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    assert_eq!(error.to_string(), "MySQL NET write returned zero");
}

#[tokio::test]
async fn preencoded_metadata_falls_back_after_sequence_one_and_under_compression() {
    use crate::{CapabilityFlags, Column, ColumnFlags, ColumnType, QueryResultWriter};

    let columns = [Column {
        database: Vec::new(),
        table: Vec::new(),
        org_table: Vec::new(),
        column: b"value".to_vec(),
        org_column: Vec::new(),
        collen: 1,
        charset: None,
        coltype: ColumnType::MYSQL_TYPE_VAR_STRING,
        colflags: ColumnFlags::empty(),
        decimals: None,
    }];
    let caps = CapabilityFlags::CLIENT_PROTOCOL_41;
    let mut packets = PacketWriter::new(tokio::io::sink());
    packets.set_seq(1);
    let metadata = QueryResultWriter::new(&mut packets, false, caps)
        .encode_resultset_metadata(&columns, true)
        .await
        .unwrap()
        .unwrap();

    for (sequence, compression) in [(1, 0), (7, 0), (1, 1), (1, 2)] {
        let mut outputs = Vec::new();
        for cached in [false, true] {
            let mut output = Vec::new();
            let mut packets = PacketWriter::new(&mut output);
            packets.set_seq(sequence);
            match compression {
                1 => packets.enable_compression(),
                2 => packets.enable_zstd_compression(3),
                _ => {}
            }
            let writer = QueryResultWriter::new(&mut packets, false, caps);
            assert_eq!(
                writer.can_use_preencoded_metadata(),
                sequence == 1 && compression == 0
            );
            let mut rows = if cached {
                writer
                    .start_with_preencoded_metadata(&metadata)
                    .await
                    .unwrap()
            } else {
                writer.start(&columns).await.unwrap()
            };
            rows.write_row(["x"]).await.unwrap();
            rows.finish().await.unwrap();
            assert_eq!(packets.sequence(), sequence + 5);
            drop(packets);
            outputs.push(output);
        }
        assert_eq!(outputs[0], outputs[1]);
    }
}

#[tokio::test]
async fn preencoded_packets_share_the_response_buffer_and_advance_sequence() {
    let mut output = Vec::new();
    let mut writer = PacketWriter::new(&mut output);
    writer.set_buffer_responses(true);
    writer.set_seq(1);
    let prefix = b"\x01\0\0\x01\x01\x01\0\0\x02x";
    writer.write_preencoded_packets(prefix, 3).await.unwrap();
    writer.write_all(b"row").unwrap();
    writer.end_packet().await.unwrap();
    assert_eq!(writer.sequence(), 4);
    writer.flush_all().await.unwrap();
    drop(writer);
    assert_eq!(output, [prefix.as_slice(), b"\x03\0\0\x03row"].concat());
}

#[tokio::test]
async fn streaming_compressed_write_avoids_duplicate_plain_buffer_at_u24_boundary() {
    for zstd in [false, true] {
        let payload = vec![b'a'; crate::U24_MAX];
        // Tight admission cap: enough for the 16 MiB packet buffer (next_power_of_two = 16 MiB)
        // plus compressed output, but far below the 32 MiB+ that a second plain copy would need.
        let ledger = Arc::new(Mutex::new((0, 20 * 1024 * 1024, 0, false)));
        let mut output = Vec::new();
        let mut writer = PacketWriter::new(&mut output);
        writer.set_allocation_admission(Some(packet_capacity_admission(&ledger)));
        if zstd {
            writer.enable_zstd_compression(3);
        } else {
            writer.enable_compression();
        }
        writer.set_seq(255);
        writer.write_all(&payload).unwrap();
        writer.end_packet().await.unwrap();
        writer.flush_all().await.unwrap();
        assert_eq!(writer.sequence(), 1);
        assert_eq!(writer.compressed_sequence(), 5);
        drop(writer);
        assert_eq!(ledger.lock().unwrap().0, 0);

        let mut reader = crate::packet_reader::PacketReader::new(output.as_slice());
        reader.set_max_allowed_packet(crate::U24_MAX);
        if zstd {
            reader.enable_zstd_compression();
        } else {
            reader.enable_compression();
        }
        let (last, actual) = reader.next_async_in_exchange(255).await.unwrap().unwrap();
        assert_eq!(last, 0);
        assert_eq!(actual.len(), payload.len());
        assert!(actual.iter().all(|&b| b == b'a'));
        assert!(reader.next_async().await.unwrap().is_none());
    }
}

struct RecordingChunksWriter {
    chunks: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl AsyncWrite for RecordingChunksWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.chunks.lock().unwrap().push(buf.to_vec());
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

fn moderately_compressible_payload(len: usize) -> Vec<u8> {
    let mut state: u32 = 0x1234_5678;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        for _ in 0..16 {
            if out.len() == len {
                break;
            }
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            out.push((state & 0xff) as u8);
        }
        let zeros = 16.min(len - out.len());
        out.resize(out.len() + zeros, 0);
    }
    out
}

fn assert_contiguous_bounded_compressed_frames(chunks: &[Vec<u8>]) -> Vec<u8> {
    use byteorder::{ByteOrder, LittleEndian};

    let mut chunk_ranges = Vec::with_capacity(chunks.len());
    let mut wire = Vec::new();
    for chunk in chunks {
        let start = wire.len();
        wire.extend_from_slice(chunk);
        chunk_ranges.push(start..wire.len());
    }

    let mut pos = 0usize;
    let mut compressed_frames = 0usize;
    while pos < wire.len() {
        assert!(
            pos + 7 <= wire.len(),
            "truncated compressed header at byte {pos}"
        );
        let wire_len = LittleEndian::read_u24(&wire[pos..pos + 3]) as usize;
        let uncompressed_len = LittleEndian::read_u24(&wire[pos + 4..pos + 7]) as usize;
        let frame_start = pos;
        let frame_end = pos + 7 + wire_len;
        assert!(
            frame_end <= wire.len(),
            "truncated compressed frame at byte {pos}"
        );
        if uncompressed_len > 0 {
            compressed_frames += 1;
            assert!(
                frame_end - frame_start <= 16_384,
                "compressed outer frame {} bytes exceeded TLS record limit 16384",
                frame_end - frame_start
            );
            let containing = chunk_ranges
                .iter()
                .find(|range| range.start <= frame_start && frame_end <= range.end);
            let containing = containing.unwrap_or_else(|| {
                panic!(
                    "compressed outer frame {frame_start}..{frame_end} was split across writes"
                )
            });
            assert!(
                containing.len() <= 16_384,
                "write chunk {} containing compressed frame exceeded TLS record limit 16384",
                containing.len()
            );
        }
        pos = frame_end;
    }
    assert!(
        compressed_frames > 0,
        "expected at least one compressed outer frame"
    );
    wire
}

#[tokio::test]
async fn compressed_frames_are_written_contiguously_and_bounded_to_tls_record_limit() {
    let big_uniform = vec![b'X'; crate::U24_MAX];
    let moderate_large = moderately_compressible_payload(128 * 1024);
    let moderate_buffered = moderately_compressible_payload(48 * 1024);

    for zstd in [false, true] {
        for buffered in [false, true] {
            for payload in [&big_uniform, &moderate_large] {
                let chunks = Arc::new(Mutex::new(Vec::new()));
                let mut writer = PacketWriter::new(RecordingChunksWriter {
                    chunks: Arc::clone(&chunks),
                });
                writer.set_buffer_responses(buffered);
                if zstd {
                    writer.enable_zstd_compression(3);
                } else {
                    writer.enable_compression();
                }
                writer.set_seq(1);
                writer.write_all(payload).unwrap();
                writer.end_packet().await.unwrap();
                writer.flush_all().await.unwrap();
                drop(writer);

                let wire = assert_contiguous_bounded_compressed_frames(&chunks.lock().unwrap());
                let mut reader = crate::packet_reader::PacketReader::new(wire.as_slice());
                reader.set_max_allowed_packet(crate::U24_MAX);
                if zstd {
                    reader.enable_zstd_compression();
                } else {
                    reader.enable_compression();
                }
                let (_, actual) = reader.next_async_in_exchange(1).await.unwrap().unwrap();
                assert_eq!(actual.as_ref(), payload.as_slice());
                assert!(reader.next_async().await.unwrap().is_none());
            }
        }

        // Also exercise the buffered fast-path (offset > 0, capacity <= 64 KiB)
        // when compressed output exceeds 16 KiB and must split into sub-frames.
        let chunks = Arc::new(Mutex::new(Vec::new()));
        let mut writer = PacketWriter::new(RecordingChunksWriter {
            chunks: Arc::clone(&chunks),
        });
        writer.set_buffer_responses(true);
        if zstd {
            writer.enable_zstd_compression(3);
        } else {
            writer.enable_compression();
        }
        writer.set_seq(1);
        writer.write_all(b"ok").unwrap();
        writer.end_packet().await.unwrap();
        writer.write_all(&moderate_buffered).unwrap();
        writer.end_packet().await.unwrap();
        writer.flush_all().await.unwrap();
        drop(writer);

        let wire = assert_contiguous_bounded_compressed_frames(&chunks.lock().unwrap());
        let mut reader = crate::packet_reader::PacketReader::new(wire.as_slice());
        reader.set_max_allowed_packet(crate::U24_MAX);
        if zstd {
            reader.enable_zstd_compression();
        } else {
            reader.enable_compression();
        }
        let (_, first) = reader.next_async_in_exchange(1).await.unwrap().unwrap();
        assert_eq!(first.as_ref(), b"ok");
        let (_, second) = reader.next_async_in_exchange(2).await.unwrap().unwrap();
        assert_eq!(second.as_ref(), moderate_buffered.as_slice());
        assert!(reader.next_async().await.unwrap().is_none());
    }
}
