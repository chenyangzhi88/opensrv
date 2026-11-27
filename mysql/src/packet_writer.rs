// Copyright 2021 Datafuse Labs.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use byteorder::{ByteOrder, LittleEndian};
use flate2::{write::ZlibEncoder, Compression};
use std::future::poll_fn;
use std::io;
use std::io::prelude::*;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::packet_reader::CompressionAlgorithm;
use crate::U24_MAX;
use tokio::io::AsyncWrite;

/// The writer of mysql packet.
/// - behaves as a sync writer, while build the packet
///   so that trivial async writes could be avoided
/// - behaves like a async writer, while writing data to the output stream
pub struct PacketWriter<W> {
    packet_builder: PacketBuilder,
    output_stream: W,
    compression: CompressionAlgorithm,
    zstd_level: i32,
    compressed_seq: u8,
    network_settings: Option<crate::NetworkSettings>,
}

// exports the internal builder as sync Write
impl<W> Write for PacketWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        if self.packet_builder.is_empty() {
            let header_len = self.header_len();
            let builder = &mut self.packet_builder;
            let required = buf.len().checked_add(header_len).ok_or_else(|| {
                io::Error::new(io::ErrorKind::OutOfMemory, "MySQL packet capacity overflow")
            })?;
            // The physical NET buffer carries its capacity grant across packets.
            // Fetch the initial size when allocating a buffer for this transport.
            let minimum = if builder.buffer.capacity() == 0 {
                self.network_settings
                    .as_ref()
                    .map(|read| read().map(|settings| settings.buffer_length))
                    .transpose()?
                    .unwrap_or(0)
            } else {
                0
            };
            builder.reserve(required.max(minimum))?;
            builder
                .buffer
                .extend_from_slice(&[0; PACKET_HEADER_SIZE][..header_len]);
            builder.buffer.extend_from_slice(buf);
            Ok(buf.len())
        } else {
            self.packet_builder.write(buf)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.packet_builder.flush()
    }
}

impl<W> PacketWriter<W> {
    pub fn new(output_stream: W) -> Self {
        Self {
            packet_builder: PacketBuilder::new(),
            output_stream,
            compression: CompressionAlgorithm::None,
            zstd_level: 3,
            compressed_seq: 0,
            network_settings: None,
        }
    }
    fn header_len(&self) -> usize {
        if self.compression == CompressionAlgorithm::None {
            PACKET_HEADER_SIZE
        } else {
            0
        }
    }

    pub(crate) fn start_zeroed_packet(&mut self, payload_len: usize) -> io::Result<()> {
        debug_assert!(self.packet_builder.is_empty());
        let length = self.header_len().checked_add(payload_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::OutOfMemory, "MySQL packet capacity overflow")
        })?;
        // Row encoding may hold a synchronous data loan. This operation only
        // admits and initializes the buffer. Live NET settings belong to I/O.
        self.packet_builder.resize_zeroed(length)
    }

    pub(crate) fn packet_buffer_len(&self) -> usize {
        self.packet_builder.buffer.len()
    }

    pub(crate) fn packet_payload_mut(&mut self) -> &mut [u8] {
        let header_len = self.header_len();
        &mut self.packet_builder.buffer[header_len..]
    }

    pub(crate) fn truncate_packet(&mut self, buffer_len: usize) {
        self.packet_builder.buffer.truncate(buffer_len);
    }

    pub(crate) fn set_network_settings(&mut self, settings: Option<crate::NetworkSettings>) {
        self.network_settings = settings;
    }
    pub(crate) fn set_allocation_admission(
        &mut self,
        admission: Option<crate::CommandAllocationAdmission>,
    ) {
        drop(self.packet_builder.take_buffer());
        self.packet_builder.admission = admission;
    }

    pub(crate) fn allocation_admission(&self) -> Option<crate::CommandAllocationAdmission> {
        self.packet_builder.admission.clone()
    }

    pub fn set_seq(&mut self, seq: u8) {
        self.packet_builder.set_seq(seq);
    }

    pub(crate) fn sequence(&self) -> u8 {
        self.packet_builder.seq()
    }

    pub(crate) fn compressed_sequence(&self) -> u8 {
        self.compressed_seq
    }

    pub(crate) fn set_compressed_sequence(&mut self, seq: u8) {
        if self.compression != CompressionAlgorithm::None {
            self.compressed_seq = seq;
        }
    }

    pub fn enable_compression(&mut self) {
        self.compression = CompressionAlgorithm::Zlib;
        self.compressed_seq = 0;
    }

    pub fn enable_zstd_compression(&mut self, level: u8) {
        self.compression = CompressionAlgorithm::Zstd;
        self.zstd_level = i32::from(level);
        self.compressed_seq = 0;
    }
}

const PACKET_HEADER_SIZE: usize = 4;
const MAX_RETAINED_PACKET_CAPACITY: usize = 64 * 1024;

impl<W: AsyncWrite + Unpin> PacketWriter<W> {
    async fn write_network(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let written = poll_network_write(self.network_settings.as_ref(), |cx| {
                Pin::new(&mut self.output_stream).poll_write(cx, bytes)
            })
            .await?;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "MySQL NET write returned zero",
                ));
            }
            bytes = &bytes[written..];
        }
        Ok(())
    }

    pub(crate) fn can_write_resultset_metadata(&self) -> bool {
        self.sequence() == 1
            && self.compression == CompressionAlgorithm::None
            && self.packet_builder.is_empty()
    }

    pub(crate) async fn write_resultset_metadata(
        &mut self,
        bytes: &[u8],
        next_sequence: u8,
    ) -> io::Result<()> {
        debug_assert!(self.can_write_resultset_metadata());
        self.set_seq(next_sequence);
        self.write_network(bytes).await
    }

    /// Build packet(s) and write them to the output stream
    pub async fn end_packet(&mut self) -> io::Result<()> {
        if self.packet_builder.is_empty() {
            return Ok(());
        }

        // The in-flight buffer owns its grant across the await. Errors and
        // cancellation retire it. Successful small writes return it for reuse.
        let mut packet = self.packet_builder.take_buffer();
        if self.compression == CompressionAlgorithm::None {
            let payload_len = packet.buffer.len() - PACKET_HEADER_SIZE;
            let sequence = self.sequence();
            if payload_len < U24_MAX {
                let header = classic_header(payload_len, sequence);
                packet.buffer[..PACKET_HEADER_SIZE].copy_from_slice(&header);
                self.packet_builder.increase_seq();
                self.write_network(packet.as_slice()).await?;
                if packet.buffer.capacity() <= MAX_RETAINED_PACKET_CAPACITY {
                    packet.clear();
                    self.packet_builder.restore_buffer(packet);
                }
                return Ok(());
            }

            let payload = &packet.as_slice()[PACKET_HEADER_SIZE..];
            self.set_seq(sequence.wrapping_add(classic_packet_count(payload_len) as u8));
            for (index, chunk) in classic_packet_chunks(payload).enumerate() {
                let header = classic_header(chunk.len(), sequence.wrapping_add(index as u8));
                self.write_network(&header).await?;
                self.write_network(chunk).await?;
            }
            return Ok(());
        }

        // Compression wraps the classic stream, including continuation headers
        // and the zero-length terminator at an exact U24_MAX boundary.
        let mut plain = PacketBuilder::with_admission(self.allocation_admission());
        append_classic_packets(&mut plain, packet.as_slice(), &mut self.packet_builder)?;

        for chunk in plain.as_slice().chunks(U24_MAX) {
            let compressed = match self.compression {
                CompressionAlgorithm::Zlib => {
                    let mut encoder = ZlibEncoder::new(
                        PacketBuilder::with_admission(self.allocation_admission()),
                        Compression::default(),
                    );
                    encoder.write_all(chunk)?;
                    encoder.finish()?
                }
                CompressionAlgorithm::Zstd => {
                    let mut encoder = zstd::stream::write::Encoder::new(
                        PacketBuilder::with_admission(self.allocation_admission()),
                        self.zstd_level,
                    )?;
                    encoder.write_all(chunk)?;
                    encoder.finish()?
                }
                CompressionAlgorithm::None => unreachable!(),
            };
            let (payload, uncompressed_len) = if compressed.as_slice().len() < chunk.len() {
                (compressed.as_slice(), chunk.len())
            } else {
                (chunk, 0)
            };
            let mut header = [0u8; 7];
            LittleEndian::write_u24(&mut header[..3], payload.len() as u32);
            header[3] = self.compressed_seq;
            LittleEndian::write_u24(&mut header[4..], uncompressed_len as u32);
            self.compressed_seq = self.compressed_seq.wrapping_add(1);
            self.write_network(&header).await?;
            self.write_network(payload).await?;
        }
        Ok(())
    }

    pub async fn flush_all(&mut self) -> io::Result<()> {
        poll_network_write(self.network_settings.as_ref(), |cx| {
            Pin::new(&mut self.output_stream).poll_flush(cx)
        })
        .await
    }
}

async fn poll_network_write<T>(
    network_settings: Option<&crate::NetworkSettings>,
    mut operation: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> io::Result<T> {
    // Resolve the probe even on Pending so only a stalled or interrupted
    // operation enters the timeout/retry path.
    let interrupted = match poll_fn(|cx| Poll::Ready(operation(cx))).await {
        Poll::Pending => None,
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => Some(error),
        Poll::Ready(result) => return result,
    };

    let read_settings = || network_settings.map(|read| read()).transpose();
    let mut settings = read_settings()?;
    let mut retries = 0;
    if let Some(error) = interrupted {
        if settings.map_or(0, |value| value.retry_count) == 0 {
            return Err(error);
        }
        retries += 1;
        settings = read_settings()?;
    }
    loop {
        let operation = poll_fn(&mut operation);
        let result = match settings {
            Some(settings) => tokio::time::timeout(settings.write_timeout, operation)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MySQL NET write timeout"))?,
            None => operation.await,
        };
        match result {
            Err(error)
                if error.kind() == io::ErrorKind::Interrupted
                    && retries < settings.map_or(0, |value| value.retry_count) =>
            {
                retries += 1;
                settings = read_settings()?;
            }
            result => return result,
        }
    }
}

fn classic_header(payload_len: usize, sequence: u8) -> [u8; PACKET_HEADER_SIZE] {
    let mut header = [0; PACKET_HEADER_SIZE];
    LittleEndian::write_u24(&mut header[..3], payload_len as u32);
    header[3] = sequence;
    header
}

fn classic_packet_count(payload_len: usize) -> usize {
    payload_len / U24_MAX + 1
}

fn classic_packet_chunks(payload: &[u8]) -> impl Iterator<Item = &[u8]> {
    payload
        .chunks(U24_MAX)
        .chain((payload.len() % U24_MAX == 0).then_some(&[][..]))
}

fn append_classic_packets(
    output: &mut PacketBuilder,
    payload: &[u8],
    builder: &mut PacketBuilder,
) -> io::Result<()> {
    let framed_len = classic_packet_count(payload.len())
        .checked_mul(PACKET_HEADER_SIZE)
        .and_then(|size| size.checked_add(payload.len()))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::OutOfMemory, "MySQL packet framing overflow")
        })?;
    output.reserve(framed_len)?;
    for chunk in classic_packet_chunks(payload) {
        output.write_all(&classic_header(chunk.len(), builder.seq()))?;
        output.write_all(chunk)?;
        builder.increase_seq();
    }
    Ok(())
}

// Builder that exports as sync `Write`, so that  trivial scattered async writes
// could be avoided during constructing the packet, especially the writes in mod [writers]
pub(crate) struct PacketBuilder {
    buffer: Vec<u8>,
    // Fields drop in declaration order: bytes retire before their grant.
    allocation: Option<crate::CommandAllocation>,
    admission: Option<crate::CommandAllocationAdmission>,
    seq: u8,
}

impl Write for PacketBuilder {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.reserve(buf.len())?;
        self.buffer.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl PacketBuilder {
    pub fn new() -> Self {
        Self::with_admission(None)
    }

    pub(crate) fn with_admission(admission: Option<crate::CommandAllocationAdmission>) -> Self {
        Self {
            buffer: Vec::new(),
            allocation: None,
            admission,
            seq: 0,
        }
    }

    /// Choose a capacity, admit it, and only then allocate its replacement.
    /// Power-of-two capacities are an explicit amortized buffer policy, not a
    /// multiplier used to estimate encoded values or allocator-private buckets.
    /// The old bytes and their permit stay intact through every failure.
    pub(crate) fn reserve(&mut self, additional: usize) -> io::Result<()> {
        let required = self.buffer.len().checked_add(additional).ok_or_else(|| {
            io::Error::new(io::ErrorKind::OutOfMemory, "MySQL packet capacity overflow")
        })?;
        if required <= self.buffer.capacity() {
            return Ok(());
        }
        let capacity = required.checked_next_power_of_two().unwrap_or(required);
        let mut allocation = self
            .admission
            .as_ref()
            .map(|admit| admit(capacity))
            .transpose()?;
        let mut replacement = Vec::new();
        replacement
            .try_reserve_exact(capacity)
            .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))?;
        // std does not promise an allocator-exact capacity. Any reported extra
        // capacity is admitted before publishing or copying into this buffer.
        if replacement.capacity() != capacity {
            allocation = self
                .admission
                .as_ref()
                .map(|admit| admit(replacement.capacity()))
                .transpose()?;
        }
        replacement.extend_from_slice(&self.buffer);
        let previous_buffer = std::mem::replace(&mut self.buffer, replacement);
        let previous_allocation = std::mem::replace(&mut self.allocation, allocation);
        drop(previous_buffer);
        drop(previous_allocation);
        Ok(())
    }

    pub(crate) fn resize_zeroed(&mut self, length: usize) -> io::Result<()> {
        self.reserve(length.saturating_sub(self.buffer.len()))?;
        self.buffer.resize(length, 0);
        Ok(())
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buffer
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buffer
    }

    pub(crate) fn clear(&mut self) {
        // clear retains the physical allocation and therefore its same permit.
        self.buffer.clear();
    }

    fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    fn take_buffer(&mut self) -> Self {
        // Move the existing physical byte owner with its same grant. The
        // returned original builder drops bytes before its grant on every
        // success, I/O failure and cancelled future, not just the happy path.
        Self {
            buffer: std::mem::take(&mut self.buffer),
            allocation: self.allocation.take(),
            admission: None,
            seq: 0,
        }
    }

    fn restore_buffer(&mut self, packet: Self) {
        self.buffer = packet.buffer;
        self.allocation = packet.allocation;
    }

    fn set_seq(&mut self, seq: u8) {
        self.seq = seq;
    }

    fn increase_seq(&mut self) {
        self.seq = self.seq.wrapping_add(1);
    }

    fn seq(&self) -> u8 {
        self.seq
    }
}
