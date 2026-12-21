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
    // Complete wire packets occupy this prefix. The active packet follows it.
    ready_len: usize,
    buffer_responses: bool,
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

        if self.packet_builder.buffer.len() == self.ready_len {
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
            ready_len: 0,
            buffer_responses: false,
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
        debug_assert_eq!(self.packet_builder.buffer.len(), self.ready_len);
        let length = self
            .ready_len
            .checked_add(self.header_len())
            .and_then(|length| length.checked_add(payload_len))
            .ok_or_else(|| {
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
        let offset = self.ready_len + self.header_len();
        &mut self.packet_builder.buffer[offset..]
    }

    pub(crate) fn truncate_packet(&mut self, buffer_len: usize) {
        self.packet_builder
            .buffer
            .truncate(buffer_len.max(self.ready_len));
    }

    pub(crate) fn set_buffer_responses(&mut self, buffer_responses: bool) {
        self.buffer_responses = buffer_responses;
    }

    pub(crate) fn set_network_settings(&mut self, settings: Option<crate::NetworkSettings>) {
        self.network_settings = settings;
    }
    pub(crate) fn set_allocation_admission(
        &mut self,
        admission: Option<crate::CommandAllocationAdmission>,
    ) {
        drop(self.packet_builder.take_buffer());
        self.ready_len = 0;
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
const COMPRESSED_HEADER_SIZE: usize = 7;
const MAX_RETAINED_PACKET_CAPACITY: usize = 64 * 1024;
const RESPONSE_BUFFER_LIMIT: usize = 8 * 1024;
/// Maximum compressed outer wire frame (`7 + compressed_len`) and buffered flush
/// target in compressed mode. Keeping each flushed compressed write strictly
/// under 8 KiB (including TLS record framing) guarantees it fits inside a single
/// TLS record (16 KiB) and a single 8 KiB proxy/pipe read, preventing
/// `libmysqlclient` async reads from suspending mid-frame.
const MAX_COMPRESSED_WIRE_FRAME: usize = 7 * 1024;
const MAX_COMPRESSED_SUBFRAME_PLAIN_LEN: usize =
    MAX_COMPRESSED_WIRE_FRAME - COMPRESSED_HEADER_SIZE;
const COMPRESSED_OUTER_FRAME_BUDGET: usize = 4 * 1024 * 1024;

impl<W: AsyncWrite + Unpin> PacketWriter<W> {
    async fn write_network(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let written = poll_network_write(self.network_settings.as_ref(), |cx| {
                Pin::new(&mut self.output_stream).poll_write(cx, bytes)
            })
            .await?;
            if written == 0 {
                return Err(write_zero());
            }
            bytes = &bytes[written..];
        }
        Ok(())
    }

    pub(crate) fn can_write_resultset_metadata(&self) -> bool {
        self.sequence() == 1
            && self.compression == CompressionAlgorithm::None
            && self.packet_builder.buffer.len() == self.ready_len
    }

    pub(crate) async fn write_preencoded_packets(
        &mut self,
        bytes: &[u8],
        next_sequence: u8,
    ) -> io::Result<()> {
        debug_assert!(self.can_write_resultset_metadata());
        self.write_completed(&[], bytes).await?;
        self.set_seq(next_sequence);
        Ok(())
    }

    async fn write_completed(&mut self, header: &[u8], bytes: &[u8]) -> io::Result<()> {
        let limit = if self.compression != CompressionAlgorithm::None {
            MAX_COMPRESSED_WIRE_FRAME
        } else {
            RESPONSE_BUFFER_LIMIT
        };
        let length = header.len() + bytes.len();
        if self.buffer_responses && length <= limit {
            debug_assert_eq!(self.packet_builder.buffer.len(), self.ready_len);
            if self.ready_len > 0 && self.ready_len + length > limit {
                self.flush_completed().await?;
            }
            self.packet_builder.reserve(length)?;
            if !header.is_empty() {
                self.packet_builder.buffer.extend_from_slice(header);
            }
            self.packet_builder.buffer.extend_from_slice(bytes);
            self.ready_len += length;
            if self.ready_len >= limit {
                self.flush_completed().await?;
            }
            return Ok(());
        }
        self.write_unbuffered(header, bytes).await
    }

    #[cold]
    #[inline(never)]
    async fn write_unbuffered(&mut self, header: &[u8], bytes: &[u8]) -> io::Result<()> {
        self.flush_completed().await?;
        self.write_network(header).await?;
        self.write_network(bytes).await
    }

    async fn flush_completed(&mut self) -> io::Result<()> {
        let length = std::mem::take(&mut self.ready_len);
        if length == 0 {
            return Ok(());
        }
        let mut write = |cx: &mut Context<'_>| {
            Pin::new(&mut self.output_stream)
                .poll_write(cx, &self.packet_builder.buffer[..length])
        };
        let first = poll_fn(|cx| Poll::Ready(write(cx))).await;
        if matches!(&first, Poll::Ready(Ok(written)) if *written == length) {
            self.packet_builder.consume_completed(length);
            if self.packet_builder.is_empty()
                && self.packet_builder.buffer.capacity() > MAX_RETAINED_PACKET_CAPACITY
            {
                drop(self.packet_builder.take_buffer());
            }
            return Ok(());
        }

        self.flush_pending(length, first).await
    }

    #[cold]
    #[inline(never)]
    async fn flush_pending(
        &mut self,
        length: usize,
        first: Poll<io::Result<usize>>,
    ) -> io::Result<()> {
        // A suspended or failed write takes ownership of the bytes and their
        // grant. Cancelling it cannot leave a partially published packet queued.
        let mut packet = self.packet_builder.take_buffer();
        let written = finish_network_write(self.network_settings.as_ref(), first, |cx| {
            Pin::new(&mut self.output_stream).poll_write(cx, &packet.buffer[..length])
        })
        .await?;
        if written == 0 {
            return Err(write_zero());
        }
        self.write_network(&packet.buffer[written..length]).await?;
        packet.consume_completed(length);
        if !packet.is_empty() || packet.buffer.capacity() <= MAX_RETAINED_PACKET_CAPACITY {
            self.packet_builder.restore_buffer(packet);
        }
        Ok(())
    }

    /// Finish the active packet. Buffered transports send complete packets at flush.
    pub async fn end_packet(&mut self) -> io::Result<()> {
        let offset = self.ready_len;
        let packet_len = self.packet_builder.buffer.len();
        if packet_len == offset {
            return Ok(());
        }

        if self.compression == CompressionAlgorithm::None {
            let payload_start = offset + PACKET_HEADER_SIZE;
            let payload_len = packet_len - payload_start;
            let sequence = self.sequence();
            if payload_len < U24_MAX {
                let header = classic_header(payload_len, sequence);
                self.packet_builder.buffer[offset..payload_start].copy_from_slice(&header);
                self.packet_builder.increase_seq();
                self.ready_len = packet_len;
                if !self.buffer_responses || self.ready_len >= RESPONSE_BUFFER_LIMIT {
                    self.flush_completed().await?;
                }
                return Ok(());
            }

            return self
                .write_continuations(offset, payload_start, payload_len, sequence)
                .await;
        }
        self.write_compressed(offset).await
    }

    #[cold]
    #[inline(never)]
    async fn write_continuations(
        &mut self,
        offset: usize,
        payload_start: usize,
        payload_len: usize,
        sequence: u8,
    ) -> io::Result<()> {
        let packet = self.packet_builder.take_buffer();
        self.ready_len = 0;
        let payload = &packet.as_slice()[payload_start..];
        self.set_seq(sequence.wrapping_add(classic_packet_count(payload_len) as u8));
        self.write_network(&packet.as_slice()[..offset]).await?;
        for (index, chunk) in classic_packet_chunks(payload).enumerate() {
            let header = classic_header(chunk.len(), sequence.wrapping_add(index as u8));
            self.write_network(&header).await?;
            self.write_network(chunk).await?;
        }
        Ok(())
    }

    async fn write_completed_pieces(
        &mut self,
        header: &[u8],
        pieces: &[FramePiece<'_>],
        payload_len: usize,
    ) -> io::Result<()> {
        let length = header.len() + payload_len;
        if self.buffer_responses && length < RESPONSE_BUFFER_LIMIT {
            debug_assert_eq!(self.packet_builder.buffer.len(), self.ready_len);
            self.packet_builder.reserve(length)?;
            if !header.is_empty() {
                self.packet_builder.buffer.extend_from_slice(header);
            }
            for piece in pieces {
                self.packet_builder
                    .buffer
                    .extend_from_slice(piece.as_slice());
            }
            self.ready_len += length;
            if self.ready_len >= RESPONSE_BUFFER_LIMIT {
                self.flush_completed().await?;
            }
            return Ok(());
        }
        self.flush_completed().await?;
        self.write_network(header).await?;
        for piece in pieces {
            self.write_network(piece.as_slice()).await?;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    async fn write_compressed(&mut self, offset: usize) -> io::Result<()> {
        // Compression wraps the classic stream, including continuation headers
        // and the zero-length terminator at an exact U24_MAX boundary.
        // Stream classic-framed pieces directly into the encoder per U24_MAX
        // outer frame instead of materializing a full second plain copy.
        let mut packet = self.packet_builder.take_buffer();
        self.ready_len = 0;
        let payload_len = packet.as_slice().len() - offset;
        let sequence = self.sequence();
        self.set_seq(sequence.wrapping_add(classic_packet_count(payload_len) as u8));

        if self.buffer_responses
            && offset > 0
            && packet.buffer.capacity() <= MAX_RETAINED_PACKET_CAPACITY
            && payload_len < U24_MAX
        {
            let classic_hdr = classic_header(payload_len, sequence);
            let pieces = [
                FramePiece::Inline(classic_hdr, PACKET_HEADER_SIZE),
                FramePiece::Payload(&packet.as_slice()[offset..]),
            ];
            let plain_len = PACKET_HEADER_SIZE + payload_len;
            let mut compressed = encode_compressed_pieces(
                self.compression,
                self.zstd_level,
                self.allocation_admission(),
                &pieces,
            )?;
            let compressed_len = compressed.as_slice().len() - COMPRESSED_HEADER_SIZE;
            let use_compressed = compressed_len < plain_len;
            if use_compressed && compressed.as_slice().len() <= MAX_COMPRESSED_WIRE_FRAME {
                write_compressed_header(
                    &mut compressed.as_mut_slice()[..COMPRESSED_HEADER_SIZE],
                    compressed_len,
                    self.compressed_seq,
                    plain_len,
                );
                self.compressed_seq = self.compressed_seq.wrapping_add(1);
                packet.buffer.truncate(offset);
                self.packet_builder.restore_buffer(packet);
                self.ready_len = offset;
                return self.write_completed(&[], compressed.as_slice()).await;
            }
            if use_compressed {
                drop(compressed);
                self.write_network(&packet.as_slice()[..offset]).await?;
                return self
                    .write_bounded_compressed_subframes(&pieces, plain_len)
                    .await;
            }
            let mut header = [0u8; COMPRESSED_HEADER_SIZE];
            write_compressed_header(&mut header, plain_len, self.compressed_seq, 0);
            self.compressed_seq = self.compressed_seq.wrapping_add(1);
            let frame_len = header.len() + plain_len;
            if frame_len < RESPONSE_BUFFER_LIMIT {
                let prefix_len = header.len() + PACKET_HEADER_SIZE;
                self.packet_builder.restore_buffer(packet);
                if let Err(error) = self.packet_builder.reserve(prefix_len) {
                    drop(self.packet_builder.take_buffer());
                    return Err(error);
                }
                self.packet_builder
                    .buffer
                    .resize(offset + payload_len + prefix_len, 0);
                self.packet_builder
                    .buffer
                    .copy_within(offset..offset + payload_len, offset + prefix_len);
                self.packet_builder.buffer[offset..offset + header.len()]
                    .copy_from_slice(&header);
                self.packet_builder.buffer[offset + header.len()..offset + prefix_len]
                    .copy_from_slice(&classic_hdr);
                self.ready_len = offset + frame_len;
                if self.ready_len >= RESPONSE_BUFFER_LIMIT {
                    self.flush_completed().await?;
                }
                return Ok(());
            }
            self.write_network(&packet.as_slice()[..offset]).await?;
            self.write_network(&header).await?;
            self.write_network(&classic_hdr).await?;
            return self.write_network(&packet.as_slice()[offset..]).await;
        }

        if offset > 0 {
            self.write_network(&packet.as_slice()[..offset]).await?;
        }

        let mut cursor = ClassicFrameCursor::new(&packet.as_slice()[offset..], sequence);
        while let Some((pieces, piece_count, plain_len)) =
            cursor.next_outer_frame(COMPRESSED_OUTER_FRAME_BUDGET)
        {
            let pieces = &pieces[..piece_count];
            let mut compressed = encode_compressed_pieces(
                self.compression,
                self.zstd_level,
                self.allocation_admission(),
                pieces,
            )?;
            let compressed_len = compressed.as_slice().len() - COMPRESSED_HEADER_SIZE;
            let use_compressed = compressed_len < plain_len;
            if use_compressed && compressed.as_slice().len() > MAX_COMPRESSED_WIRE_FRAME {
                drop(compressed);
                self.write_bounded_compressed_subframes(pieces, plain_len)
                    .await?;
                continue;
            }
            if use_compressed {
                write_compressed_header(
                    &mut compressed.as_mut_slice()[..COMPRESSED_HEADER_SIZE],
                    compressed_len,
                    self.compressed_seq,
                    plain_len,
                );
                self.compressed_seq = self.compressed_seq.wrapping_add(1);
                self.write_completed(&[], compressed.as_slice()).await?;
            } else {
                let mut header = [0u8; COMPRESSED_HEADER_SIZE];
                write_compressed_header(&mut header, plain_len, self.compressed_seq, 0);
                self.compressed_seq = self.compressed_seq.wrapping_add(1);
                self.write_completed_pieces(&header, pieces, plain_len)
                    .await?;
            }
        }
        Ok(())
    }

    async fn write_bounded_compressed_subframes(
        &mut self,
        pieces: &[FramePiece<'_>],
        plain_len: usize,
    ) -> io::Result<()> {
        debug_assert!(plain_len > MAX_COMPRESSED_SUBFRAME_PLAIN_LEN);
        let mut piece_idx = 0usize;
        let mut piece_offset = 0usize;
        let mut remaining_plain = plain_len;
        while remaining_plain > 0 {
            let mut sub_pieces = [FramePiece::Payload(&[]); 4];
            let mut sub_count = 0usize;
            let mut sub_plain_len = 0usize;
            let mut budget = remaining_plain.min(MAX_COMPRESSED_SUBFRAME_PLAIN_LEN);
            while budget > 0 {
                let slice = &pieces[piece_idx].as_slice()[piece_offset..];
                if slice.is_empty() {
                    piece_idx += 1;
                    piece_offset = 0;
                    continue;
                }
                let take = slice.len().min(budget);
                sub_pieces[sub_count] = FramePiece::Payload(&slice[..take]);
                sub_count += 1;
                sub_plain_len += take;
                budget -= take;
                piece_offset += take;
                if piece_offset == pieces[piece_idx].as_slice().len() {
                    piece_idx += 1;
                    piece_offset = 0;
                }
            }
            remaining_plain -= sub_plain_len;
            let sub_pieces = &sub_pieces[..sub_count];
            let mut compressed = encode_compressed_pieces(
                self.compression,
                self.zstd_level,
                self.allocation_admission(),
                sub_pieces,
            )?;
            let compressed_len = compressed.as_slice().len() - COMPRESSED_HEADER_SIZE;
            let use_compressed = compressed_len < sub_plain_len;
            if use_compressed {
                debug_assert!(compressed.as_slice().len() <= MAX_COMPRESSED_WIRE_FRAME);
                write_compressed_header(
                    &mut compressed.as_mut_slice()[..COMPRESSED_HEADER_SIZE],
                    compressed_len,
                    self.compressed_seq,
                    sub_plain_len,
                );
                self.compressed_seq = self.compressed_seq.wrapping_add(1);
                self.write_completed(&[], compressed.as_slice()).await?;
            } else {
                let mut header = [0u8; COMPRESSED_HEADER_SIZE];
                write_compressed_header(&mut header, sub_plain_len, self.compressed_seq, 0);
                self.compressed_seq = self.compressed_seq.wrapping_add(1);
                self.write_completed_pieces(&header, sub_pieces, sub_plain_len)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn flush_all(&mut self) -> io::Result<()> {
        self.flush_completed().await?;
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
    let first = poll_fn(|cx| Poll::Ready(operation(cx))).await;
    finish_network_write(network_settings, first, operation).await
}

async fn finish_network_write<T>(
    network_settings: Option<&crate::NetworkSettings>,
    first: Poll<io::Result<T>>,
    operation: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> io::Result<T> {
    match first {
        Poll::Pending => retry_network_write(network_settings, None, operation).await,
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
            retry_network_write(network_settings, Some(error), operation).await
        }
        Poll::Ready(result) => result,
    }
}

#[cold]
#[inline(never)]
async fn retry_network_write<T>(
    network_settings: Option<&crate::NetworkSettings>,
    interrupted: Option<io::Error>,
    mut operation: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> io::Result<T> {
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

fn write_zero() -> io::Error {
    io::Error::new(io::ErrorKind::WriteZero, "MySQL NET write returned zero")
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

#[derive(Clone, Copy)]
enum FramePiece<'a> {
    Inline([u8; PACKET_HEADER_SIZE], usize),
    Payload(&'a [u8]),
}

impl FramePiece<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline(buf, len) => &buf[..*len],
            Self::Payload(slice) => slice,
        }
    }
}

struct ClassicFrameCursor<'a> {
    payload: &'a [u8],
    offset: usize,
    seq: u8,
    header: [u8; PACKET_HEADER_SIZE],
    header_pos: usize,
    chunk_remaining: usize,
    need_terminator: bool,
    done: bool,
}

impl<'a> ClassicFrameCursor<'a> {
    fn new(payload: &'a [u8], seq: u8) -> Self {
        let mut cursor = Self {
            payload,
            offset: 0,
            seq,
            header: [0; PACKET_HEADER_SIZE],
            header_pos: PACKET_HEADER_SIZE,
            chunk_remaining: 0,
            need_terminator: payload.len() % U24_MAX == 0,
            done: false,
        };
        cursor.start_next_packet();
        cursor
    }

    fn start_next_packet(&mut self) {
        let remaining = self.payload.len() - self.offset;
        if remaining > 0 {
            let chunk_len = remaining.min(U24_MAX);
            self.header = classic_header(chunk_len, self.seq);
            self.seq = self.seq.wrapping_add(1);
            self.header_pos = 0;
            self.chunk_remaining = chunk_len;
        } else if self.need_terminator {
            self.header = classic_header(0, self.seq);
            self.seq = self.seq.wrapping_add(1);
            self.header_pos = 0;
            self.chunk_remaining = 0;
            self.need_terminator = false;
        } else {
            self.done = true;
        }
    }

    fn next_outer_frame(&mut self, mut budget: usize) -> Option<([FramePiece<'a>; 4], usize, usize)> {
        debug_assert!(budget > 0 && budget <= U24_MAX);
        if self.done {
            return None;
        }
        let mut pieces = [FramePiece::Payload(&[]); 4];
        let mut count = 0usize;
        let mut total = 0usize;
        while budget > 0 && !self.done {
            if self.header_pos < PACKET_HEADER_SIZE {
                let available = PACKET_HEADER_SIZE - self.header_pos;
                let take = available.min(budget);
                let mut buf = [0u8; PACKET_HEADER_SIZE];
                buf[..take]
                    .copy_from_slice(&self.header[self.header_pos..self.header_pos + take]);
                pieces[count] = FramePiece::Inline(buf, take);
                count += 1;
                self.header_pos += take;
                total += take;
                budget -= take;
                if self.header_pos == PACKET_HEADER_SIZE && self.chunk_remaining == 0 {
                    self.start_next_packet();
                }
                continue;
            }
            if self.chunk_remaining > 0 {
                let take = self.chunk_remaining.min(budget);
                pieces[count] =
                    FramePiece::Payload(&self.payload[self.offset..self.offset + take]);
                count += 1;
                self.offset += take;
                self.chunk_remaining -= take;
                total += take;
                budget -= take;
                if self.chunk_remaining == 0 {
                    self.start_next_packet();
                }
                continue;
            }
            self.start_next_packet();
        }
        debug_assert!(count > 0 && total > 0);
        Some((pieces, count, total))
    }
}

fn write_compressed_header(
    header: &mut [u8],
    wire_len: usize,
    compressed_seq: u8,
    uncompressed_len: usize,
) {
    LittleEndian::write_u24(&mut header[..3], wire_len as u32);
    header[3] = compressed_seq;
    LittleEndian::write_u24(&mut header[4..COMPRESSED_HEADER_SIZE], uncompressed_len as u32);
}

fn encode_compressed_pieces(
    compression: CompressionAlgorithm,
    zstd_level: i32,
    admission: Option<crate::CommandAllocationAdmission>,
    pieces: &[FramePiece<'_>],
) -> io::Result<PacketBuilder> {
    let mut builder = PacketBuilder::with_admission(admission);
    builder.write_all(&[0u8; COMPRESSED_HEADER_SIZE])?;
    match compression {
        CompressionAlgorithm::Zlib => {
            let mut encoder = ZlibEncoder::new(builder, Compression::default());
            for piece in pieces {
                encoder.write_all(piece.as_slice())?;
            }
            encoder.finish()
        }
        CompressionAlgorithm::Zstd => {
            let mut encoder = zstd::stream::write::Encoder::new(builder, zstd_level)?;
            for piece in pieces {
                encoder.write_all(piece.as_slice())?;
            }
            encoder.finish()
        }
        CompressionAlgorithm::None => unreachable!(),
    }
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

    fn consume_completed(&mut self, length: usize) {
        if self.buffer.len() == length {
            self.clear();
        } else {
            // A caller can flush completed packets while assembling another.
            let remaining = self.buffer.len() - length;
            self.buffer.copy_within(length.., 0);
            self.buffer.truncate(remaining);
        }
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
