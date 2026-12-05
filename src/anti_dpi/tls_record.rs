use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use blazecore_domain::anti_dpi::{MAX_TLS_PLAINTEXT_BYTES, TlsRecordBoundaries};
use tokio::io::AsyncWrite;

use super::PreparationStatus;

const HEADER: usize = 5;
const HANDSHAKE_HEADER: usize = 4;
pub(super) const FIRST_RECORD_PREFIX: usize = HEADER + HANDSHAKE_HEADER;

pub(super) struct TlsRecord {
    boundaries: TlsRecordBoundaries,
    prefix: [u8; FIRST_RECORD_PREFIX],
    phase: Phase,
}

enum Phase {
    Collect(usize),
    Original { used: usize, written: usize },
    Split(Fragments),
    Done,
}

impl TlsRecord {
    pub(super) fn new(boundaries: TlsRecordBoundaries) -> Self {
        Self {
            boundaries,
            prefix: [0; FIRST_RECORD_PREFIX],
            phase: Phase::Collect(0),
        }
    }

    pub(super) fn finish_prefix(&mut self) {
        if let Phase::Collect(used) = self.phase
            && used != 0
        {
            self.phase = Phase::Original { used, written: 0 };
        }
    }

    pub(super) fn is_done(&self) -> bool {
        matches!(self.phase, Phase::Done)
    }

    pub(super) fn preparation(&self) -> PreparationStatus {
        match self.phase {
            Phase::Collect(_) => PreparationStatus::Deferred,
            Phase::Original { .. } | Phase::Done => PreparationStatus::NotApplicable,
            Phase::Split(_) => PreparationStatus::Prepared,
        }
    }

    fn collect(&mut self, used: usize, input: &[u8]) -> usize {
        let count = input.len().min(FIRST_RECORD_PREFIX - used);
        let end = used + count;
        self.prefix[used..end].copy_from_slice(&input[..count]);
        self.phase = if end == FIRST_RECORD_PREFIX {
            Fragments::new(&self.prefix, &self.boundaries)
                .map(Phase::Split)
                .unwrap_or(Phase::Original {
                    used: end,
                    written: 0,
                })
        } else {
            Phase::Collect(end)
        };
        count
    }

    pub(super) fn poll_pending(
        &mut self,
        inner: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.phase {
            Phase::Original { used, written } => {
                ready!(poll_buffer(inner, cx, &self.prefix[..*used], written))?;
                self.phase = Phase::Done;
            }
            Phase::Split(fragments) => {
                while fragments.written < HANDSHAKE_HEADER {
                    let bytes = &self.prefix[HEADER + fragments.written..];
                    ready!(fragments.poll_fragment(inner, cx, bytes, &self.boundaries))?;
                }
                if fragments.final_header_sent() {
                    self.phase = Phase::Done;
                }
            }
            Phase::Collect(_) | Phase::Done => {}
        }
        Poll::Ready(Ok(()))
    }

    pub(super) fn poll_write(
        &mut self,
        inner: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(&first) = input.first() else {
            return Poll::Ready(Ok(0));
        };
        match self.phase {
            Phase::Collect(0) if first != 0x16 => self.phase = Phase::Done,
            Phase::Collect(used) => return Poll::Ready(Ok(self.collect(used, input))),
            _ => {}
        }
        if let Phase::Split(fragments) = &mut self.phase {
            let count = ready!(fragments.poll_fragment(inner, cx, input, &self.boundaries))?;
            if fragments.final_header_sent() {
                self.phase = Phase::Done;
            }
            return Poll::Ready(Ok(count));
        }
        Pin::new(inner).poll_write(cx, input)
    }
}

struct Fragments {
    header: [u8; HEADER],
    header_written: usize,
    payload_len: usize,
    written: usize,
    fragment_end: usize,
    boundary_index: usize,
}

fn split_payload_len(prefix: &[u8], boundaries: &TlsRecordBoundaries) -> Option<u16> {
    let &[0x16, 0x03, 0..=0x03, hi, lo, 0x01, _, _, _] = prefix.get(..FIRST_RECORD_PREFIX)? else {
        return None;
    };
    let len = u16::from_be_bytes([hi, lo]);
    ((HANDSHAKE_HEADER as u16..=MAX_TLS_PLAINTEXT_BYTES).contains(&len)
        && boundaries.offsets()[0] < u32::from(len))
    .then_some(len)
}

pub(super) fn first_record_cuts<'a>(
    prefix: &[u8],
    boundaries: &'a TlsRecordBoundaries,
) -> &'a [u32] {
    let Some(len) = split_payload_len(prefix, boundaries) else {
        return &[];
    };
    let cuts = boundaries.offsets();
    &cuts[..cuts.partition_point(|&offset| offset < u32::from(len))]
}

impl Fragments {
    fn new(prefix: &[u8; FIRST_RECORD_PREFIX], boundaries: &TlsRecordBoundaries) -> Option<Self> {
        let len = split_payload_len(prefix, boundaries)?;
        Some(Self {
            header: prefix[..HEADER].try_into().ok()?,
            header_written: 0,
            payload_len: usize::from(len),
            written: 0,
            fragment_end: 0,
            boundary_index: 0,
        })
    }

    fn start_fragment(&mut self, boundaries: &TlsRecordBoundaries) {
        self.fragment_end = boundaries
            .offsets()
            .get(self.boundary_index)
            .map_or(self.payload_len, |&offset| {
                (offset as usize).min(self.payload_len)
            });
        self.boundary_index += 1;
        let len = (self.fragment_end - self.written) as u16;
        self.header[3..].copy_from_slice(&len.to_be_bytes());
        self.header_written = 0;
    }

    fn final_header_sent(&self) -> bool {
        self.fragment_end == self.payload_len && self.header_written == HEADER
    }

    fn poll_fragment(
        &mut self,
        inner: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
        input: &[u8],
        boundaries: &TlsRecordBoundaries,
    ) -> Poll<io::Result<usize>> {
        if self.written == self.fragment_end {
            self.start_fragment(boundaries);
        }
        ready!(poll_buffer(
            inner,
            cx,
            &self.header,
            &mut self.header_written
        ))?;
        let capacity = (self.fragment_end - self.written).min(input.len());
        let count = ready!(Pin::new(inner).poll_write(cx, &input[..capacity]))?;
        if count == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        self.written += count;
        Poll::Ready(Ok(count))
    }
}

fn poll_buffer(
    inner: &mut (impl AsyncWrite + Unpin),
    cx: &mut Context<'_>,
    bytes: &[u8],
    written: &mut usize,
) -> Poll<io::Result<()>> {
    while *written < bytes.len() {
        let count = ready!(Pin::new(&mut *inner).poll_write(cx, &bytes[*written..]))?;
        if count == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        *written += count;
    }
    Poll::Ready(Ok(()))
}
