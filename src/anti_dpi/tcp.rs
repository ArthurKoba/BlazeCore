use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use blazecore_domain::anti_dpi::{
    InterWriteDelay, Strategy, StreamStrategy, TcpWritePlan, TlsRecordBoundaries, WriteBoundaries,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Sleep, sleep};

use crate::async_stream::{AsyncPing, AsyncStream};
use crate::control::connection_notes::ConnectionNotes;
use crate::control::flows::FlowEntry;

use super::tls_record::TlsRecord;
use super::{NoteEvent, PreparationStatus, PreparedSplits, note, strategy_kind};

pub(crate) fn wrap_tcp(
    stream: Box<dyn AsyncStream>,
    strategy: Strategy,
    prepared: PreparedSplits,
    flow: Option<&Arc<FlowEntry>>,
) -> Box<dyn AsyncStream> {
    let (write, inter_write_delay) = match strategy {
        Strategy::Stream(StreamStrategy::TcpWriteSplit(plan))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::Absolute(plan),
            ..
        } => (Some(plan.boundaries()), plan.inter_write_delay()),
        Strategy::Stream(StreamStrategy::TcpHostnameSplit(plan))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::Hostname(plan),
            ..
        } => (prepared.write, plan.inter_write_delay()),
        Strategy::Stream(StreamStrategy::TcpClientHelloChunk(plan))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::ClientHelloChunk(plan),
            ..
        } => (prepared.write, plan.inter_write_delay()),
        _ => (prepared.write, InterWriteDelay::default()),
    };
    let notes = flow.and_then(|flow| flow.notes.as_ref());
    if let Some(notes) = notes {
        note_tcp_preparation(notes, strategy_kind(strategy), prepared.preparation, write);
    }
    let prelude_notes = || {
        notes.map(|notes| PreludeNotes {
            notes: Arc::downgrade(notes),
            strategy: strategy_kind(strategy),
        })
    };
    match (prepared.tls_records, write) {
        (Some(tls), Some(write)) => Box::new(tls_then_write(
            stream,
            tls,
            write,
            inter_write_delay,
            prelude_notes(),
            flow.map(Arc::downgrade),
        )),
        (Some(tls), None) => {
            let notes = matches!(prepared.preparation, PreparationStatus::Deferred)
                .then(prelude_notes)
                .flatten();
            Box::new(TcpPrelude::for_tls(stream, tls).with_notes(notes))
        }
        (None, Some(write)) => Box::new(
            TcpPrelude::for_write_split(stream, write, inter_write_delay)
                .with_notes(prelude_notes())
                .with_flow(flow.map(Arc::downgrade)),
        ),
        (None, None) => stream,
    }
}

fn note_tcp_preparation(
    notes: &ConnectionNotes,
    strategy: &'static str,
    preparation: PreparationStatus,
    write: Option<WriteBoundaries>,
) {
    note(notes, strategy, NoteEvent::Selected);
    let event = match (write, preparation) {
        (Some(write), _) => NoteEvent::Prepared(Some(write.offsets().len())),
        (None, PreparationStatus::Prepared) => NoteEvent::Prepared(None),
        (None, PreparationStatus::NotApplicable) => NoteEvent::Skipped,
        (None, PreparationStatus::Deferred) => return,
    };
    note(notes, strategy, event);
}

fn tls_then_write<S>(
    stream: S,
    record_boundaries: TlsRecordBoundaries,
    write_boundaries: WriteBoundaries,
    inter_write_delay: InterWriteDelay,
    notes: Option<PreludeNotes>,
    flow: Option<Weak<FlowEntry>>,
) -> TcpPrelude<TcpPrelude<S>> {
    let writer = TcpPrelude::for_write_split(stream, write_boundaries, inter_write_delay)
        .with_notes(notes)
        .with_flow(flow);
    TcpPrelude::for_tls(writer, record_boundaries)
}

enum Prelude {
    Tls(TlsRecord),
    WriteSplit(WriteSplit),
    WritePause {
        timer: Pin<Box<Sleep>>,
        next: Option<WriteSplit>,
        #[cfg(any(target_os = "linux", test))]
        write_waiting: bool,
    },
    Done,
}

#[derive(Clone, Copy)]
struct WriteSplit {
    boundaries: WriteBoundaries,
    written: usize,
    next: usize,
    inter_write_delay: InterWriteDelay,
}

impl WriteSplit {
    fn remaining(&self) -> usize {
        self.boundaries.offsets()[self.next] as usize - self.written
    }

    fn advance(mut self, written: usize) -> Option<Self> {
        if written == self.remaining() {
            self.next += 1;
        }
        self.written += written;
        (self.next < self.boundaries.offsets().len()).then_some(self)
    }
}

/// Applies a stream strategy to the beginning of a direct TCP connection.
struct TcpPrelude<S> {
    inner: S,
    prelude: Prelude,
    notes: Option<PreludeNotes>,
    flow: Option<Weak<FlowEntry>>,
}

struct PreludeNotes {
    notes: Weak<ConnectionNotes>,
    strategy: &'static str,
}

impl PreludeNotes {
    fn record(&self, event: NoteEvent) {
        if let Some(notes) = self.notes.upgrade() {
            note(&notes, self.strategy, event);
        }
    }
}

impl<S> TcpPrelude<S> {
    fn for_tls(inner: S, boundaries: TlsRecordBoundaries) -> Self {
        Self {
            inner,
            prelude: Prelude::Tls(TlsRecord::new(boundaries)),
            notes: None,
            flow: None,
        }
    }

    fn for_write_split(
        inner: S,
        boundaries: WriteBoundaries,
        inter_write_delay: InterWriteDelay,
    ) -> Self {
        Self {
            inner,
            prelude: Prelude::WriteSplit(WriteSplit {
                boundaries,
                written: 0,
                next: 0,
                inter_write_delay,
            }),
            notes: None,
            flow: None,
        }
    }

    fn with_notes(mut self, notes: Option<PreludeNotes>) -> Self {
        self.notes = notes;
        self
    }

    fn with_flow(mut self, flow: Option<Weak<FlowEntry>>) -> Self {
        self.flow = flow;
        self
    }

    fn finish_prefix(&mut self) {
        if let Prelude::Tls(tls) = &mut self.prelude {
            tls.finish_prefix();
            if self.notes.is_some() {
                note_deferred_tls(&mut self.notes, tls.preparation());
            }
        }
    }

    fn record_write_boundary(&self, ordinal: usize) {
        if let Some(flow) = self.flow.as_ref().and_then(Weak::upgrade) {
            flow.counters.record_tcp_write_boundary();
        }
        if let Some(notes) = &self.notes {
            notes.record(NoteEvent::WriteBoundary(ordinal));
        }
    }

    fn finish_write_boundaries(&mut self) {
        let notes = self.notes.take();
        let flow = self.flow.take();
        let split = match &self.prelude {
            Prelude::WriteSplit(split)
            | Prelude::WritePause {
                next: Some(split), ..
            } => split,
            _ => return,
        };
        let skipped = split.boundaries.offsets().len() - split.next;
        if let Some(flow) = flow.and_then(|flow| flow.upgrade()) {
            let count = u8::try_from(skipped).expect("at most eight TCP write boundaries");
            flow.counters.record_tcp_write_skipped(count);
        }
        if let Some(notes) = notes {
            notes.record(NoteEvent::WriteSkipped(skipped));
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn poll_final_write_pause(&mut self, cx: &mut Context<'_>) {
        let Prelude::WritePause {
            timer,
            next: None,
            write_waiting,
        } = &mut self.prelude
        else {
            return;
        };
        // A pending write already registered its waker. A split read must
        // leave it in place.
        let elapsed = if *write_waiting {
            timer.is_elapsed()
        } else {
            timer.as_mut().poll(cx).is_ready()
        };
        if elapsed {
            self.prelude = Prelude::Done;
        }
    }
}

fn note_deferred_tls(notes: &mut Option<PreludeNotes>, status: PreparationStatus) {
    let event = match status {
        PreparationStatus::Prepared => NoteEvent::Prepared(None),
        PreparationStatus::NotApplicable => NoteEvent::Skipped,
        PreparationStatus::Deferred => return,
    };
    if let Some(notes) = notes.take() {
        notes.record(event);
    }
}

impl<S: AsyncWrite + Unpin> TcpPrelude<S> {
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Prelude::Tls(tls) = &mut self.prelude else {
            return Poll::Ready(Ok(()));
        };
        ready!(tls.poll_pending(&mut self.inner, cx))?;
        if tls.is_done() {
            self.prelude = Prelude::Done;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_split_write(
        &mut self,
        cx: &mut Context<'_>,
        input: &[u8],
        split: WriteSplit,
    ) -> Poll<io::Result<usize>> {
        let remaining = split.remaining();
        let input = &input[..input.len().min(remaining)];
        let written = ready!(Pin::new(&mut self.inner).poll_write(cx, input))?;
        let reached = written == remaining;
        let next = split.advance(written);
        let delay_ms = if reached {
            split.inter_write_delay.at_boundary(split.next)
        } else {
            0
        };
        self.prelude = if delay_ms != 0 {
            let delay = Duration::from_millis(u64::from(delay_ms));
            Prelude::WritePause {
                timer: Box::pin(sleep(delay)),
                next,
                #[cfg(any(target_os = "linux", test))]
                write_waiting: false,
            }
        } else {
            next.map_or(Prelude::Done, Prelude::WriteSplit)
        };
        if reached {
            self.record_write_boundary(split.next + 1);
        }
        Poll::Ready(Ok(written))
    }

    fn poll_after_write_pause(
        &mut self,
        cx: &mut Context<'_>,
        input: &[u8],
        next: Option<WriteSplit>,
    ) -> Poll<io::Result<usize>> {
        self.prelude = next.map_or(Prelude::Done, Prelude::WriteSplit);
        match next {
            Some(split) => self.poll_split_write(cx, input, split),
            None => Pin::new(&mut self.inner).poll_write(cx, input),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TcpPrelude<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Incoming traffic can still make progress while an outgoing write is pending.
        if let Poll::Ready(Err(error)) = self.poll_pending(cx) {
            return Poll::Ready(Err(error));
        }
        // The relay polls the reverse read and rechecks raw-socket eligibility
        // even when there are no more bytes to write after the final boundary.
        #[cfg(target_os = "linux")]
        self.poll_final_write_pause(cx);
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TcpPrelude<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        match &mut this.prelude {
            Prelude::WriteSplit(split) => {
                let split = *split;
                this.poll_split_write(cx, input, split)
            }
            Prelude::WritePause {
                timer,
                next,
                #[cfg(any(target_os = "linux", test))]
                write_waiting,
            } => {
                if input.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let ready = timer.as_mut().poll(cx);
                #[cfg(any(target_os = "linux", test))]
                if next.is_none() && ready.is_pending() {
                    *write_waiting = true;
                }
                ready!(ready);
                let next = *next;
                this.poll_after_write_pause(cx, input, next)
            }
            Prelude::Tls(tls) => {
                let result = tls.poll_write(&mut this.inner, cx, input);
                if this.notes.is_some() {
                    note_deferred_tls(&mut this.notes, tls.preparation());
                }
                result
            }
            Prelude::Done => Pin::new(&mut this.inner).poll_write(cx, input),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.finish_prefix();
        ready!(self.poll_pending(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.finish_prefix();
        ready!(self.poll_pending(cx))?;
        ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        self.finish_write_boundaries();
        if matches!(self.prelude, Prelude::WritePause { .. }) {
            self.prelude = Prelude::Done;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncPing + Unpin> AsyncPing for TcpPrelude<S> {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.get_mut().inner).poll_write_ping(cx)
    }
}

impl<S: AsyncStream> AsyncStream for TcpPrelude<S> {
    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr()
    }

    #[cfg(target_os = "linux")]
    fn plain_tcp(&self) -> Option<&tokio::net::TcpStream> {
        match &self.prelude {
            Prelude::Done => self.inner.plain_tcp(),
            Prelude::Tls(tls) if tls.is_done() => self.inner.plain_tcp(),
            // A pending final write pause also keeps splice off the raw socket.
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{client_hello_records, prepare_hostname_pipeline};
    use super::super::{TcpPrefix, prepare_tcp_splits, resolve_hostname_write};
    use super::*;
    use crate::sniff::{TLS_RECORD_HEADER, ValidatedTls, client_hello_sni};
    use blazecore_domain::anti_dpi::{
        ClientHelloChunkPlan, HostnameMarker, HostnameSplitPoint, HostnameWritePlan, HttpHostCase,
        TcpPreparation, TlsRecordPlan,
    };
    use std::num::NonZeroU16;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn uniform_delay(milliseconds: u16) -> InterWriteDelay {
        InterWriteDelay::from_millis(milliseconds).unwrap()
    }

    #[derive(Default)]
    struct WriteRecorder {
        offered: Vec<usize>,
        accepted: Vec<u8>,
    }

    impl AsyncRead for WriteRecorder {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if out.remaining() != 0 {
                out.put_slice(b"x");
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for WriteRecorder {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            let count = if self.offered.is_empty() {
                input.len().min(2)
            } else {
                input.len()
            };
            self.offered.push(input.len());
            self.accepted.extend_from_slice(&input[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn tcp_hostname_split_preserves_bytes_and_stops_at_first_http_head() {
        use crate::sniff::StreamProbe;
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{End, Middle, Start};

        let start = b"POST / HTTP/1.1\r\nHost: ".len();
        let hostname = b"example.test";
        let middle = start + hostname.len() / 2;
        let end = start + hostname.len();
        let head = b"POST / HTTP/1.1\r\nHost: example.test:8080\r\nContent-Length: 4\r\n\r\n";
        let trailing = b"bodyGET / HTTP/1.1\r\nHost: later.test\r\n\r\n";
        let request = [head.as_slice(), trailing].concat();
        let head_end = i32::try_from(head.len() - end).unwrap();
        let plan = HostnameWritePlan::new(
            &[
                Start.into(),
                Middle.into(),
                End.into(),
                HostnameMarker::new(End, head_end),
                HostnameMarker::new(End, head_end + 1),
                HostnameMarker::new(End, head_end + 5),
            ],
            &[],
        )
        .unwrap();
        let probe = StreamProbe::from_prefix(request.clone())
            .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
            .await
            .unwrap();
        let boundaries = resolve_hostname_write(
            plan,
            &probe.prefix,
            probe.http_head_fields.as_ref(),
            None,
            None,
            0,
        )
        .unwrap();
        let mut writer =
            TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(0));
        writer.write_all(&probe.prefix).await.unwrap();
        assert_eq!(
            writer.inner.offered,
            [
                start,
                start - 2,
                middle - start,
                end - middle,
                head.len() - end,
                trailing.len(),
            ]
        );
        assert_eq!(writer.inner.accepted, request);
    }

    #[tokio::test]
    async fn tcp_client_hello_chunk_caps_writes_without_sni_and_preserves_wire_bytes() {
        use crate::sniff::StreamProbe;
        use crate::sniff::tests::{hello, records};

        let original = records(&hello(&rustls::version::TLS13, false), 64);
        let mut probe = StreamProbe::from_prefix(original.clone())
            .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
            .await
            .unwrap();
        let tls = probe.validated_tls();
        assert!(matches!(tls, Some(ValidatedTls::WithoutSni)));
        let chunk = NonZeroU16::new(7).unwrap();
        let strategy = Strategy::Stream(StreamStrategy::TcpClientHelloChunk(
            ClientHelloChunkPlan::new(chunk, InterWriteDelay::default()),
        ));
        let unvalidated = prepare_tcp_splits(
            strategy,
            Some(TcpPrefix {
                bytes: &mut probe.prefix,
                http_head_fields: None,
                tls: None,
                protocol: None,
            }),
            true,
        );
        assert!(unvalidated.write.is_none());
        let prepared = prepare_tcp_splits(
            strategy,
            Some(TcpPrefix {
                bytes: &mut probe.prefix,
                http_head_fields: None,
                tls,
                protocol: None,
            }),
            true,
        );
        let mut writer = TcpPrelude::for_write_split(
            WriteRecorder::default(),
            prepared.write.unwrap(),
            uniform_delay(0),
        );
        writer.write_all(&probe.prefix).await.unwrap();
        let mut expected = vec![7, 5]; // The recorder accepts two bytes on the first write.
        expected.extend([7; 7]);
        expected.push(original.len() - 56);
        assert_eq!(writer.inner.offered, expected);
        assert_eq!(writer.inner.accepted, original);
    }

    #[tokio::test]
    async fn tcp_pipeline_chunks_before_client_hello_end_after_buffered_and_streamed_cuts() {
        use crate::sniff::tests::hello;
        use blazecore_domain::anti_dpi::HostnameSplitPoint::SniExtensionDataStart;

        let original = hello(&rustls::version::TLS13, true);
        let sni = client_hello_sni(&original).unwrap();
        let seam = sni.extension_data_start - 1;
        let wire = client_hello_records(&original, &[seam]);
        let expected = client_hello_records(&original, &[4, seam, sni.extension_data_start]);
        let expected_end = expected.len();
        let first = NonZeroU16::new(4).unwrap();
        let record = TlsRecordPlan::new(
            TlsRecordBoundaries::new(&[first]),
            &[SniExtensionDataStart.into()],
        )
        .unwrap();

        for boundary in [expected_end - TLS_RECORD_HEADER, expected_end] {
            let mut prefix = wire.clone();
            let strategy = Strategy::TcpPipeline {
                prepare: TcpPreparation::TlsRecordSplit(record),
                write: TcpWritePlan::ClientHelloChunk(ClientHelloChunkPlan::new(
                    NonZeroU16::new(boundary as u16).unwrap(),
                    InterWriteDelay::default(),
                )),
            };
            let prepared = prepare_tcp_splits(
                strategy,
                Some(TcpPrefix {
                    bytes: &mut prefix,
                    http_head_fields: None,
                    tls: Some(ValidatedTls::WithSni),
                    protocol: None,
                }),
                true,
            );
            assert_eq!(prefix.len(), wire.len() + TLS_RECORD_HEADER);
            let tls = prepared.tls_records.unwrap();
            if boundary < expected_end {
                let write = prepared.write.unwrap();
                assert_eq!(write.offsets(), [boundary as u32]);
                let mut writer = tls_then_write(
                    WriteRecorder::default(),
                    tls,
                    write,
                    uniform_delay(0),
                    None,
                    None,
                );
                writer.write_all(&prefix).await.unwrap();
                assert_eq!(writer.inner.inner.accepted, expected);
            } else {
                assert!(prepared.write.is_none());
            }
        }
    }

    #[tokio::test]
    async fn tls_pipeline_splits_multiple_later_records_and_preserves_wire_payload() {
        use crate::sniff::tests::{hello, records};
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{End, Start};

        let original = records(&hello(&rustls::version::TLS13, true), 16_384);
        let sni = client_hello_sni(&original).unwrap();
        let start = sni.hostname.start;
        let mut prefix = client_hello_records(&original, &[start - 2, start + 5]);
        let offset_from_end = |position| {
            i32::try_from(sni.hostname.end - position)
                .map(|d| -d)
                .unwrap()
        };
        let numeric = Some(TlsRecordBoundaries::default());
        let tls = TlsRecordPlan::new(
            numeric,
            &[
                HostnameMarker::new(Start, 1),
                HostnameMarker::new(End, offset_from_end(start + 3)),
                HostnameMarker::new(Start, 8),
                HostnameMarker::new(Start, 3), // Same physical cut as the End marker.
                HostnameMarker::new(Start, 5), // An existing record seam.
                HostnameMarker::new(
                    End,
                    i32::try_from(sni.hello_end - sni.hostname.end + 1).unwrap(),
                ),
                HostnameMarker::new(Start, -i32::try_from(start - 4).unwrap()), // Same as numeric 4.
            ],
        )
        .unwrap();
        let write = HostnameWritePlan::new(
            &[
                HostnameMarker::new(Start, 3),
                HostnameMarker::new(Start, 4),
                HostnameMarker::new(Start, 10),
            ],
            &[],
        )
        .unwrap();
        let prepared = prepare_hostname_pipeline(&mut prefix, tls, write);
        let later_seams = [start - 2, start + 1, start + 3, start + 5, start + 8];
        assert_eq!(prefix, client_hello_records(&original, &later_seams));
        assert_eq!(prepared.tls_records, numeric);
        let write = prepared.write.unwrap();
        let expected = [
            start + 3 + 4 * TLS_RECORD_HEADER,
            start + 4 + 5 * TLS_RECORD_HEADER,
            start + 10 + 7 * TLS_RECORD_HEADER,
        ];
        assert_eq!(
            write.offsets(),
            expected.map(|offset| u32::try_from(offset).unwrap())
        );

        let mut writer = tls_then_write(
            WriteRecorder::default(),
            prepared.tls_records.unwrap(),
            write,
            uniform_delay(0),
            None,
            None,
        );
        writer.write_all(&prefix).await.unwrap();
        writer.flush().await.unwrap();
        let [a, b, c, d, e] = later_seams;
        assert_eq!(
            writer.inner.inner.accepted,
            client_hello_records(&original, &[4, a, b, c, d, e])
        );
    }

    #[tokio::test]
    async fn tcp_write_split_preserves_boundary_after_a_partial_write() {
        let mut writer = TcpPrelude::for_write_split(
            WriteRecorder::default(),
            WriteBoundaries::new(NonZeroU16::new(3).unwrap(), &[]).unwrap(),
            uniform_delay(0),
        );
        writer.write_all(b"abcdefgh").await.unwrap();
        writer.write_all(b"ijk").await.unwrap();
        assert_eq!(writer.inner.offered, [3, 1, 5, 3]);
        assert_eq!(writer.inner.accepted, b"abcdefghijk");
    }

    #[tokio::test]
    async fn tcp_write_split_retains_every_boundary_across_writes() {
        let [first, second, third] = [3, 6, 9].map(|offset| NonZeroU16::new(offset).unwrap());
        let boundaries = WriteBoundaries::new(first, &[second, third]).unwrap();
        let mut writer =
            TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(0));
        writer.write_all(b"abcdefgh").await.unwrap();
        writer.flush().await.unwrap();
        writer.write_all(b"ijk").await.unwrap();
        assert_eq!(writer.inner.offered, [3, 1, 3, 2, 1, 2]);
        assert_eq!(writer.inner.accepted, b"abcdefghijk");
    }

    #[tokio::test]
    async fn tcp_pipeline_splits_socket_writes_after_tls_record_transformation() {
        let [first, second] = [5, 9].map(|offset| NonZeroU16::new(offset).unwrap());
        let boundaries = WriteBoundaries::new(first, &[second]).unwrap();
        let mut writer = tls_then_write(
            WriteRecorder::default(),
            TlsRecordBoundaries::default(),
            boundaries,
            uniform_delay(0),
            None,
            None,
        );
        writer
            .write_all(&[22, 3, 1, 0, 7, 1, 0, 0, 3, b'a', b'b', b'c'])
            .await
            .unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(writer.inner.inner.offered, [5, 3, 4, 5, 3]);
        assert_eq!(
            writer.inner.inner.accepted,
            [22, 3, 1, 0, 4, 1, 0, 0, 3, 22, 3, 1, 0, 3, b'a', b'b', b'c']
        );
    }

    #[tokio::test]
    async fn tls_record_offsets_stream_across_flush_and_partial_writes() {
        let original = [
            22, 3, 1, 0, 10, 1, 0, 0, 6, b'a', b'b', b'c', b'd', b'e', b'f', 23, 3, 3, 0, 1, 0xaa,
        ];
        let split = [
            22, 3, 1, 0, 1, 1, 22, 3, 1, 0, 3, 0, 0, 6, 22, 3, 1, 0, 3, b'a', b'b', b'c', 22, 3, 1,
            0, 3, b'd', b'e', b'f', 23, 3, 3, 0, 1, 0xaa,
        ];
        for (offsets, expected) in [
            (&[1, 4, 7, 10, 16_383][..], &split[..]),
            (&[16_383], &original),
        ] {
            let offsets: Vec<_> = offsets
                .iter()
                .map(|&n| NonZeroU16::new(n).unwrap())
                .collect();
            let boundaries = TlsRecordBoundaries::new(&offsets).unwrap();
            let (writer, mut reader) = tokio::io::duplex(3);
            let mut writer = TcpPrelude::for_tls(writer, boundaries);
            let write = async {
                writer.write_all(&original[..9]).await.unwrap();
                writer.flush().await.unwrap();
                for chunk in original[9..].chunks(2) {
                    writer.write_all(chunk).await.unwrap();
                }
                writer.shutdown().await.unwrap();
            };
            let mut wire = Vec::new();
            let ((), read) = tokio::join!(write, reader.read_to_end(&mut wire));
            read.unwrap();
            assert_eq!(wire, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn inter_write_delay_starts_at_accepted_boundaries_and_includes_final_remainder() {
        use std::{io::IoSlice, task::Waker};
        use tokio::time::{Instant, advance};

        let boundaries =
            WriteBoundaries::new(NonZeroU16::new(4).unwrap(), &[NonZeroU16::new(6).unwrap()])
                .unwrap();
        let mut writer =
            TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(10));
        let started = Instant::now();
        assert_eq!(writer.write(b"abcdefgh").await.unwrap(), 2);
        assert_eq!(writer.write(b"cdefgh").await.unwrap(), 2);
        assert_eq!(Instant::now(), started);
        assert!(matches!(writer.prelude, Prelude::WritePause { .. }));

        let cx = &mut Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut writer).poll_write(cx, b""),
            Poll::Ready(Ok(0))
        ));
        writer.flush().await.unwrap();
        let mut response = [0];
        writer.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"x");
        assert_eq!(Instant::now(), started);

        let slices = [IoSlice::new(b""), IoSlice::new(b"efgh")];
        advance(Duration::from_millis(9)).await;
        assert!(
            Pin::new(&mut writer)
                .poll_write_vectored(cx, &slices)
                .is_pending()
        );
        assert_eq!(writer.write_vectored(&slices).await.unwrap(), 2);
        let final_boundary = Instant::now();
        assert!(final_boundary.duration_since(started) >= Duration::from_millis(10));
        assert!(matches!(
            writer.prelude,
            Prelude::WritePause { next: None, .. }
        ));
        assert!(Pin::new(&mut writer).poll_write(cx, b"gh").is_pending());
        assert_eq!(writer.write(b"gh").await.unwrap(), 2);
        assert!(Instant::now().duration_since(final_boundary) >= Duration::from_millis(10));
        assert!(matches!(writer.prelude, Prelude::Done));
        assert_eq!(writer.inner.accepted, b"abcdefgh");
    }

    #[tokio::test(start_paused = true)]
    async fn write_delay_sequence_pauses_only_at_its_resolved_ordinals() {
        use std::task::Waker;
        use tokio::time::{Instant, advance};

        let [first, second, third] = [2, 4, 6].map(|n| NonZeroU16::new(n).unwrap());
        let boundaries = WriteBoundaries::new(first, &[second, third]).unwrap();
        let delays = InterWriteDelay::from_sequence(&[7, 0, 20]).unwrap();
        let mut writer = TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, delays);
        let start = Instant::now();
        assert_eq!(writer.write(b"abcdefgh").await.unwrap(), 2);

        advance(Duration::from_millis(6)).await;
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut writer).poll_write(cx, b"cdefgh").is_pending());
        assert_eq!(writer.write(b"cdefgh").await.unwrap(), 2);
        let resumed = Instant::now();
        assert!(resumed.duration_since(start) >= Duration::from_millis(7));
        assert_eq!(writer.write(b"efgh").await.unwrap(), 2);
        assert_eq!(Instant::now(), resumed);

        advance(Duration::from_millis(19)).await;
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut writer).poll_write(cx, b"gh").is_pending());
        assert_eq!(writer.write(b"gh").await.unwrap(), 2);
        assert!(Instant::now().duration_since(resumed) >= Duration::from_millis(20));
        assert_eq!(writer.inner.accepted, b"abcdefgh");
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_does_not_wait_for_an_inter_write_delay() {
        let boundaries = WriteBoundaries::new(NonZeroU16::new(2).unwrap(), &[]).unwrap();
        let mut writer =
            TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(100));
        let started = tokio::time::Instant::now();
        assert_eq!(writer.write(b"hello").await.unwrap(), 2);
        assert!(matches!(writer.prelude, Prelude::WritePause { .. }));
        writer.shutdown().await.unwrap();
        assert_eq!(tokio::time::Instant::now(), started);
        assert!(matches!(writer.prelude, Prelude::Done));
        assert_eq!(writer.inner.accepted, b"he");
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_notes_count_only_unreached_write_boundaries_once() {
        let registry = crate::control::flows::FlowRegistry::new(true);
        let [first, second, third] = [2, 4, 8].map(|offset| NonZeroU16::new(offset).unwrap());
        for (delay, additional) in [
            (0, &[second, third][..]),
            (100, &[second, third]),
            (100, &[]),
        ] {
            let notes = registry.start_notes().unwrap();
            let boundaries = WriteBoundaries::new(first, additional).unwrap();
            let mut writer = TcpPrelude::for_write_split(
                WriteRecorder::default(),
                boundaries,
                uniform_delay(delay),
            )
            .with_notes(Some(PreludeNotes {
                notes: Arc::downgrade(&notes),
                strategy: "tcp_write_split",
            }));
            writer.write_all(b"ab").await.unwrap();
            writer.flush().await.unwrap();
            assert_eq!(notes.snapshot().len(), 1);
            writer.shutdown().await.unwrap();
            writer.shutdown().await.unwrap();
            let events = notes.snapshot();
            let expected = if additional.is_empty() { 1 } else { 2 };
            assert_eq!(events.len(), expected);
            if let Some(skipped) = events.get(1) {
                assert_eq!(
                    serde_json::to_value(skipped).unwrap()["text"],
                    "anti_dpi strategy=tcp_write_split event=write_skipped reason=stream_ended remaining_boundaries=2"
                );
            }
        }
    }

    #[tokio::test]
    async fn write_boundary_counts_include_only_successful_shutdown_skips() {
        use crate::address::NetLocation;
        use crate::control::flows::{FlowContext, FlowInfo, FlowRegistry};

        let context = FlowContext {
            registry: Arc::new(FlowRegistry::default()),
            generation: 1,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "Socks5".into(),
        };
        let destination = NetLocation::from_str("test.example:443", None)
            .unwrap()
            .into();
        let totals = || {
            serde_json::to_value(context.registry.snapshot(0)).unwrap()
                ["blazecoreTcpWriteBoundaries"]
                .clone()
        };
        let [first, second] = [2, 4].map(|offset| NonZeroU16::new(offset).unwrap());
        let boundaries = WriteBoundaries::new(first, &[second]).unwrap();
        for half_close in [false, true] {
            let guard = context.register("tcp", &destination, vec![], "all", FlowInfo::default());
            let mut writer =
                TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(0))
                    .with_flow(Some(Arc::downgrade(&guard.entry)));
            writer.write_all(b"ab").await.unwrap();
            if half_close {
                writer.shutdown().await.unwrap();
                writer.shutdown().await.unwrap();
            }
            let expected = serde_json::json!({
                "reached": if half_close { 2 } else { 1 },
                "skipped": u8::from(half_close),
            });
            assert_eq!(totals(), expected);
            drop(writer);
            drop(guard);
            assert_eq!(totals(), expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dynamic_write_plans_pause_only_when_a_boundary_is_resolved() {
        use std::task::Waker;
        use tokio::time::{Instant, advance};

        let boundary = NonZeroU16::new(2).unwrap();
        let boundaries = WriteBoundaries::new(boundary, &[]).unwrap();
        let hostname = HostnameWritePlan::new(&[HostnameSplitPoint::Middle.into()], &[])
            .unwrap()
            .with_inter_write_delay(InterWriteDelay::from_millis(10).unwrap());
        let chunk = ClientHelloChunkPlan::new(boundary, InterWriteDelay::from_millis(20).unwrap());
        let prepare =
            TcpPreparation::HttpHostCase(HttpHostCase::new(Some("HOST"), false, false).unwrap());
        for (standalone, write, millis) in [
            (
                StreamStrategy::TcpHostnameSplit(hostname),
                TcpWritePlan::Hostname(hostname),
                10,
            ),
            (
                StreamStrategy::TcpClientHelloChunk(chunk),
                TcpWritePlan::ClientHelloChunk(chunk),
                20,
            ),
        ] {
            for strategy in [
                Strategy::Stream(standalone),
                Strategy::TcpPipeline { prepare, write },
            ] {
                let unresolved = prepare_tcp_splits(strategy, None, true);
                assert!(unresolved.write.is_none());
                let (writer, _reader) = tokio::io::duplex(16);
                let mut writer = wrap_tcp(Box::new(writer), strategy, unresolved, None);
                let began = Instant::now();
                assert_eq!(writer.write(b"abcd").await.unwrap(), 4);
                assert_eq!(Instant::now(), began);

                let prepared = PreparedSplits {
                    write: Some(boundaries),
                    ..unresolved
                };
                let (writer, mut reader) = tokio::io::duplex(16);
                let mut writer = wrap_tcp(Box::new(writer), strategy, prepared, None);
                assert_eq!(writer.write(b"abcd").await.unwrap(), 2);
                assert_eq!(Instant::now(), began);
                advance(Duration::from_millis(millis - 1)).await;
                let cx = &mut Context::from_waker(Waker::noop());
                assert!(Pin::new(&mut *writer).poll_write(cx, b"cd").is_pending());
                writer.write_all(b"cd").await.unwrap();
                assert!(began.elapsed() >= Duration::from_millis(millis));
                let mut bytes = [0; 4];
                reader.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"abcd");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn final_write_pause_wakes_the_read_or_existing_write_waiter() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Wake, Waker};

        #[derive(Default)]
        struct WakeCount(AtomicUsize);

        impl Wake for WakeCount {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let boundaries = WriteBoundaries::new(NonZeroU16::new(2).unwrap(), &[]).unwrap();
        for writer_pending in [false, true] {
            let mut writer = TcpPrelude::for_write_split(
                WriteRecorder::default(),
                boundaries,
                uniform_delay(10),
            );
            writer.write_all(b"ab").await.unwrap();

            let read_wakes = Arc::new(WakeCount::default());
            let write_wakes = Arc::new(WakeCount::default());
            let reader = Waker::from(read_wakes.clone());
            let writer_waker = Waker::from(write_wakes.clone());
            let reader_cx = &mut Context::from_waker(&reader);
            let writer_cx = &mut Context::from_waker(&writer_waker);
            writer.poll_final_write_pause(reader_cx);
            if writer_pending {
                assert!(
                    Pin::new(&mut writer)
                        .poll_write(writer_cx, b"c")
                        .is_pending()
                );
                writer.poll_final_write_pause(reader_cx);
            }
            assert!(matches!(writer.prelude, Prelude::WritePause { .. }));
            assert_eq!(read_wakes.0.load(Ordering::Relaxed), 0);
            assert_eq!(write_wakes.0.load(Ordering::Relaxed), 0);

            sleep(Duration::from_millis(11)).await;
            assert_eq!(read_wakes.0.load(Ordering::Relaxed) != 0, !writer_pending);
            assert_eq!(write_wakes.0.load(Ordering::Relaxed) != 0, writer_pending);
            writer.poll_final_write_pause(reader_cx);
            assert!(matches!(writer.prelude, Prelude::Done));
            assert_eq!(writer.inner.accepted, b"ab");
        }
    }

    #[tokio::test]
    async fn tls_record_preparation_notes_resolve_deferred_input_once() {
        let registry = crate::control::flows::FlowRegistry::new(true);
        for (input, event) in [
            (&b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"[..], "prepared"),
            (&b"GET /"[..], "skipped reason=not_applicable"),
            (&b"\x16\x03\x01"[..], "skipped reason=not_applicable"),
        ] {
            let notes = registry.start_notes().unwrap();
            let mut writer =
                TcpPrelude::for_tls(WriteRecorder::default(), TlsRecordBoundaries::default())
                    .with_notes(Some(PreludeNotes {
                        notes: Arc::downgrade(&notes),
                        strategy: "tls_record_split",
                    }));
            for byte in input {
                writer.write_all(&[*byte]).await.unwrap();
            }
            writer.flush().await.unwrap();
            writer.write_all(b"later").await.unwrap();
            writer.flush().await.unwrap();

            let recorded = notes.snapshot();
            assert_eq!(recorded.len(), 1);
            let encoded = serde_json::to_value(&recorded[0]).unwrap();
            assert_eq!(encoded["phase"], "setup");
            assert_eq!(
                encoded["text"],
                format!("anti_dpi strategy=tls_record_split event={event}")
            );
        }
    }

    #[tokio::test]
    async fn chunked_prefix_and_partial_writes_preserve_handshake_bytes() {
        let (writer, mut reader) = tokio::io::duplex(4);
        let mut writer = TcpPrelude::for_tls(writer, TlsRecordBoundaries::default());
        let write = async {
            writer.write_all(&[22, 3]).await.unwrap();
            writer
                .write_all(&[1, 0, 7, 1, 0, 0, 3, b'a', b'b', b'c'])
                .await
                .unwrap();
            writer.write_all(&[23, 3, 3, 0, 1, 0xaa]).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let mut wire = Vec::new();
        let ((), result) = tokio::join!(write, reader.read_to_end(&mut wire));
        result.unwrap();
        assert_eq!(
            wire,
            [
                22, 3, 1, 0, 4, 1, 0, 0, 3, 22, 3, 1, 0, 3, b'a', b'b', b'c', 23, 3, 3, 0, 1, 0xaa,
            ]
        );
    }

    #[tokio::test]
    async fn flush_and_shutdown_forward_an_incomplete_prefix() {
        for flush in [false, true] {
            let (writer, mut reader) = tokio::io::duplex(16);
            let mut writer = TcpPrelude::for_tls(writer, TlsRecordBoundaries::default());
            writer.write_all(&[22, 3, 1]).await.unwrap();
            if flush {
                writer.flush().await.unwrap();
            } else {
                writer.shutdown().await.unwrap();
            }
            let mut bytes = [0; 3];
            reader.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, [22, 3, 1]);
        }
    }
}
