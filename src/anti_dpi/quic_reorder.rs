use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use blazecore_domain::anti_dpi::{DatagramStrategy, QuicReorderBudget};
use tokio::io::ReadBuf;
use tokio::time::{Instant, Sleep, sleep_until};

use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncWriteMessage, terminal_datagram_write,
};
use crate::sniff::udp::{InitialReorderFlight, RetryHint, RetryOriginal};

use super::{NoteEvent, note_udp};

const RETRY_OBSERVATION_WINDOW: Duration = Duration::from_millis(300);
// With an 8-bit truncated PN, the earliest PN must stay within the receive
// window even if the latest PN advances the expected value by one.
const MAX_REORDER_PN_SPAN: u64 = 126;

enum FirstFlight {
    First { terminal_write_error: bool },
    StrictPassthrough,
    PassthroughPending,
    Waiting(Held),
    Sending(SendQueue),
    Pass,
    Failed,
}

struct Held {
    originals: Box<Originals>,
    assembly: InitialReorderFlight,
    timer: Pin<Box<Sleep>>,
    flush: Option<Waker>,
}

struct SendQueue {
    originals: Box<Originals>,
    reordered: bool,
    pacing: Option<SendPacing>,
}

impl SendQueue {
    fn new(
        mut originals: Box<Originals>,
        timer: Pin<Box<Sleep>>,
        validated: bool,
        budget: QuicReorderBudget,
    ) -> Self {
        let validated = validated && originals.packet_number_span() <= MAX_REORDER_PN_SPAN;
        let reordered = validated && originals.order_for_send(budget.initial_order());
        let pacing = budget
            .inter_send_delay_ms()
            .filter(|_| validated)
            .map(|delay_ms| SendPacing {
                timer,
                delay: Duration::from_millis(u64::from(delay_ms)),
                armed: false,
            });
        Self {
            originals,
            reordered,
            pacing,
        }
    }
}

struct SendPacing {
    timer: Pin<Box<Sleep>>,
    delay: Duration,
    armed: bool,
}

impl SendPacing {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.armed {
            self.timer.as_mut().poll(cx)
        } else {
            Poll::Ready(())
        }
    }

    fn accepted(&mut self) {
        self.timer.as_mut().reset(Instant::now() + self.delay);
        self.armed = true;
    }
}

struct StagedOriginal {
    payload: Box<[u8]>,
    packet_number: u64,
}

struct Originals {
    packets: [Option<StagedOriginal>; QuicReorderBudget::MAX_INITIAL_DATAGRAMS as usize],
    count: u8,
}

impl Originals {
    fn new(payload: &[u8], packet_number: u64) -> Box<Self> {
        let mut originals = Box::new(Self {
            packets: [const { None }; QuicReorderBudget::MAX_INITIAL_DATAGRAMS as usize],
            count: 0,
        });
        originals.push(payload, packet_number);
        originals
    }

    fn push(&mut self, payload: &[u8], packet_number: u64) {
        self.packets[usize::from(self.count)] = Some(StagedOriginal {
            payload: payload.into(),
            packet_number,
        });
        self.count += 1;
    }

    fn first_payload(&self) -> &[u8] {
        &self.packets[0]
            .as_ref()
            .expect("held first original")
            .payload
    }

    fn packet_number_span(&self) -> u64 {
        let first = self.packets[0].as_ref().expect("held first original");
        let last = self.packets[usize::from(self.count) - 1]
            .as_ref()
            .expect("held last original");
        last.packet_number - first.packet_number
    }

    fn order_for_send(&mut self, order: Option<&[u8]>) -> bool {
        let Some(order) = order else {
            self.packets[..usize::from(self.count)].reverse();
            return self.count > 1;
        };
        let mut originals = std::mem::take(&mut self.packets);
        let indices = order
            .iter()
            .copied()
            .filter(|&position| position <= self.count)
            .map(|position| usize::from(position - 1));
        let mut reordered = false;
        for (next, previous) in indices.enumerate() {
            self.packets[next] = originals[previous].take();
            reordered |= next != previous;
        }
        reordered
    }
}

struct RetryWatch {
    original: RetryOriginal,
    first_accepted_deadline: Option<Instant>,
    hint: Option<RetryHint>,
    packet_number_floor: u64,
}

pub(super) struct QuicInitialReorder {
    inner: Box<dyn AsyncMessageStream>,
    budget: QuicReorderBudget,
    flight: FirstFlight,
    retry: Option<Box<RetryWatch>>,
}

impl QuicInitialReorder {
    pub(super) fn new(inner: Box<dyn AsyncMessageStream>, budget: QuicReorderBudget) -> Self {
        Self::with_first_write_policy(inner, budget, false)
    }

    pub(super) fn with_first_write_policy(
        inner: Box<dyn AsyncMessageStream>,
        budget: QuicReorderBudget,
        terminal_write_error: bool,
    ) -> Self {
        note_udp(
            &*inner,
            DatagramStrategy::QuicInitialReorder(budget),
            NoteEvent::Selected,
        );
        Self {
            inner,
            budget,
            flight: FirstFlight::First {
                terminal_write_error,
            },
            retry: None,
        }
    }

    fn start_cold(&mut self, bytes: &[u8]) -> bool {
        let Some((assembly, original)) = InitialReorderFlight::start_cold(bytes) else {
            return false;
        };
        self.retry = Some(Box::new(RetryWatch {
            original,
            first_accepted_deadline: None,
            hint: None,
            packet_number_floor: 0,
        }));
        if let Some(assembly) = assembly {
            self.hold(bytes, assembly, None);
            return true;
        }
        false
    }

    fn hold(&mut self, bytes: &[u8], assembly: InitialReorderFlight, limit: Option<Instant>) {
        let deadline = Instant::now() + Duration::from_millis(u64::from(self.budget.hold_ms()));
        self.flight = FirstFlight::Waiting(Held {
            originals: Originals::new(bytes, assembly.last_packet_number()),
            assembly,
            timer: Box::pin(sleep_until(
                limit.map_or(deadline, |limit| limit.min(deadline)),
            )),
            flush: None,
        });
    }

    fn collect(&mut self, mut held: Held, bytes: &[u8]) -> bool {
        let deadline = held.timer.deadline();
        let progress = (Instant::now() < deadline)
            .then(|| held.assembly.push(held.originals.first_payload(), bytes))
            .flatten()
            .filter(|_| Instant::now() < deadline);
        let Some(progress) = progress else {
            self.finish_wait(held, false);
            return false;
        };
        if !progress.complete && held.originals.count + 1 == self.budget.max_initial_datagrams() {
            // Drain the held FIFO before forwarding this non-partner as an ordinary write.
            self.finish_wait(held, false);
            return false;
        }
        held.originals.push(bytes, progress.packet_number);
        if progress.complete {
            self.finish_wait(held, true);
        } else {
            self.flight = FirstFlight::Waiting(held);
        }
        true
    }

    fn finish_wait(&mut self, held: Held, validated: bool) {
        self.flight = FirstFlight::Sending(SendQueue::new(
            held.originals,
            held.timer,
            validated,
            self.budget,
        ));
        if let Some(waiter) = held.flush {
            waiter.wake();
        }
    }

    fn expire_retry_watch(&mut self) {
        if self
            .retry
            .as_ref()
            .and_then(|watch| watch.first_accepted_deadline)
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.retry = None;
        }
    }

    fn observe_retry_reply(&mut self, bytes: &[u8]) {
        if let Some(watch) = &mut self.retry
            && (watch.first_accepted_deadline.is_none()
                || !watch.original.observe_retry(bytes, &mut watch.hint))
        {
            self.retry = None;
        }
    }

    fn start_after_retry(&mut self, bytes: &[u8]) -> bool {
        if self.retry.as_ref().is_none_or(|watch| {
            watch.hint.is_none() || watch.original.matches_reorder_cold_initial(bytes)
        }) {
            return false;
        }
        let watch = self.retry.take().expect("observed a Retry");
        let deadline = watch
            .first_accepted_deadline
            .expect("accepted a cold Initial");
        if Instant::now() >= deadline {
            return false;
        }
        let hint = watch.hint.as_ref().expect("observed a Retry");
        let assembly =
            watch
                .original
                .follow_reorder_initial(hint, watch.packet_number_floor, bytes);
        if let Some(assembly) = assembly.filter(|_| Instant::now() < deadline) {
            self.hold(bytes, assembly, Some(deadline));
            return true;
        }
        false
    }

    fn release(&mut self) {
        if matches!(self.flight, FirstFlight::Waiting(_))
            && let FirstFlight::Waiting(held) =
                std::mem::replace(&mut self.flight, FirstFlight::Pass)
        {
            self.finish_wait(held, false);
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let FirstFlight::Sending(queue) = &mut self.flight else {
            return match self.flight {
                FirstFlight::Failed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                _ => Poll::Ready(Ok(())),
            };
        };
        for packet in &mut queue.originals.packets {
            let Some(original) = packet else {
                continue;
            };
            if let Some(pacing) = &mut queue.pacing {
                ready!(pacing.poll(cx));
            }
            let sent = Pin::new(&mut *self.inner).poll_write_message(cx, &original.payload);
            if let Err(error) = ready!(sent) {
                self.flight = FirstFlight::Failed;
                self.retry = None;
                return Poll::Ready(Err(terminal_datagram_write(error)));
            }
            if let Some(pacing) = &mut queue.pacing {
                pacing.accepted();
            }
            record_native_acceptance(self.retry.as_deref_mut(), original.packet_number);
            *packet = None;
        }
        if queue.reordered {
            let count = queue.originals.count;
            note_udp(
                &*self.inner,
                DatagramStrategy::QuicInitialReorder(self.budget),
                if count == 2 {
                    NoteEvent::InitialPairReordered
                } else {
                    NoteEvent::InitialFlightReordered(count)
                },
            );
        }
        self.flight = FirstFlight::Pass;
        Poll::Ready(Ok(()))
    }

    fn poll_original(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<()>> {
        match Pin::new(&mut *self.inner).poll_write_message(cx, bytes) {
            Poll::Ready(Ok(())) => {
                self.observe_accepted_passthrough(bytes);
                self.flight = FirstFlight::Pass;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.retry = None;
                if matches!(self.flight, FirstFlight::StrictPassthrough) {
                    self.flight = FirstFlight::Failed;
                    return Poll::Ready(Err(terminal_datagram_write(error)));
                }
                self.flight = FirstFlight::Pass;
                Poll::Ready(Err(error))
            }
            Poll::Pending => {
                if matches!(self.flight, FirstFlight::Pass) {
                    self.flight = FirstFlight::PassthroughPending;
                }
                Poll::Pending
            }
        }
    }

    fn observe_accepted_passthrough(&mut self, bytes: &[u8]) {
        let Some(watch) = self.retry.as_deref_mut() else {
            return;
        };
        if watch.first_accepted_deadline.is_none() {
            record_native_acceptance(Some(watch), 0);
        } else if let Some(number) = watch.original.reorder_cold_packet_number(bytes) {
            watch.packet_number_floor = watch.packet_number_floor.max(number);
        }
    }
}

fn record_native_acceptance(watch: Option<&mut RetryWatch>, packet_number: u64) {
    if let Some(watch) = watch {
        watch
            .first_accepted_deadline
            .get_or_insert_with(|| Instant::now() + RETRY_OBSERVATION_WINDOW);
        watch.packet_number_floor = watch.packet_number_floor.max(packet_number);
    }
}

impl AsyncWriteMessage for QuicInitialReorder {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        self.expire_retry_watch();
        match std::mem::replace(&mut self.flight, FirstFlight::Pass) {
            FirstFlight::First {
                terminal_write_error,
            } => {
                if self.start_cold(bytes) {
                    return Poll::Ready(Ok(()));
                }
                if terminal_write_error {
                    self.flight = FirstFlight::StrictPassthrough;
                }
            }
            FirstFlight::Waiting(held) => {
                if self.collect(held, bytes) {
                    return Poll::Ready(Ok(()));
                }
            }
            other => self.flight = other,
        }
        ready!(self.drain(cx))?;
        if matches!(self.flight, FirstFlight::Pass) && self.start_after_retry(bytes) {
            return Poll::Ready(Ok(()));
        }
        self.poll_original(cx, bytes)
    }
}

impl AsyncReadMessage for QuicInitialReorder {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner.read_message_eof_on_empty()
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.expire_retry_watch();
        if matches!(self.flight, FirstFlight::Failed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let start = buffer.filled().len();
        match Pin::new(&mut *self.inner).poll_read_message(cx, buffer) {
            Poll::Ready(Ok(())) => {
                self.release();
                self.observe_retry_reply(&buffer.filled()[start..]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.release();
                self.retry = None;
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncFlushMessage for QuicInitialReorder {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.expire_retry_watch();
        if let FirstFlight::Waiting(held) = &mut self.flight {
            held.flush = Some(cx.waker().clone());
            ready!(held.timer.as_mut().poll(cx));
            self.release();
        }
        ready!(self.drain(cx))?;
        Pin::new(&mut *self.inner).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for QuicInitialReorder {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.retry = None;
        self.release();
        if let FirstFlight::Sending(queue) = &mut self.flight {
            queue.pacing = None;
        }
        ready!(self.drain(cx))?;
        Pin::new(&mut *self.inner).poll_shutdown_message(cx)
    }
}

impl AsyncPing for QuicInitialReorder {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut *self.inner).poll_write_ping(cx)
    }
}

impl AsyncMessageStream for QuicInitialReorder {
    fn flow(&self) -> Option<&std::sync::Arc<crate::control::flows::FlowEntry>> {
        self.inner.flow()
    }

    fn waiting_for_next_datagram(&self) -> bool {
        matches!(self.flight, FirstFlight::Waiting(_))
    }
}

#[test]
fn staged_initial_reorder_preserves_fifo_or_reverses_all_four_originals() {
    let payloads = [b"first".as_slice(), b"second", b"third", b"fourth"];
    for (reverse, expected) in [(false, [0, 1, 2, 3]), (true, [3, 2, 1, 0])] {
        let mut originals = Originals::new(payloads[0], 0);
        for (index, payload) in payloads.iter().enumerate().skip(1) {
            originals.push(payload, index as u64);
        }
        if reverse {
            assert!(originals.order_for_send(None));
        }
        for (packet, index) in originals.packets.iter().zip(expected) {
            let packet = packet.as_ref().unwrap();
            assert_eq!(&*packet.payload, payloads[index]);
            assert_eq!(packet.packet_number, index as u64);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn default_initial_reorder_keeps_fifo_beyond_the_packet_number_window() {
    let budget = QuicReorderBudget::default()
        .with_inter_send_delay_ms(20)
        .unwrap();
    for (last, reorder, expected) in [(134, true, [134, 8]), (135, false, [8, 135])] {
        let mut originals = Originals::new(b"first", 8);
        originals.push(b"second", last);
        let timer = Box::pin(sleep_until(Instant::now() + Duration::from_secs(1)));
        let queue = SendQueue::new(originals, timer, true, budget);
        let actual: [u64; 2] = std::array::from_fn(|index| {
            queue.originals.packets[index]
                .as_ref()
                .unwrap()
                .packet_number
        });
        assert_eq!(actual, expected);
        assert_eq!(queue.reordered, reorder);
        assert_eq!(queue.pacing.is_some(), reorder);
    }
}

#[tokio::test(start_paused = true)]
async fn staged_initial_reorder_projects_order_and_paces_only_committed_flights() {
    let budget = QuicReorderBudget::default()
        .with_max_initial_datagrams(4)
        .unwrap()
        .with_initial_order(&[4, 1, 3, 2])
        .unwrap()
        .with_inter_send_delay_ms(20)
        .unwrap();
    let originals = |last| {
        let mut originals = Originals::new(b"first", 0);
        originals.push(b"second", 1);
        originals.push(b"third", last);
        originals
    };
    let timer = || Box::pin(sleep_until(Instant::now() + Duration::from_secs(1)));
    let order = |queue: &SendQueue| -> [u64; 3] {
        std::array::from_fn(|index| {
            queue.originals.packets[index]
                .as_ref()
                .unwrap()
                .packet_number
        })
    };
    let mut queue = SendQueue::new(originals(126), timer(), true, budget);
    assert!(queue.reordered);
    assert_eq!(order(&queue), [0, 126, 1]);
    let pacing = queue.pacing.as_mut().unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pacing.poll(&mut cx).is_ready());
    pacing.accepted();
    tokio::time::advance(Duration::from_millis(19)).await;
    assert!(pacing.poll(&mut cx).is_pending());
    std::future::poll_fn(|cx| pacing.poll(cx)).await;

    for (validated, last) in [(false, 126), (true, 127)] {
        let queue = SendQueue::new(originals(last), timer(), validated, budget);
        assert_eq!(order(&queue), [0, 1, last]);
        assert!(!queue.reordered);
        assert!(queue.pacing.is_none());
    }
    let identity = budget.with_initial_order(&[4, 1, 2, 3]).unwrap();
    let queue = SendQueue::new(originals(126), timer(), true, identity);
    assert_eq!(order(&queue), [0, 1, 126]);
    assert!(!queue.reordered);
    assert!(queue.pacing.is_some());
}
