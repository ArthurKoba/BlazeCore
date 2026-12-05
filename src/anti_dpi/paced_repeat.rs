use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use blazecore_domain::anti_dpi::{DatagramStrategy, QuicRepeatBudget};
use tokio::time::{Instant, Sleep, sleep_until};

use crate::async_stream::AsyncMessageStream;

use super::{NoteEvent, note_udp, send_udp_repeat};

const MAX_QUEUED_DATAGRAMS: usize = QuicRepeatBudget::MAX_INITIAL_DATAGRAMS as usize;
const MAX_QUEUED_DATAGRAM_BYTES: usize = 4096;

struct PendingCopies {
    payload: Box<[u8]>,
    remaining: u8,
    ready_at: Instant,
    deadline: Instant,
}

/// Optional copies driven only by the reader after checking the peer socket.
pub(super) struct PacedRepeats {
    queue: VecDeque<PendingCopies>,
    delay: Duration,
    next_attempt: Option<Instant>,
    timer: Option<Pin<Box<Sleep>>>,
    reader: Option<Waker>,
    original_pending: bool,
    closed: bool,
}

impl PacedRepeats {
    pub(super) fn for_strategy(strategy: DatagramStrategy) -> Option<Box<Self>> {
        let delay = strategy.repeat_delay()?;
        Some(Box::new(Self {
            queue: VecDeque::new(),
            delay: Duration::from_millis(u64::from(delay.as_millis())),
            next_attempt: None,
            timer: None,
            reader: None,
            original_pending: false,
            closed: false,
        }))
    }

    pub(super) fn enqueue(
        &mut self,
        payload: &[u8],
        copies: u8,
        accepted_at: Instant,
        deadline: Instant,
    ) -> Option<NoteEvent> {
        self.enqueue_with(
            payload.len(),
            || payload.into(),
            copies,
            accepted_at,
            deadline,
        )
    }

    pub(super) fn enqueue_owned(
        &mut self,
        payload: Box<[u8]>,
        copies: u8,
        accepted_at: Instant,
        deadline: Instant,
    ) -> Option<NoteEvent> {
        self.enqueue_with(payload.len(), || payload, copies, accepted_at, deadline)
    }

    fn enqueue_with(
        &mut self,
        payload_len: usize,
        payload: impl FnOnce() -> Box<[u8]>,
        copies: u8,
        accepted_at: Instant,
        deadline: Instant,
    ) -> Option<NoteEvent> {
        let ready_at = accepted_at + self.delay;
        // Eligible originals already obey the per-window count and payload bounds.
        if self.closed
            || self.queue.len() >= MAX_QUEUED_DATAGRAMS
            || payload_len > MAX_QUEUED_DATAGRAM_BYTES
        {
            return None;
        }
        if ready_at >= deadline {
            return Some(NoteEvent::RepeatExpired);
        }
        let wake = self.queue.is_empty();
        self.queue.push_back(PendingCopies {
            payload: payload(),
            remaining: copies,
            ready_at,
            deadline,
        });
        if wake && let Some(reader) = &self.reader {
            reader.wake_by_ref();
        }
        None
    }

    pub(super) fn original_polled(&mut self, result: &Poll<io::Result<()>>) {
        let was_pending = self.original_pending;
        self.original_pending = result.is_pending();
        if matches!(result, Poll::Ready(Err(_))) {
            self.cancel_copies();
        } else if was_pending
            && !self.original_pending
            && !self.queue.is_empty()
            && let Some(reader) = &self.reader
        {
            reader.wake_by_ref();
        }
    }

    pub(super) fn cancel_copies(&mut self) {
        self.queue.clear();
        self.timer = None;
    }

    pub(super) fn close(&mut self) {
        self.closed = true;
        self.cancel_copies();
        self.reader = None;
    }

    pub(super) fn poll_one(
        &mut self,
        stream: &mut dyn AsyncMessageStream,
        strategy: DatagramStrategy,
        remaining_bytes: Option<&mut u32>,
        cx: &mut Context<'_>,
    ) {
        if self.closed {
            return;
        }
        match &mut self.reader {
            Some(reader) => reader.clone_from(cx.waker()),
            None => self.reader = Some(cx.waker().clone()),
        }
        let Some(front) = self.queue.front() else {
            return;
        };
        let deadline = front.deadline;
        // A pending original owns the socket's write waker until it completes.
        // Wait on that original or expiry without polling the socket for a copy.
        let ready_at = if self.original_pending {
            deadline
        } else {
            self.next_attempt
                .map_or(front.ready_at, |next| next.max(front.ready_at))
                .min(deadline)
        };
        if Instant::now() < ready_at {
            self.park(ready_at, cx);
            return;
        }
        if Instant::now() >= deadline {
            self.cancel_copies();
            note_udp(stream, strategy, NoteEvent::RepeatExpired);
            return;
        }
        self.attempt_one(stream, strategy, remaining_bytes, cx);
    }

    fn park(&mut self, at: Instant, cx: &mut Context<'_>) {
        let timer = self.timer.get_or_insert_with(|| Box::pin(sleep_until(at)));
        if timer.deadline() != at {
            timer.as_mut().reset(at);
        }
        if timer.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
    }

    fn attempt_one(
        &mut self,
        stream: &mut dyn AsyncMessageStream,
        strategy: DatagramStrategy,
        remaining_bytes: Option<&mut u32>,
        cx: &mut Context<'_>,
    ) {
        let mut job = self.queue.pop_front().expect("a queued copy is due");
        let bytes = job.payload.len() as u32;
        if remaining_bytes
            .as_deref()
            .is_some_and(|&remaining| bytes > remaining)
        {
            note_udp(stream, strategy, NoteEvent::RepeatPayloadBudget);
        } else {
            let sent = send_udp_repeat(stream, strategy, cx, &job.payload);
            self.next_attempt = Some(Instant::now() + self.delay);
            if sent {
                if let Some(remaining) = remaining_bytes {
                    *remaining -= bytes;
                }
                job.remaining -= 1;
                if job.remaining != 0 {
                    self.queue.push_front(job);
                }
            }
        }
        if self.queue.is_empty() {
            self.timer = None;
        } else {
            // Re-arm the next interval in a subsequent read poll.
            cx.waker().wake_by_ref();
        }
    }
}

#[cfg(test)]
mod tests {
    use blazecore_domain::anti_dpi::RepeatDelay;

    use super::*;

    #[test]
    fn paced_repeat_enqueue_reports_a_missed_deadline_without_queuing() {
        let delay = RepeatDelay::from_millis(20).unwrap();
        let budget = QuicRepeatBudget::default().with_repeat_delay(delay);
        let mut paced = PacedRepeats::for_strategy(DatagramStrategy::QuicInitialRepeat(budget))
            .expect("configured repeat delay");
        let accepted_at = Instant::now();
        let ready_at = accepted_at + Duration::from_millis(20);
        assert!(matches!(
            paced.enqueue(b"original", 2, accepted_at, ready_at),
            Some(NoteEvent::RepeatExpired)
        ));
        assert!(paced.queue.is_empty());

        let later = ready_at + Duration::from_millis(1);
        assert!(paced.enqueue(b"original", 2, accepted_at, later).is_none());
        assert_eq!(paced.queue.len(), 1);

        paced.close();
        assert!(
            paced
                .enqueue(b"original", 2, accepted_at, ready_at)
                .is_none()
        );
        assert!(paced.queue.is_empty());
    }
}
