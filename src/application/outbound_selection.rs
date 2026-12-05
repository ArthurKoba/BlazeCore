//! Reuse successful HTTPS evidence only while its destination is still eligible.
use std::time::{Duration, Instant};

const SUCCESS_TTL: Duration = Duration::from_secs(300);
const RETRY_DELAY: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
pub struct Winner<A> {
    pub address: A,
    pub index: usize,
}

#[derive(Clone, Copy)]
pub enum Retry<A> {
    Hold,
    Exhausted(A),
}

pub struct Selection<A> {
    winner: Option<(Winner<A>, Instant)>,
    retry: Option<(Retry<A>, Instant)>,
}

impl<A> Default for Selection<A> {
    fn default() -> Self {
        Self {
            winner: None,
            retry: None,
        }
    }
}

impl<A: Copy + Eq> Selection<A> {
    pub fn winner(&self, eligible: &[A], now: Instant) -> Option<Winner<A>> {
        let (winner, expires) = self.winner?;
        (now < expires && eligible.contains(&winner.address)).then_some(winner)
    }

    pub fn retry(&self, now: Instant) -> Option<Retry<A>> {
        let (retry, until) = self.retry?;
        (now < until).then_some(retry)
    }

    pub fn defer_retry(&mut self, now: Instant) {
        self.retry = Some((Retry::Hold, now + RETRY_DELAY));
    }

    pub fn record_exhaustion(&mut self, address: A, now: Instant) {
        self.retry = Some((Retry::Exhausted(address), now + RETRY_DELAY));
    }

    pub fn clear_retry(&mut self) {
        self.retry = None;
    }

    pub fn record_success(&mut self, winner: Winner<A>, now: Instant) {
        self.winner = Some((winner, now + SUCCESS_TTL));
        self.clear_retry();
    }
}
