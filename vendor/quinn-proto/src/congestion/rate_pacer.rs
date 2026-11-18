use std::num::NonZeroU64;

use crate::{Duration, Instant};

use super::Pacing;

/// Token bucket for controllers that choose a send rate in bytes per second.
#[derive(Clone, Debug, Default)]
pub struct RatePacer {
    last_send: Option<Instant>,
    remaining_credit: u64,
}

impl RatePacer {
    fn credit(&self, now: Instant, rate: u64, mtu: u64) -> u64 {
        // Four milliseconds at the desired rate or ten full datagrams.
        let burst = (rate / 250).max(mtu * 10);
        self.last_send.map_or(burst, |last| {
            let elapsed = now.saturating_duration_since(last).as_nanos();
            let refill = elapsed.saturating_mul(u128::from(rate)) / 1_000_000_000;
            (u128::from(self.remaining_credit) + refill).min(u128::from(burst)) as u64
        })
    }

    /// Compute whether the next datagram can be sent at the selected rate.
    pub fn pacing(&self, now: Instant, bytes: u64, rate: NonZeroU64, mtu: u64) -> Pacing {
        if self.credit(now, rate.get(), mtu) >= bytes {
            return Pacing::Ready;
        }
        let deficit = u128::from(bytes.saturating_sub(self.remaining_credit));
        let wait_ns = (deficit * 1_000_000_000).div_ceil(u128::from(rate.get()));
        let wait_ns = u64::try_from(wait_ns).unwrap_or(u64::MAX);
        let wait = Duration::from_nanos(wait_ns).max(Duration::from_millis(1));
        Pacing::WaitUntil(self.last_send.unwrap_or(now) + wait)
    }

    /// Debit the encoded packet bytes, including any transport overhead.
    pub fn on_send(&mut self, now: Instant, bytes: u64, rate: NonZeroU64, mtu: u64) {
        self.remaining_credit = self.credit(now, rate.get(), mtu).saturating_sub(bytes);
        self.last_send = Some(now);
    }
}
