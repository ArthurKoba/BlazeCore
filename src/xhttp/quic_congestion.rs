use std::{
    any::Any,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};

use quinn_proto::{
    RttEstimator,
    congestion::{
        BbrDiagnostic, Controller, ControllerFactory, ControllerMetrics, Pacing, RatePacer,
    },
};

const INITIAL_WINDOW: u64 = 10_240;
const LOSS_WINDOW: usize = 5;
const MIN_SAMPLES: u64 = 50;

pub(crate) struct BrutalConfig {
    pub rate: NonZeroU64,
    pub disable_loss_compensation: bool,
    pub debug: bool,
}

pub(crate) fn log_bbr_diagnostic(sample: BbrDiagnostic) {
    let level = if sample.event == "feedback" {
        log::Level::Trace
    } else {
        log::Level::Info
    };
    log::log!(
        level,
        "BBR {} profile={:?} phase={} round={} mtu_bytes={} min_rtt_us={} cwnd_bytes={} pacing_bps={} bandwidth_bps={} acked_bytes={} lost_bytes={} in_flight_bytes={}",
        sample.event,
        sample.profile,
        sample.phase,
        sample.round,
        sample.mtu,
        sample.min_rtt.as_micros(),
        sample.congestion_window,
        sample.pacing_bits_per_second,
        sample.bandwidth_bits_per_second,
        sample.acked_bytes,
        sample.lost_bytes,
        sample.in_flight,
    );
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        if self.debug {
            log::info!(
                "Brutal start send_bps={} mtu_bytes={} loss_compensation={}",
                self.rate.get().saturating_mul(8),
                mtu,
                !self.disable_loss_compensation,
            );
        }
        Box::new(Brutal::new(self, now, mtu))
    }
}

#[derive(Clone, Copy, Default)]
struct LossSample {
    second: u64,
    acked: u64,
    lost: u64,
}

#[derive(Clone)]
struct Brutal {
    config: Arc<BrutalConfig>,
    start: Instant,
    mtu: u64,
    rtt: Duration,
    samples: [LossSample; LOSS_WINDOW],
    ack_rate: f64,
    pacer: RatePacer,
    last_report: Option<Instant>,
}

impl Brutal {
    fn new(config: Arc<BrutalConfig>, now: Instant, mtu: u16) -> Self {
        Self {
            config,
            start: now,
            mtu: u64::from(mtu),
            rtt: Duration::ZERO,
            samples: Default::default(),
            ack_rate: 1.0,
            pacer: RatePacer::default(),
            last_report: None,
        }
    }

    fn sample(&mut self, now: Instant) -> &mut LossSample {
        let second = now.saturating_duration_since(self.start).as_secs();
        let sample = &mut self.samples[(second % LOSS_WINDOW as u64) as usize];
        if sample.second != second {
            *sample = LossSample {
                second,
                ..Default::default()
            };
        }
        sample
    }

    fn update_ack_rate(&mut self, now: Instant) {
        let second = now.saturating_duration_since(self.start).as_secs();
        let (acked, lost) = self
            .samples
            .iter()
            .filter(|entry| second.saturating_sub(entry.second) < LOSS_WINDOW as u64)
            .fold((0, 0), |(acked, lost), entry| {
                (acked + entry.acked, lost + entry.lost)
            });
        let total = acked + lost;
        self.ack_rate = if total < MIN_SAMPLES {
            1.0
        } else {
            (acked as f64 / total as f64).max(0.8)
        };
        self.report_samples(now, acked, lost);
    }

    fn report_samples(&mut self, now: Instant, acked: u64, lost: u64) {
        if !self.config.debug
            || !log::log_enabled!(log::Level::Info)
            || self
                .last_report
                .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(2))
        {
            return;
        }
        self.last_report = Some(now);
        log::info!(
            "Brutal feedback acked_packets={} lost_packets={} sample_packets={} ack_rate={:.3} rtt_us={} cwnd_bytes={} pacing_bps={}",
            acked,
            lost,
            acked + lost,
            self.ack_rate,
            self.rtt.as_micros(),
            self.window(),
            self.sending_rate().saturating_mul(8),
        );
    }

    fn sending_rate(&self) -> u64 {
        (self.config.rate.get() as f64 / self.ack_rate) as u64
    }

    fn pacing_rate(&self) -> NonZeroU64 {
        NonZeroU64::new(self.sending_rate()).unwrap_or(self.config.rate)
    }
}

impl Controller for Brutal {
    fn on_ack(&mut self, now: Instant, _: Instant, _: u64, _: bool, _: &RttEstimator) {
        if !self.config.disable_loss_compensation {
            self.sample(now).acked += 1;
        }
    }

    fn on_end_acks(&mut self, now: Instant, _: u64, _: bool, _: Option<u64>) {
        if !self.config.disable_loss_compensation {
            self.update_ack_rate(now);
        }
    }

    fn on_packets_lost(&mut self, now: Instant, count: u64) {
        if !self.config.disable_loss_compensation && count != 0 {
            self.sample(now).lost += count;
            self.update_ack_rate(now);
        }
    }

    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}

    fn on_rtt_update(&mut self, rtt: Duration) {
        self.rtt = rtt;
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = u64::from(mtu);
        if self.config.debug {
            log::info!("Brutal mtu mtu_bytes={mtu}");
        }
    }

    fn window(&self) -> u64 {
        if self.rtt.is_zero() {
            return INITIAL_WINDOW;
        }
        let window = (2.0 * self.rtt.as_secs_f64() * self.sending_rate() as f64) as u64;
        window.max(self.mtu)
    }

    fn can_send(&self, in_flight: u64, _: u64) -> bool {
        in_flight <= self.window()
    }

    fn pacing(&self, now: Instant, next_datagram: u64) -> Pacing {
        self.pacer
            .pacing(now, next_datagram, self.pacing_rate(), self.mtu)
    }

    fn on_paced_send(&mut self, now: Instant, bytes: u64) {
        let rate = self.pacing_rate();
        self.pacer.on_send(now, bytes, rate, self.mtu);
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.sending_rate().saturating_mul(8));
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brutal_paces_beyond_burst_and_expires_loss_samples() {
        let now = Instant::now();
        for disabled in [false, true] {
            let config = Arc::new(BrutalConfig {
                rate: NonZeroU64::new(120_000).unwrap(),
                disable_loss_compensation: disabled,
                debug: false,
            });
            let mut controller = Brutal::new(config, now, 1200);
            controller.on_rtt_update(Duration::from_millis(40));
            assert_eq!(controller.window(), 9600);
            controller.on_paced_send(now, 12_000);
            let Pacing::WaitUntil(deadline) = controller.pacing(now, 1200) else {
                panic!("expected the initial burst to be exhausted");
            };
            assert_eq!(deadline, now + Duration::from_millis(10));
            assert!(matches!(controller.pacing(deadline, 1200), Pacing::Ready));
            controller.on_packets_lost(now, 50);
            assert_eq!(
                controller.sending_rate(),
                if disabled { 120_000 } else { 150_000 }
            );
            controller.on_end_acks(now + Duration::from_secs(5), 0, false, None);
            assert_eq!(controller.sending_rate(), 120_000);
        }
    }
}
