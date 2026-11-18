use std::collections::{BTreeMap, VecDeque};

use super::bw_estimation::BandwidthEstimation;
use crate::{Duration, Instant};

// A profile can grow to 20,000 datagrams. Bound bookkeeping for trains of
// smaller packets too, even if byte-based congestion credit allows more.
const MAX_PENDING_SAMPLES: usize = 20_000;
const MAX_ACK_POINTS: usize = 256;

#[derive(Clone, Copy, Debug)]
struct AckPoint {
    time: Instant,
    bytes: u64,
}

#[derive(Clone, Copy, Debug)]
struct SendAnchor {
    sent_at: Instant,
    sent_bytes: u64,
    delivered: AckPoint,
}

#[derive(Clone, Debug)]
struct Packet {
    sent_at: Instant,
    size: u64,
    sent_bytes: u64,
    in_flight: u64,
    anchor: SendAnchor,
    app_limited: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct RateSample {
    pub(super) bytes_per_second: u64,
    pub(super) app_limited: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SendState {
    pub(super) number: u64,
    pub(super) in_flight: u64,
    pub(super) app_limited: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Feedback {
    pub(super) acked_bytes: u64,
    pub(super) lost_bytes: u64,
    pub(super) last_acked: Option<u64>,
    pub(super) last_state: Option<SendState>,
    pub(super) max_rate: Option<RateSample>,
    pub(super) min_rtt: Option<Duration>,
}

impl Feedback {
    fn record_state(&mut self, number: u64, packet: &Packet) {
        if self.last_state.is_none_or(|last| number > last.number) {
            self.last_state = Some(SendState {
                number,
                in_flight: packet.in_flight,
                app_limited: packet.app_limited,
            });
        }
    }

    fn record_rate(&mut self, rate: RateSample, rtt: Duration) {
        if self
            .max_rate
            .is_none_or(|peak| rate.bytes_per_second > peak.bytes_per_second)
        {
            self.max_rate = Some(rate);
        }
        if !rtt.is_zero() {
            self.min_rtt = Some(self.min_rtt.map_or(rtt, |current| current.min(rtt)));
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct DeliverySampler {
    pending: BTreeMap<u64, Packet>,
    total_sent: u64,
    total_acked: u64,
    last_ack: Option<SendAnchor>,
    app_limited_until: Option<u64>,
    conservative: Option<ConservativeAckPoints>,
    feedback: Feedback,
}

impl DeliverySampler {
    pub(super) fn new(conservative: bool) -> Self {
        Self {
            pending: BTreeMap::new(),
            total_sent: 0,
            total_acked: 0,
            last_ack: None,
            app_limited_until: None,
            conservative: conservative.then(ConservativeAckPoints::default),
            feedback: Feedback::default(),
        }
    }

    pub(super) fn mark_app_limited(&mut self, last_sent: u64) {
        self.app_limited_until = Some(last_sent);
    }

    pub(super) fn is_app_limited(&self) -> bool {
        self.app_limited_until.is_some()
    }

    pub(super) fn sent(&mut self, now: Instant, number: u64, size: u64, in_flight: u64) {
        if size == 0 {
            return;
        }
        self.total_sent += size;
        if in_flight == 0 || self.last_ack.is_none() {
            let delivered = AckPoint {
                time: now,
                bytes: self.total_acked,
            };
            self.last_ack = Some(SendAnchor {
                sent_at: now,
                sent_bytes: self.total_sent,
                delivered,
            });
            if let Some(points) = &mut self.conservative {
                points.reset(delivered);
            }
        }
        if self.pending.len() == MAX_PENDING_SAMPLES {
            self.pending.pop_first();
        }
        self.pending.insert(
            number,
            Packet {
                sent_at: now,
                size,
                sent_bytes: self.total_sent,
                in_flight: in_flight + size,
                anchor: self.last_ack.unwrap(),
                app_limited: self.is_app_limited(),
            },
        );
    }

    pub(super) fn acked(&mut self, now: Instant, number: u64) {
        self.feedback.last_acked =
            Some(self.feedback.last_acked.map_or(number, |pn| pn.max(number)));
        let Some(packet) = self.pending.remove(&number) else {
            return;
        };
        self.total_acked += packet.size;
        self.feedback.acked_bytes += packet.size;
        if self.app_limited_until.is_some_and(|end| number > end) {
            self.app_limited_until = None;
        }

        let delivered = AckPoint {
            time: now,
            bytes: self.total_acked,
        };
        self.last_ack = Some(SendAnchor {
            sent_at: packet.sent_at,
            sent_bytes: packet.sent_bytes,
            delivered,
        });
        let baseline = self
            .conservative
            .as_mut()
            .map_or(packet.anchor.delivered, |points| {
                points.record(delivered);
                points.select(packet.anchor.delivered)
            });
        if let Some(rate) = packet.rate(delivered, baseline) {
            self.feedback.record_state(number, &packet);
            self.feedback
                .record_rate(rate, now.saturating_duration_since(packet.sent_at));
        }
    }

    pub(super) fn remove(&mut self, number: u64, lost_bytes: u64) {
        self.feedback.lost_bytes += lost_bytes;
        if let Some(packet) = self.pending.remove(&number).filter(|_| lost_bytes != 0) {
            self.feedback.record_state(number, &packet);
        }
    }

    pub(super) fn feedback(&mut self) -> Feedback {
        std::mem::take(&mut self.feedback)
    }

    pub(super) fn start_ack_epoch(&mut self) {
        if let Some(points) = &mut self.conservative {
            points.start_epoch();
        }
    }

    pub(super) fn clear_packets(&mut self) {
        self.pending.clear();
        self.feedback = Feedback::default();
    }
}

impl Packet {
    fn rate(&self, delivered: AckPoint, baseline: AckPoint) -> Option<RateSample> {
        let send_elapsed = self.sent_at.saturating_duration_since(self.anchor.sent_at);
        let send_rate = BandwidthEstimation::bw_from_delta(
            self.sent_bytes - self.anchor.sent_bytes,
            send_elapsed,
        )
        .unwrap_or(u64::MAX);
        let ack_rate = BandwidthEstimation::bw_from_delta(
            delivered.bytes - baseline.bytes,
            delivered.time.saturating_duration_since(baseline.time),
        )?;
        Some(RateSample {
            bytes_per_second: send_rate.min(ack_rate),
            app_limited: self.app_limited,
        })
    }
}

#[derive(Clone, Debug, Default)]
struct ConservativeAckPoints {
    recent: [Option<AckPoint>; 2],
    epochs: VecDeque<AckPoint>,
}

impl ConservativeAckPoints {
    fn reset(&mut self, point: AckPoint) {
        self.recent = [None, Some(point)];
        self.epochs.clear();
        self.epochs.push_back(point);
    }

    fn record(&mut self, point: AckPoint) {
        if self.recent[1].is_some_and(|previous| point.time > previous.time) {
            self.recent[0] = self.recent[1];
        }
        self.recent[1] = Some(point);
    }

    fn start_epoch(&mut self) {
        let earlier = self.recent[0]
            .filter(|point| point.bytes != 0)
            .or(self.recent[1]);
        let Some(point) = earlier else {
            return;
        };
        if self
            .epochs
            .back()
            .is_some_and(|previous| previous.bytes == point.bytes)
        {
            return;
        }
        if self.epochs.len() == MAX_ACK_POINTS {
            self.epochs.pop_front();
        }
        self.epochs.push_back(point);
    }

    fn select(&mut self, anchor: AckPoint) -> AckPoint {
        while self
            .epochs
            .get(1)
            .is_some_and(|point| point.bytes <= anchor.bytes)
        {
            self.epochs.pop_front();
        }
        self.epochs.front().copied().unwrap_or(anchor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xray_bbr_samples_multiple_acks_at_the_same_timestamp() {
        for conservative in [false, true] {
            let mut sampler = DeliverySampler::new(conservative);
            let t = Instant::now();
            sampler.sent(t, 0, 1000, 0);
            sampler.sent(t + Duration::from_millis(1), 1, 1000, 1000);
            sampler.sent(t + Duration::from_millis(2), 2, 1000, 2000);
            sampler.remove(1, 1000);
            sampler.acked(t + Duration::from_millis(10), 0);
            sampler.acked(t + Duration::from_millis(10), 2);

            let feedback = sampler.feedback();
            assert_eq!(feedback.acked_bytes, 2000);
            assert_eq!(feedback.lost_bytes, 1000);
            assert_eq!(feedback.last_acked, Some(2));
            assert_eq!(feedback.max_rate.unwrap().bytes_per_second, 200_000);
            assert_eq!(feedback.min_rtt, Some(Duration::from_millis(8)));
            assert!(sampler.pending.is_empty());
        }
    }

    #[test]
    fn xray_bbr_records_app_limited_state_at_send_and_exits_on_new_ack() {
        let mut sampler = DeliverySampler::new(false);
        let t = Instant::now();
        sampler.sent(t, 5, 1000, 0);
        sampler.mark_app_limited(5);
        sampler.sent(t + Duration::from_millis(1), 6, 1000, 1000);
        sampler.acked(t + Duration::from_millis(10), 6);
        let feedback = sampler.feedback();
        assert!(feedback.max_rate.unwrap().app_limited);
        assert_eq!(
            feedback.last_state,
            Some(SendState {
                number: 6,
                in_flight: 2000,
                app_limited: true,
            })
        );
        assert!(!sampler.is_app_limited());
        sampler.remove(5, 0);
        assert!(sampler.pending.is_empty());
        assert_eq!(sampler.feedback().lost_bytes, 0);
    }

    #[test]
    fn xray_bbr_conservative_ack_epoch_uses_the_last_point_before_a_send() {
        let mut points = ConservativeAckPoints::default();
        let t = Instant::now();
        let a = AckPoint {
            time: t,
            bytes: 100,
        };
        let b = AckPoint {
            time: t + Duration::from_millis(1),
            bytes: 200,
        };
        let c = AckPoint {
            time: t + Duration::from_millis(2),
            bytes: 300,
        };
        points.reset(a);
        points.record(b);
        points.record(c);
        points.start_epoch();
        assert_eq!(points.select(a).time, a.time);
        assert_eq!(points.select(c).time, b.time);
    }
}
