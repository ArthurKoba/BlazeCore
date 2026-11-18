/// BBR profiles used by Xray for QUIC.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BbrProfile {
    /// Shorter startup and tighter flight and recovery budgets.
    Conservative,
    /// The default Xray profile.
    #[default]
    Standard,
    /// Extended startup and allowance for batched acknowledgements.
    Aggressive,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Settings {
    pub startup_gain: f64,
    pub startup_window_gain: f64,
    pub probe_window_gain: f64,
    pub startup_rounds: u64,
    pub drain_to_target: bool,
    pub aggregate_startup: bool,
    pub clear_aggregation_on_gain: bool,
}

impl BbrProfile {
    pub(super) fn settings(self) -> Settings {
        match self {
            Self::Conservative => Settings {
                startup_gain: 2.25,
                startup_window_gain: 1.75,
                probe_window_gain: 1.75,
                startup_rounds: 2,
                drain_to_target: true,
                aggregate_startup: false,
                clear_aggregation_on_gain: false,
            },
            Self::Standard => Settings {
                startup_gain: 2.885,
                startup_window_gain: 2.0,
                probe_window_gain: 2.0,
                startup_rounds: 3,
                drain_to_target: false,
                aggregate_startup: false,
                clear_aggregation_on_gain: false,
            },
            Self::Aggressive => Settings {
                startup_gain: 3.0,
                startup_window_gain: 2.25,
                probe_window_gain: 2.5,
                startup_rounds: 4,
                drain_to_target: false,
                aggregate_startup: true,
                clear_aggregation_on_gain: true,
            },
        }
    }
}

pub(super) const QUINN_DEFAULT: Settings = Settings {
    startup_gain: 2.885_f32 as f64,
    startup_window_gain: 2.885_f32 as f64,
    probe_window_gain: 2.0,
    startup_rounds: 3,
    drain_to_target: true,
    aggregate_startup: true,
    clear_aggregation_on_gain: true,
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::super::{Bbr, BbrConfig};
    use super::BbrProfile;
    use crate::Instant;
    use crate::congestion::{Controller, Pacing};

    #[test]
    fn xray_bbr_profiles_change_startup_probe_and_pacing() {
        let now = Instant::now();
        for (profile, rounds, startup_gain, startup_window, probe_window) in [
            (BbrProfile::Conservative, 2, 2.25, 1.75, 1.75),
            (BbrProfile::Standard, 3, 2.885, 2.0, 2.0),
            (BbrProfile::Aggressive, 4, 3.0, 2.25, 2.5),
        ] {
            let mut config = BbrConfig::default();
            config.profile(profile);
            let mut bbr = Bbr::new(Arc::new(config), 1250);
            assert_eq!(bbr.initial_window(), 32 * 1250);
            assert_eq!(bbr.pacing_gain, startup_gain);
            assert_eq!(bbr.cwnd_gain, startup_window);
            bbr.on_paced_send(now, 100_000);
            assert!(matches!(bbr.pacing(now, 1250), Pacing::WaitUntil(_)));
            bbr.bw_at_last_round = 100;
            for _ in 1..rounds {
                bbr.check_if_full_bw_reached(false);
                assert!(!bbr.is_at_full_bandwidth);
            }
            bbr.check_if_full_bw_reached(false);
            assert!(bbr.is_at_full_bandwidth);
            bbr.enter_probe_bandwidth_mode(now);
            assert_eq!(bbr.cwnd_gain, probe_window);
        }
    }

    #[test]
    fn xray_bbr_aggressive_profile_counts_ack_bursts_in_startup() {
        let mut config = BbrConfig::default();
        config.profile(BbrProfile::Aggressive);
        let mut bbr = Bbr::new(Arc::new(config), 1200);
        bbr.acked_bytes = bbr.initial_window();
        bbr.cwnd = bbr.get_target_cwnd(bbr.cwnd_gain);
        let target = bbr.cwnd;
        bbr.calculate_cwnd(50, 100);
        assert_eq!(bbr.cwnd, target + 50);
    }

    #[test]
    fn xray_bbr_conservative_reweights_aggregation_on_bandwidth_growth() {
        use super::super::{AckAggregationState, AckObservation};
        use crate::Duration;

        let now = Instant::now();
        let mut state = AckAggregationState::default();
        let sample = AckObservation {
            elapsed: Duration::from_secs(1),
            bytes: 1500,
        };
        state.max_ack_height.record(1, sample.excess(1000), sample);
        assert_eq!(state.max_ack_height.get(), 500);
        state.update_ack_aggregation_bytes(0, now, 2, 1400, true, true);
        assert_eq!(state.max_ack_height.get(), 100);
        state.update_ack_aggregation_bytes(0, now, 3, 2000, true, true);
        assert_eq!(state.max_ack_height.get(), 0);
    }

    #[test]
    fn xray_bbr_uses_the_previous_peak_for_ack_aggregation_during_bandwidth_drop() {
        use super::super::delivery::{Feedback, RateSample};
        use crate::Duration;

        let now = Instant::now();
        let mut config = BbrConfig::default();
        config.profile(BbrProfile::Standard);
        let mut controller = Bbr::new(Arc::new(config), 1250);
        controller.is_at_full_bandwidth = true;
        controller.round_count = 11;
        controller.max_sent_packet_number = 1;
        controller.min_rtt = Duration::from_millis(20);
        controller
            .max_bandwidth
            .record_delivery_rate(1, 2_000_000, false);
        controller.ack_aggregation.aggregation_epoch_start_time = Some(now);
        controller.ack_aggregation.aggregation_epoch_bytes = 15_000;
        controller.enter_probe_bandwidth_mode(now);

        controller.apply_delivery_feedback(
            now + Duration::from_millis(10),
            23_750,
            Feedback {
                acked_bytes: 1250,
                last_acked: Some(1),
                max_rate: Some(RateSample {
                    bytes_per_second: 1_000_000,
                    app_limited: false,
                }),
                ..Feedback::default()
            },
        );
        assert_eq!(controller.max_bandwidth.get_estimate(), 1_000_000);
        // In this event 2 MB/s still sets the 20,000-byte threshold.
        // The previous 15,000 bytes end the old epoch without a burst.
        assert_eq!(controller.ack_aggregation.max_ack_height.get(), 0);
        assert_eq!(controller.ack_aggregation.aggregation_epoch_bytes, 1250);
        assert_eq!(controller.window(), 40_000);
    }

    #[test]
    fn xray_bbr_applies_acked_and_lost_bytes_in_one_feedback_event() {
        use super::super::RecoveryState;
        use crate::Duration;

        let now = Instant::now();
        let mut config = BbrConfig::default();
        config.profile(BbrProfile::Standard);
        let mut bbr = Bbr::new(Arc::new(config), 1200);
        bbr.is_at_full_bandwidth = true;
        bbr.enter_probe_bandwidth_mode(now);
        bbr.on_data_packet_sent(now, 0, 1200, 0);
        bbr.on_data_packet_sent(now, 1, 1200, 1200);
        bbr.on_data_packet_sent(now, 2, 1200, 2400);

        let received_at = now + Duration::from_millis(20);
        bbr.on_data_feedback_start(3600);
        bbr.on_data_packet_acked(received_at, 0);
        bbr.on_data_packet_acked(received_at, 2);
        bbr.on_data_packet_removed(1, 1200);
        assert_eq!(bbr.acked_bytes, 0);
        bbr.on_data_feedback_end(received_at, 0);

        assert_eq!(bbr.acked_bytes, 2400);
        assert_eq!(bbr.recovery_state, RecoveryState::Conservation);
        assert_eq!(bbr.round_count, 1);
        assert_eq!(bbr.profile_in_flight_at_send, 3600);
        assert_eq!(bbr.min_rtt, Duration::from_millis(20));
    }

    #[test]
    fn xray_bbr_probe_rtt_remembers_a_round_before_its_deadline() {
        use super::super::Mode;
        use crate::Duration;

        let now = Instant::now();
        let mut config = BbrConfig::default();
        config.profile(BbrProfile::Standard);
        let mut bbr = Bbr::new(Arc::new(config), 1200);
        bbr.maybe_enter_or_exit_probe_rtt(now, false, 0, true);
        assert_eq!(bbr.mode, Mode::ProbeRtt);
        bbr.maybe_enter_or_exit_probe_rtt(now + Duration::from_millis(50), true, 0, false);
        assert_eq!(bbr.mode, Mode::ProbeRtt);
        bbr.maybe_enter_or_exit_probe_rtt(now + Duration::from_millis(210), false, 0, false);
        assert_eq!(bbr.mode, Mode::Startup);
    }

    #[test]
    fn xray_bbr_diagnostics_report_start_feedback_and_mtu() {
        use std::cell::RefCell;

        use crate::{
            Duration,
            congestion::{BbrDiagnostic, ControllerFactory},
        };

        thread_local! {
            static REPORTS: RefCell<Vec<BbrDiagnostic>> = const { RefCell::new(Vec::new()) };
        }

        let now = Instant::now();
        let mut config = BbrConfig::default();
        config.profile(BbrProfile::Aggressive);
        config.diagnostics(|sample| REPORTS.with_borrow_mut(|reports| reports.push(sample)));
        let mut controller = Arc::new(config).build(now, 1250);
        controller.on_data_packet_sent(now, 1, 1250, 0);
        let ack_now = now + Duration::from_millis(10);
        controller.on_data_feedback_start(1250);
        controller.on_data_packet_acked(ack_now, 1);
        controller.on_data_feedback_end(ack_now, 0);
        controller.on_mtu_update(1280);

        REPORTS.with_borrow(|reports| {
            let [start, feedback, mtu] = reports.as_slice() else {
                panic!("expected three reports, got {reports:?}");
            };
            assert_eq!(
                (start.event, start.profile, start.phase),
                ("start", Some(BbrProfile::Aggressive), "STARTUP")
            );
            assert_eq!(feedback.event, "feedback");
            assert_eq!(feedback.acked_bytes, 1250);
            assert_eq!(feedback.min_rtt, Duration::from_millis(10));
            assert!(feedback.pacing_bits_per_second > 0);
            assert_eq!((mtu.event, mtu.mtu), ("mtu", 1280));
        });
    }

    #[test]
    fn xray_bbr_replays_startup_with_transport_rtt_ack_and_loss() {
        use crate::{Duration, connection::RttEstimator};

        let now = Instant::now();
        let mut rtt = RttEstimator::new(Duration::from_millis(100));
        rtt.update(Duration::ZERO, Duration::from_millis(20));
        rtt.update(Duration::ZERO, Duration::from_millis(100));
        assert_eq!(rtt.get(), Duration::from_millis(30));
        // 32 datagrams at a 20 ms minimum RTT, multiplied by each startup gain.
        for (profile, initial_pacing_bps) in [
            (BbrProfile::Conservative, 36_000_000),
            (BbrProfile::Standard, 46_160_000),
            (BbrProfile::Aggressive, 48_000_000),
        ] {
            let mut config = BbrConfig::default();
            config.profile(profile);
            let mut controller = Bbr::new(Arc::new(config), 1250);
            controller.on_rtt_sample(&rtt);
            assert_eq!(controller.metrics().pacing_rate, Some(initial_pacing_bps));
            assert_eq!(controller.window(), 40_000);

            for number in 0..4 {
                controller.on_data_packet_sent(
                    now + Duration::from_millis(number),
                    number,
                    1250,
                    1250 * number,
                );
            }
            let received = now + Duration::from_millis(30);
            controller.on_data_feedback_start(5000);
            controller.on_data_packet_acked(received, 0);
            controller.on_data_packet_acked(received, 3);
            controller.on_data_packet_removed(1, 1250);
            controller.on_data_feedback_end(received, 1250);
            assert_eq!(controller.window(), 42_500);
            assert_eq!(controller.metrics().pacing_rate, Some(16_000_000));
            assert_eq!(controller.min_rtt, Duration::from_millis(27));
            assert_eq!(controller.max_bandwidth.get_estimate(), 83_333);

            let reordered = received + Duration::from_millis(1);
            controller.on_data_feedback_start(1250);
            controller.on_data_packet_acked(reordered, 2);
            controller.on_data_feedback_end(reordered, 0);
            assert_eq!(controller.round_count, 1);
            assert_eq!(controller.window(), 43_750);
            assert_eq!(controller.metrics().pacing_rate, Some(16_000_000));
            assert_eq!(controller.max_bandwidth.get_estimate(), 120_967);

            // Empty the 10-packet bucket. At 2 MB/s the 1250-byte deficit
            // refills in 625 microseconds, but pacing waits at least 1 ms.
            controller.on_paced_send(reordered, 12_500);
            let Pacing::WaitUntil(deadline) = controller.pacing(reordered, 1250) else {
                panic!("expected a pacing deadline");
            };
            assert_eq!(deadline, reordered + Duration::from_millis(1));
        }
    }

    #[test]
    fn xray_bbr_conservative_reduces_overshoot_after_the_initial_window() {
        use crate::Duration;

        let mut config = BbrConfig::default();
        config.profile(BbrProfile::Conservative);
        let mut controller = Bbr::new(Arc::new(config), 1250);
        controller.pacing_rate = 4_000_000;
        controller.transport_min_rtt = Duration::from_millis(20);
        controller.loss_state.lost_bytes = 40_000;
        controller.reduce_startup_overshoot(300_000);
        assert_eq!(controller.pacing_rate, 4_000_000);

        controller.loss_state.lost_bytes = 1;
        controller.reduce_startup_overshoot(300_000);
        assert_eq!(controller.pacing_rate, 2_000_000);
        assert!(controller.overshoot_loss_bytes.is_none());
    }

    #[test]
    fn xray_bbr_probe_rtt_uses_the_fixed_packet_buffer_headroom() {
        use crate::Duration;

        let now = Instant::now();
        let mut config = BbrConfig::default();
        config.profile(BbrProfile::Standard);
        let mut controller = Bbr::new(Arc::new(config), 1250);
        controller.maybe_enter_or_exit_probe_rtt(now, false, 6452, true);
        assert_eq!(controller.window(), 5000);
        assert_eq!(controller.exit_probe_rtt_at, None);

        let drained_at = now + Duration::from_millis(1);
        controller.maybe_enter_or_exit_probe_rtt(drained_at, false, 6451, false);
        assert_eq!(
            controller.exit_probe_rtt_at,
            Some(drained_at + Duration::from_millis(200))
        );
    }

    #[test]
    fn xray_bbr_replays_drain_and_the_probe_bandwidth_gain_cycle() {
        use super::super::Mode;
        use crate::Duration;

        let now = Instant::now();
        // At 1 MB/s and 20 ms min RTT, Xray's target BDP is 20,000 B.
        for (profile, drain_rate, drain_cwnd, probe_cwnd) in [
            (BbrProfile::Conservative, 444_444, 35_000, 35_000),
            (BbrProfile::Standard, 346_620, 40_000, 40_000),
            (BbrProfile::Aggressive, 333_333, 41_250, 42_500),
        ] {
            let mut config = BbrConfig::default();
            config.profile(profile);
            let mut controller = Bbr::new(Arc::new(config), 1250);
            controller.min_rtt = Duration::from_millis(20);
            controller.bw_at_last_round = 1_000_000;
            controller
                .max_bandwidth
                .record_delivery_rate(1, 1_000_000, false);
            controller.round_wo_bw_gain = profile.settings().startup_rounds - 1;

            model_feedback(&mut controller, now, 30_000, Some(0), 1250, 0);
            assert_eq!(controller.mode, Mode::Drain);
            assert_eq!(
                (controller.pacing_rate, controller.window()),
                (drain_rate, drain_cwnd)
            );

            let probe_at = now + Duration::from_millis(20);
            controller.max_sent_packet_number = 1;
            model_feedback(&mut controller, probe_at, 20_000, Some(1), 1250, 0);
            assert_eq!(controller.mode, Mode::ProbeBw);
            assert_eq!(controller.window(), probe_cwnd);
            assert_ne!(controller.current_cycle_offset, 1);

            // Choose the legal 1.25 starting gain so the replay is deterministic.
            controller.current_cycle_offset = 0;
            controller.pacing_gain = 1.25;
            let above_bdp_rate = if profile == BbrProfile::Conservative {
                750_000
            } else {
                1_000_000
            };
            for (offset_ms, remaining, expected_rate) in [
                (20, 23_750, 1_250_000),
                (21, 23_749, 1_250_000),
                (22, 23_750, 750_000),
                (43, 21_000, above_bdp_rate),
                (44, 20_000, 1_000_000),
            ] {
                let time = probe_at + Duration::from_millis(offset_ms);
                controller.max_sent_packet_number = offset_ms;
                model_feedback(&mut controller, time, remaining, Some(offset_ms), 1250, 0);
                assert_eq!(
                    controller.pacing_rate, expected_rate,
                    "{profile:?} at {offset_ms} ms"
                );
            }
        }
    }

    #[test]
    fn xray_bbr_replays_recovery_conservation_growth_and_exit() {
        use super::super::RecoveryState;
        use crate::Duration;

        let now = Instant::now();
        let mut config = BbrConfig::default();
        config.profile(BbrProfile::Standard);
        let mut controller = Bbr::new(Arc::new(config), 1250);
        controller.min_rtt = Duration::from_millis(20);
        controller
            .max_bandwidth
            .record_delivery_rate(1, 1_000_000, false);
        controller.is_at_full_bandwidth = true;
        controller.enter_probe_bandwidth_mode(now);

        for (round, last_sent, ack, acked, lost, remaining, state, window) in [
            (
                1,
                3,
                Some(1),
                1250,
                1250,
                25_000,
                RecoveryState::Conservation,
                26_250,
            ),
            (
                2,
                3,
                None,
                0,
                1250,
                23_750,
                RecoveryState::Conservation,
                25_000,
            ),
            (
                3,
                6,
                Some(4),
                2500,
                1250,
                21_000,
                RecoveryState::Growth,
                26_250,
            ),
            (
                4,
                6,
                Some(6),
                1250,
                0,
                20_000,
                RecoveryState::Growth,
                27_500,
            ),
            (
                5,
                7,
                Some(7),
                1250,
                0,
                20_000,
                RecoveryState::NotInRecovery,
                40_000,
            ),
        ] {
            controller.max_sent_packet_number = last_sent;
            model_feedback(
                &mut controller,
                now + Duration::from_millis(25 * round),
                remaining,
                ack,
                acked,
                lost,
            );
            assert_eq!(controller.recovery_state, state, "feedback {round}");
            assert_eq!(controller.window(), window, "feedback {round}");
        }
    }

    fn model_feedback(
        controller: &mut Bbr,
        now: Instant,
        remaining: u64,
        last_acked: Option<u64>,
        acked_bytes: u64,
        lost_bytes: u64,
    ) {
        use super::super::delivery::Feedback;

        controller.on_data_feedback_start(remaining + acked_bytes + lost_bytes);
        controller.apply_delivery_feedback(
            now,
            remaining,
            Feedback {
                last_acked,
                acked_bytes,
                lost_bytes,
                ..Feedback::default()
            },
        );
    }

    #[test]
    fn xray_bbr_rounds_bdp_before_gain_and_rescales_minimum_window_at_mtu_change() {
        use crate::Duration;

        let mut config = BbrConfig::default();
        config.profile(BbrProfile::Conservative);
        let mut controller = Bbr::new(Arc::new(config), 1250);
        controller.min_rtt = Duration::from_nanos(10_999);
        controller
            .max_bandwidth
            .record_delivery_rate(1, 1_000_050_000, false);
        assert_eq!(controller.get_target_cwnd(1.75), 19_248);

        controller.cwnd = controller.min_cwnd;
        controller.recovery_window = u64::MAX;
        controller.on_mtu_update(1280);
        assert_eq!(controller.initial_window(), 40_960);
        assert_eq!(controller.cwnd, 5120);
        assert_eq!(controller.recovery_window, 25_600_000);
    }

    #[test]
    fn xray_bbr_loss_without_an_ack_leaves_the_recovery_state_unchanged() {
        use super::super::RecoveryState;
        use crate::Duration;

        let now = Instant::now();
        let mut config = BbrConfig::default();
        config.profile(BbrProfile::Standard);
        let mut controller = Bbr::new(Arc::new(config), 1250);
        controller.is_at_full_bandwidth = true;
        controller.enter_probe_bandwidth_mode(now);
        controller.on_data_packet_sent(now, 0, 1250, 0);
        controller.on_data_packet_sent(now, 1, 1250, 1250);

        let loss_time = now + Duration::from_millis(20);
        controller.on_data_feedback_start(2500);
        controller.on_data_packet_removed(0, 1250);
        controller.on_data_feedback_end(loss_time, 1250);
        assert_eq!(controller.recovery_state, RecoveryState::NotInRecovery);
        assert_eq!(controller.round_count, 0);

        controller.on_data_packet_sent(loss_time, 2, 1250, 1250);
        controller.on_data_feedback_start(2500);
        let ack_time = loss_time + Duration::from_millis(10);
        controller.on_data_packet_acked(ack_time, 2);
        controller.on_data_packet_removed(1, 1250);
        controller.on_data_feedback_end(ack_time, 0);
        assert_eq!(controller.recovery_state, RecoveryState::Conservation);
        assert_eq!(controller.round_count, 1);
    }
}
