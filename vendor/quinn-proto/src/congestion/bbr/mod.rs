use std::any::Any;
use std::fmt::Debug;
use std::num::NonZeroU64;
use std::sync::Arc;

use rand::{RngExt, SeedableRng};
use rand_pcg::Pcg32;

use crate::congestion::ControllerMetrics;
use crate::congestion::bbr::bw_estimation::BandwidthEstimation;
use crate::congestion::bbr::min_max::MinMax;
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

use super::{BASE_DATAGRAM_SIZE, Controller, ControllerFactory, Pacing, RatePacer};

mod bw_estimation;
mod delivery;
mod min_max;
mod profile;

use delivery::{DeliverySampler, Feedback};
pub use profile::BbrProfile;
use profile::{QUINN_DEFAULT, Settings};

/// Experimental! Use at your own risk.
///
/// Aims for reduced buffer bloat and improved performance over high bandwidth-delay product networks.
/// Based on google's quiche implementation <https://source.chromium.org/chromium/chromium/src/+/master:net/third_party/quiche/src/quic/core/congestion_control/bbr_sender.cc>
/// of BBR <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control>.
/// More discussion and links at <https://groups.google.com/g/bbr-dev>.
#[derive(Debug, Clone)]
pub struct Bbr {
    config: Arc<BbrConfig>,
    settings: Settings,
    rate_pacer: RatePacer,
    transport_min_rtt: Duration,
    overshoot_loss_bytes: Option<u64>,
    has_delivery_sample: bool,
    startup_loss_events: u64,
    startup_lost_bytes: u64,
    profile_in_flight_at_send: u64,
    current_mtu: u64,
    max_bandwidth: BandwidthEstimation,
    delivery: Option<Box<DeliverySampler>>,
    profile_last_sample_app_limited: bool,
    profile_min_rtt_stamp: Option<Instant>,
    acked_bytes: u64,
    mode: Mode,
    loss_state: LossState,
    recovery_state: RecoveryState,
    recovery_window: u64,
    is_at_full_bandwidth: bool,
    pacing_gain: f64,
    high_gain: f64,
    drain_gain: f64,
    cwnd_gain: f64,
    high_cwnd_gain: f64,
    last_cycle_start: Option<Instant>,
    current_cycle_offset: u8,
    init_cwnd: u64,
    min_cwnd: u64,
    prev_in_flight_count: u64,
    exit_probe_rtt_at: Option<Instant>,
    probe_rtt_round_passed: bool,
    probe_rtt_last_started_at: Option<Instant>,
    min_rtt: Duration,
    exiting_quiescence: bool,
    pacing_rate: u64,
    max_acked_packet_number: u64,
    max_sent_packet_number: u64,
    end_recovery_at_packet_number: u64,
    cwnd: u64,
    current_round_trip_end_packet_number: u64,
    round_count: u64,
    bw_at_last_round: u64,
    round_wo_bw_gain: u64,
    ack_aggregation: AckAggregationState,
    random_number_generator: Pcg32,
}

impl Bbr {
    fn report_diagnostic(&self, event: &'static str, acked_bytes: u64, lost_bytes: u64) {
        if let Some(report) = self.config.diagnostics {
            report(BbrDiagnostic {
                event,
                profile: self.config.profile,
                phase: self.mode.name(),
                round: self.round_count,
                mtu: self.current_mtu,
                min_rtt: self.min_rtt,
                congestion_window: self.window(),
                pacing_bits_per_second: self.effective_pacing_rate().get().saturating_mul(8),
                bandwidth_bits_per_second: self.max_bandwidth.get_estimate().saturating_mul(8),
                acked_bytes,
                lost_bytes,
                in_flight: self.prev_in_flight_count,
            });
        }
    }

    /// Construct a state using the given `config` and current time `now`
    pub fn new(config: Arc<BbrConfig>, current_mtu: u16) -> Self {
        let initial_window = config.window_for_mtu(current_mtu.into());
        let delivery = config
            .profile
            .map(|p| Box::new(DeliverySampler::new(p == BbrProfile::Conservative)));
        let settings = config.profile.map_or(QUINN_DEFAULT, BbrProfile::settings);
        let overshoot_loss_bytes = (config.profile == Some(BbrProfile::Conservative)).then_some(0);
        let drain_gain = if config.profile.is_some() {
            1.0 / settings.startup_gain
        } else {
            f64::from(1.0_f32 / settings.startup_gain as f32)
        };
        Self {
            config,
            settings,
            rate_pacer: RatePacer::default(),
            transport_min_rtt: Duration::ZERO,
            overshoot_loss_bytes,
            has_delivery_sample: false,
            startup_loss_events: 0,
            startup_lost_bytes: 0,
            profile_in_flight_at_send: 0,
            current_mtu: current_mtu as u64,
            max_bandwidth: BandwidthEstimation::default(),
            delivery,
            profile_last_sample_app_limited: false,
            profile_min_rtt_stamp: None,
            acked_bytes: 0,
            mode: Mode::Startup,
            loss_state: Default::default(),
            recovery_state: RecoveryState::NotInRecovery,
            recovery_window: 0,
            is_at_full_bandwidth: false,
            pacing_gain: settings.startup_gain,
            high_gain: settings.startup_gain,
            drain_gain,
            cwnd_gain: settings.startup_window_gain,
            high_cwnd_gain: settings.startup_window_gain,
            last_cycle_start: None,
            current_cycle_offset: 0,
            init_cwnd: initial_window,
            min_cwnd: calculate_min_window(current_mtu as u64),
            prev_in_flight_count: 0,
            exit_probe_rtt_at: None,
            probe_rtt_round_passed: false,
            probe_rtt_last_started_at: None,
            min_rtt: Default::default(),
            exiting_quiescence: false,
            pacing_rate: 0,
            max_acked_packet_number: 0,
            max_sent_packet_number: 0,
            end_recovery_at_packet_number: 0,
            cwnd: initial_window,
            current_round_trip_end_packet_number: 0,
            round_count: 0,
            bw_at_last_round: 0,
            round_wo_bw_gain: 0,
            ack_aggregation: AckAggregationState::default(),
            random_number_generator: Pcg32::from_rng(&mut rand::rng()),
        }
    }

    fn enter_startup_mode(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.high_gain;
        self.cwnd_gain = self.high_cwnd_gain;
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.cwnd_gain = self.settings.probe_window_gain;
        self.last_cycle_start = Some(now);
        // Pick a random offset for the gain cycle out of {0, 2..7} range. 1 is
        // excluded because in that case increased gain and decreased gain would not
        // follow each other.
        let mut rand_index = self
            .random_number_generator
            .random_range(0..K_PACING_GAIN.len() as u8 - 1);
        if rand_index >= 1 {
            rand_index += 1;
        }
        self.current_cycle_offset = rand_index;
        self.pacing_gain = K_PACING_GAIN[rand_index as usize];
    }

    fn update_recovery_state(&mut self, is_round_start: bool) {
        if self.config.profile.is_some() && !self.is_at_full_bandwidth {
            return;
        }
        // Exit recovery when there are no losses for a round.
        if self.loss_state.has_losses() {
            self.end_recovery_at_packet_number = self.max_sent_packet_number;
        }
        match self.recovery_state {
            // Enter conservation on the first loss.
            RecoveryState::NotInRecovery if self.loss_state.has_losses() => {
                self.recovery_state = RecoveryState::Conservation;
                // This will cause the |recovery_window| to be set to the
                // correct value in CalculateRecoveryWindow().
                self.recovery_window = 0;
                // Since the conservation phase is meant to be lasting for a whole
                // round, extend the current round as if it were started right now.
                self.current_round_trip_end_packet_number = self.max_sent_packet_number;
            }
            RecoveryState::Growth | RecoveryState::Conservation => {
                if self.recovery_state == RecoveryState::Conservation && is_round_start {
                    self.recovery_state = RecoveryState::Growth;
                }
                // Exit recovery if appropriate.
                if !self.loss_state.has_losses()
                    && self.max_acked_packet_number > self.end_recovery_at_packet_number
                {
                    self.recovery_state = RecoveryState::NotInRecovery;
                }
            }
            _ => {}
        }
    }

    fn update_gain_cycle_phase(&mut self, now: Instant, in_flight: u64) {
        let min_rtt = if self.config.profile.is_some() {
            self.profile_rtt()
        } else {
            self.min_rtt
        };
        // In most cases, the cycle is advanced after an RTT passes.
        let mut should_advance_gain_cycling = self
            .last_cycle_start
            .map(|last_cycle_start| now.duration_since(last_cycle_start) > min_rtt)
            .unwrap_or(false);
        // If the pacing gain is above 1.0, the connection is trying to probe the
        // bandwidth by increasing the number of bytes in flight to at least
        // pacing_gain * BDP.  Make sure that it actually reaches the target, as
        // long as there are no losses suggesting that the buffers are not able to
        // hold that much.
        if self.pacing_gain > 1.0
            && !self.loss_state.has_losses()
            && self.prev_in_flight_count < self.get_target_cwnd(self.pacing_gain)
        {
            should_advance_gain_cycling = false;
        }

        // If pacing gain is below 1.0, the connection is trying to drain the extra
        // queue which could have been incurred by probing prior to it.  If the
        // number of bytes in flight falls down to the estimated BDP value earlier,
        // conclude that the queue has been successfully drained and exit this cycle
        // early.
        if self.pacing_gain < 1.0 && in_flight <= self.get_target_cwnd(1.0) {
            should_advance_gain_cycling = true;
        }

        if should_advance_gain_cycling {
            self.current_cycle_offset = (self.current_cycle_offset + 1) % K_PACING_GAIN.len() as u8;
            self.last_cycle_start = Some(now);
            // Stay in low gain mode until the target BDP is hit.  Low gain mode
            // will be exited immediately when the target BDP is achieved.
            if self.settings.drain_to_target
                && self.pacing_gain < 1.0
                && K_PACING_GAIN[self.current_cycle_offset as usize] == 1.0
                && in_flight > self.get_target_cwnd(1.0)
            {
                return;
            }
            self.pacing_gain = K_PACING_GAIN[self.current_cycle_offset as usize];
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant, in_flight: u64) {
        if self.mode == Mode::Startup && self.is_at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = self.drain_gain;
            self.cwnd_gain = self.high_cwnd_gain;
        }
        if self.mode == Mode::Drain && in_flight <= self.get_target_cwnd(1.0) {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    fn is_min_rtt_expired(&self, now: Instant, app_limited: bool) -> bool {
        !app_limited
            && self
                .probe_rtt_last_started_at
                .map(|last| now.saturating_duration_since(last) > Duration::from_secs(10))
                .unwrap_or(true)
    }

    fn maybe_enter_or_exit_probe_rtt(
        &mut self,
        now: Instant,
        is_round_start: bool,
        bytes_in_flight: u64,
        min_rtt_expired: bool,
    ) {
        if min_rtt_expired && !self.exiting_quiescence && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            // Do not decide on the time to exit ProbeRtt until the
            // |bytes_in_flight| is at the target small value.
            self.exit_probe_rtt_at = None;
            self.probe_rtt_last_started_at = Some(now);
        }

        if self.mode == Mode::ProbeRtt {
            if let Some(delivery) = &mut self.delivery {
                delivery.mark_app_limited(self.max_sent_packet_number);
            }
            match self.exit_probe_rtt_at {
                None => {
                    // If the window has reached the appropriate size, schedule exiting
                    // ProbeRtt.  The CWND during ProbeRtt is
                    // kMinimumCongestionWindow, but we allow an extra packet since QUIC
                    // checks CWND before sending a packet.
                    if bytes_in_flight < self.get_probe_rtt_cwnd() + self.probe_rtt_headroom() {
                        const K_PROBE_RTT_TIME: Duration = Duration::from_millis(200);
                        self.exit_probe_rtt_at = Some(now + K_PROBE_RTT_TIME);
                        self.probe_rtt_round_passed = false;
                    }
                }
                Some(exit_time) => self.finish_probe_rtt(now, exit_time, is_round_start),
            }
        }

        self.exiting_quiescence = false;
    }

    fn finish_probe_rtt(&mut self, now: Instant, exit_time: Instant, round_start: bool) {
        let round_passed = if self.delivery.is_some() {
            self.probe_rtt_round_passed |= round_start;
            self.probe_rtt_round_passed
        } else {
            round_start
        };
        if round_passed && now >= exit_time {
            if self.delivery.is_some() {
                self.profile_min_rtt_stamp = Some(now);
            }
            if self.is_at_full_bandwidth {
                self.enter_probe_bandwidth_mode(now);
            } else {
                self.enter_startup_mode();
            }
        }
    }

    fn profile_rtt(&self) -> Duration {
        if !self.min_rtt.is_zero() {
            self.min_rtt
        } else if !self.transport_min_rtt.is_zero() {
            self.transport_min_rtt
        } else {
            Duration::from_millis(100)
        }
    }

    fn get_target_cwnd(&self, gain: f64) -> u64 {
        let bw = self.max_bandwidth.get_estimate();
        if self.config.profile.is_some() {
            // Xray rounds the bandwidth-delay product to whole bytes first.
            let bdp = estimated_bytes(self.profile_rtt(), bw);
            let target = (gain * bdp as f64) as u64;
            let target = if target == 0 {
                (gain * self.init_cwnd as f64) as u64
            } else {
                target
            };
            return target.max(self.min_cwnd);
        }

        let bdp = self.min_rtt.as_micros().saturating_mul(u128::from(bw));
        let bdpf = bdp as f64;
        let cwnd = ((gain * bdpf) / 1_000_000f64) as u64;
        // BDP estimate will be zero if no bandwidth samples are available yet.
        if cwnd == 0 {
            return self.init_cwnd;
        }
        cwnd.max(self.min_cwnd)
    }

    fn get_probe_rtt_cwnd(&self) -> u64 {
        const K_MODERATE_PROBE_RTT_MULTIPLIER: f64 = 0.75;
        if self.config.profile.is_none() {
            return self.get_target_cwnd(K_MODERATE_PROBE_RTT_MULTIPLIER);
        }
        self.min_cwnd
    }

    fn probe_rtt_headroom(&self) -> u64 {
        if self.config.profile.is_some() {
            // Xray uses the QUIC packet buffer size even before MTU discovery.
            1452
        } else {
            self.current_mtu
        }
    }

    fn calculate_pacing_rate(&mut self) {
        let bw = self.max_bandwidth.get_estimate();
        if bw == 0 {
            return;
        }
        let target_rate = (bw as f64 * self.pacing_gain) as u64;
        if self.is_at_full_bandwidth {
            self.pacing_rate = target_rate;
            return;
        }

        // Pace at the rate of initial_window / RTT as soon as RTT measurements are
        // available.
        if self.pacing_rate == 0 {
            let rtt = if self.config.profile.is_some() {
                self.transport_min_rtt
            } else {
                self.min_rtt
            };
            if let Some(rate) = BandwidthEstimation::bw_from_delta(self.init_cwnd, rtt) {
                self.pacing_rate = rate;
                return;
            }
        }

        self.reduce_startup_overshoot(target_rate);
        // Do not otherwise decrease the pacing rate during startup.
        if self.pacing_rate < target_rate {
            self.pacing_rate = target_rate;
        }
    }

    fn reduce_startup_overshoot(&mut self, target_rate: u64) {
        let Some(lost) = &mut self.overshoot_loss_bytes else {
            return;
        };
        *lost = lost.saturating_add(self.loss_state.lost_bytes);
        if self.pacing_rate > target_rate
            && *lost > 0
            && (self.has_delivery_sample || *lost > self.init_cwnd)
        {
            let floor = BandwidthEstimation::bw_from_delta(self.init_cwnd, self.transport_min_rtt)
                .unwrap_or_default();
            self.pacing_rate = target_rate.max(floor);
            self.overshoot_loss_bytes = None;
        }
    }

    fn effective_pacing_rate(&self) -> NonZeroU64 {
        let estimated = || {
            let base = BandwidthEstimation::bw_from_delta(self.init_cwnd, self.profile_rtt())
                .unwrap_or_default();
            (base as f64 * self.high_gain) as u64
        };
        let rate = if self.pacing_rate == 0 {
            estimated()
        } else {
            self.pacing_rate
        };
        NonZeroU64::new(rate.max(65536)).unwrap()
    }

    fn calculate_cwnd(&mut self, bytes_acked: u64, excess_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let mut target_window = self.get_target_cwnd(self.cwnd_gain);
        if self.is_at_full_bandwidth {
            // Add the max recently measured ack aggregation to CWND.
            target_window += self.ack_aggregation.max_ack_height.get();
        } else if self.settings.aggregate_startup {
            // Add the most recent excess acked.  Because CWND never decreases in
            // STARTUP, this will automatically create a very localized max filter.
            target_window += excess_acked;
        }
        // Instead of immediately setting the target CWND as the new one, BBR grows
        // the CWND towards |target_window| by only increasing it |bytes_acked| at a
        // time.
        if self.is_at_full_bandwidth {
            self.cwnd = target_window.min(self.cwnd + bytes_acked);
        } else if self.should_grow_startup_window(target_window) {
            // If the connection is not yet out of startup phase, do not decrease
            // the window.
            self.cwnd += bytes_acked;
        }

        // Enforce the limits on the congestion window.
        if self.cwnd < self.min_cwnd {
            self.cwnd = self.min_cwnd;
        }
        if self.config.profile.is_some() {
            self.cwnd = self.cwnd.min(self.current_mtu * 20_000);
        }
    }

    fn should_grow_startup_window(&self, target: u64) -> bool {
        self.acked_bytes < self.init_cwnd
            || if self.config.profile.is_some() {
                self.cwnd < target
            } else {
                (self.cwnd_gain as f32) < target as f32
            }
    }

    fn calculate_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64, in_flight: u64) {
        if !self.recovery_state.in_recovery() {
            return;
        }
        // Set up the initial recovery window.
        if self.recovery_window == 0 {
            self.recovery_window = self.min_cwnd.max(in_flight + bytes_acked);
            return;
        }

        // Remove losses from the recovery window, while accounting for a potential
        // integer underflow.
        if self.recovery_window >= bytes_lost {
            self.recovery_window -= bytes_lost;
        } else {
            // k_max_segment_size = current_mtu
            self.recovery_window = self.current_mtu;
        }
        // In CONSERVATION mode, just subtracting losses is sufficient.  In GROWTH,
        // release additional |bytes_acked| to achieve a slow-start-like behavior.
        if self.recovery_state == RecoveryState::Growth {
            self.recovery_window += bytes_acked;
        }

        // Sanity checks.  Ensure that we always allow to send at least an MSS or
        // |bytes_acked| in response, whichever is larger.
        self.recovery_window = self
            .recovery_window
            .max(in_flight + bytes_acked)
            .max(self.min_cwnd);
    }

    /// <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control#section-4.3.2.2>
    fn check_if_full_bw_reached(&mut self, app_limited: bool) {
        if app_limited {
            return;
        }
        let target = (self.bw_at_last_round as f64 * K_STARTUP_GROWTH_TARGET) as u64;
        let bw = self.max_bandwidth.get_estimate();
        if bw >= target {
            self.bw_at_last_round = bw;
            self.round_wo_bw_gain = 0;
            if self.settings.clear_aggregation_on_gain {
                self.ack_aggregation.max_ack_height.reset();
            }
            return;
        }

        self.round_wo_bw_gain += 1;
        if self.round_wo_bw_gain >= self.settings.startup_rounds
            || self.should_exit_startup_after_loss()
        {
            self.is_at_full_bandwidth = true;
        }
    }

    fn should_exit_startup_after_loss(&self) -> bool {
        if self.config.profile.is_none() {
            return self.recovery_state.in_recovery();
        }
        self.startup_loss_events >= 8
            && self.profile_in_flight_at_send != 0
            && self.startup_lost_bytes > self.profile_in_flight_at_send / 50
    }
}

impl Bbr {
    fn maybe_start_round(&mut self) -> bool {
        if self.current_round_trip_end_packet_number >= self.max_acked_packet_number
            && !(self.delivery.is_some() && self.round_count == 0)
        {
            return false;
        }
        self.current_round_trip_end_packet_number = self.max_sent_packet_number;
        self.round_count += 1;
        true
    }

    fn apply_delivery_feedback(&mut self, now: Instant, in_flight: u64, feedback: Feedback) {
        if feedback.last_acked.is_none() && feedback.lost_bytes == 0 {
            return;
        }
        self.acked_bytes += feedback.acked_bytes;
        self.loss_state.lost_bytes = feedback.lost_bytes;
        let round_start = self.update_profile_recovery(feedback.last_acked);
        self.profile_in_flight_at_send = 0;
        if let Some(state) = feedback.last_state {
            self.profile_last_sample_app_limited = state.app_limited;
            self.has_delivery_sample |= !state.app_limited;
            self.profile_in_flight_at_send = state.in_flight;
        }
        let peak = feedback.max_rate.map_or(0, |rate| rate.bytes_per_second);
        let excess_acked = self.profile_ack_aggregation(now, feedback.acked_bytes, peak);
        if let Some(rate) = feedback.max_rate {
            self.max_bandwidth.record_delivery_rate(
                self.round_count,
                rate.bytes_per_second,
                rate.app_limited,
            );
        }

        if !self.is_at_full_bandwidth && feedback.lost_bytes != 0 {
            self.startup_loss_events += 1;
            self.startup_lost_bytes += feedback.lost_bytes;
        }
        let rtt_expired = self.update_profile_min_rtt(now, feedback.min_rtt);
        let previous_phase = self.mode;
        self.update_phase(
            now,
            in_flight,
            round_start,
            self.profile_last_sample_app_limited,
            rtt_expired,
        );
        self.finish_feedback(in_flight, feedback.acked_bytes, excess_acked);
        let event = if previous_phase == self.mode {
            "feedback"
        } else {
            "phase"
        };
        self.report_diagnostic(event, feedback.acked_bytes, feedback.lost_bytes);
    }

    fn update_profile_recovery(&mut self, last_acked: Option<u64>) -> bool {
        let Some(number) = last_acked else {
            return false;
        };
        self.max_acked_packet_number = number;
        let round_start = self.maybe_start_round();
        self.update_recovery_state(round_start);
        round_start
    }

    fn update_profile_min_rtt(&mut self, now: Instant, sample: Option<Duration>) -> bool {
        let Some(sample) = sample else {
            return false;
        };
        let expired = self
            .profile_min_rtt_stamp
            .is_some_and(|stamp| now.saturating_duration_since(stamp) > Duration::from_secs(10));
        if expired || self.min_rtt.is_zero() || sample < self.min_rtt {
            self.min_rtt = sample;
            self.profile_min_rtt_stamp = Some(now);
        }
        expired
    }

    fn profile_ack_aggregation(&mut self, now: Instant, bytes: u64, peak: u64) -> u64 {
        if bytes == 0 {
            return 0;
        }
        let conservative = self.config.profile == Some(BbrProfile::Conservative);
        // Use the maximum from before the filter advances for this ACK event.
        let previous = self.max_bandwidth.get_estimate();
        let excess = self.ack_aggregation.update_ack_aggregation_bytes(
            bytes,
            now,
            self.round_count,
            previous.max(peak),
            conservative,
            conservative && peak > previous,
        );
        if excess == 0 {
            self.delivery.as_mut().unwrap().start_ack_epoch();
        }
        excess
    }

    fn update_phase(
        &mut self,
        now: Instant,
        in_flight: u64,
        round_start: bool,
        app_limited: bool,
        min_rtt_expired: bool,
    ) {
        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle_phase(now, in_flight);
        }
        if round_start {
            if !self.is_at_full_bandwidth {
                self.check_if_full_bw_reached(app_limited);
            }
            self.startup_loss_events = 0;
            self.startup_lost_bytes = 0;
        }
        self.maybe_exit_startup_or_drain(now, in_flight);
        self.maybe_enter_or_exit_probe_rtt(now, round_start, in_flight, min_rtt_expired);
    }

    fn finish_feedback(&mut self, in_flight: u64, bytes_acked: u64, excess_acked: u64) {
        self.calculate_pacing_rate();
        self.calculate_cwnd(bytes_acked, excess_acked);
        self.calculate_recovery_window(bytes_acked, self.loss_state.lost_bytes, in_flight);
        self.prev_in_flight_count = in_flight;
        self.loss_state.reset();
    }
}

impl Controller for Bbr {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        if self.delivery.is_some() {
            return;
        }
        self.max_sent_packet_number = last_packet_number;
        self.max_bandwidth.on_sent(now, bytes);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        if self.delivery.is_some() {
            return;
        }
        self.max_bandwidth
            .on_ack(now, sent, bytes, self.round_count, app_limited);
        self.has_delivery_sample |= !app_limited && self.max_bandwidth.get_estimate() != 0;
        self.acked_bytes += bytes;
        if self.min_rtt.is_zero()
            || self.is_min_rtt_expired(now, app_limited)
            || self.min_rtt > rtt.min()
        {
            self.min_rtt = rtt.min();
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        if self.delivery.is_some() {
            return;
        }
        let bytes_acked = self.max_bandwidth.bytes_acked_this_window();
        let excess_acked = self.ack_aggregation.update_ack_aggregation_bytes(
            bytes_acked,
            now,
            self.round_count,
            self.max_bandwidth.get_estimate(),
            false,
            false,
        );
        self.max_bandwidth.end_acks(self.round_count, app_limited);
        if let Some(largest_acked_packet) = largest_packet_num_acked {
            self.max_acked_packet_number = largest_acked_packet;
        }

        let round_start = bytes_acked > 0 && self.maybe_start_round();
        self.update_recovery_state(round_start);
        let min_rtt_expired = self.is_min_rtt_expired(now, app_limited);
        self.update_phase(now, in_flight, round_start, app_limited, min_rtt_expired);
        self.finish_feedback(in_flight, bytes_acked, excess_acked);
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if self.delivery.is_none() {
            self.loss_state.lost_bytes += lost_bytes;
        }
    }

    fn on_data_packet_sent(&mut self, now: Instant, number: u64, bytes: u64, in_flight: u64) {
        if let Some(delivery) = &mut self.delivery {
            self.max_sent_packet_number = number;
            if in_flight == 0 {
                self.exiting_quiescence = true;
            }
            delivery.sent(now, number, bytes, in_flight);
        }
    }

    fn on_data_packet_acked(&mut self, now: Instant, number: u64) {
        if let Some(delivery) = &mut self.delivery {
            delivery.acked(now, number);
        }
    }

    fn on_data_packet_removed(&mut self, number: u64, lost_bytes: u64) {
        if let Some(delivery) = &mut self.delivery {
            delivery.remove(number, lost_bytes);
        }
    }

    fn on_data_feedback_start(&mut self, in_flight: u64) {
        if self.delivery.is_none() {
            return;
        }
        self.prev_in_flight_count = in_flight;
        if in_flight < self.get_target_cwnd(1.0) {
            self.delivery
                .as_mut()
                .unwrap()
                .mark_app_limited(self.max_sent_packet_number);
        }
    }

    fn on_data_feedback_end(&mut self, now: Instant, in_flight: u64) {
        if let Some(delivery) = &mut self.delivery {
            let feedback = delivery.feedback();
            self.apply_delivery_feedback(now, in_flight, feedback);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        let at_initial = self.cwnd == self.init_cwnd;
        let at_minimum = self.cwnd == self.min_cwnd;
        self.current_mtu = new_mtu as u64;
        self.min_cwnd = calculate_min_window(self.current_mtu);
        self.init_cwnd = self
            .config
            .window_for_mtu(self.current_mtu)
            .max(self.min_cwnd);
        if self.config.profile.is_some() {
            let max_cwnd = self.current_mtu * 20_000;
            self.cwnd = match (at_minimum, at_initial) {
                (true, _) => self.min_cwnd,
                (_, true) => self.init_cwnd,
                _ => self.cwnd.clamp(self.min_cwnd, max_cwnd),
            };
            self.recovery_window = self.recovery_window.clamp(self.min_cwnd, max_cwnd);
        } else {
            self.cwnd = self.cwnd.max(self.min_cwnd);
        }
        self.report_diagnostic("mtu", 0, 0);
    }

    fn on_rtt_sample(&mut self, rtt: &RttEstimator) {
        self.transport_min_rtt = rtt.min();
    }

    fn can_send(&self, in_flight: u64, next_datagram: u64) -> bool {
        if self.config.profile.is_some() {
            in_flight < self.window()
        } else {
            in_flight.saturating_add(next_datagram) < self.window()
        }
    }

    fn pacing(&self, now: Instant, bytes: u64) -> Pacing {
        if self.config.profile.is_none() {
            return Pacing::Default;
        }
        self.rate_pacer
            .pacing(now, bytes, self.effective_pacing_rate(), self.current_mtu)
    }

    fn on_paced_send(&mut self, now: Instant, bytes: u64) {
        if self.config.profile.is_some() {
            let rate = self.effective_pacing_rate();
            self.rate_pacer.on_send(now, bytes, rate, self.current_mtu);
        }
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            return self.get_probe_rtt_cwnd();
        } else if self.recovery_state.in_recovery() && self.mode != Mode::Startup {
            return self.cwnd.min(self.recovery_window);
        }
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: Some(
                self.config
                    .profile
                    .map_or(self.pacing_rate, |_| self.effective_pacing_rate().get())
                    .saturating_mul(8),
            ),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        let mut clone = self.clone();
        if let Some(delivery) = &mut clone.delivery {
            delivery.clear_packets();
        }
        Box::new(clone)
    }

    fn initial_window(&self) -> u64 {
        self.config.window_for_mtu(self.current_mtu)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// A BBR model snapshot emitted by a configured diagnostics callback.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct BbrDiagnostic {
    /// Event kind: start, phase transition, MTU change, or delivery feedback.
    pub event: &'static str,
    /// Current tuning profile, if configured.
    pub profile: Option<BbrProfile>,
    /// Current BBR phase.
    pub phase: &'static str,
    /// Last modeled round number.
    pub round: u64,
    /// Current path MTU in bytes.
    pub mtu: u64,
    /// Minimum sampled RTT.
    pub min_rtt: Duration,
    /// Current effective congestion window in bytes.
    pub congestion_window: u64,
    /// Current pacing rate in bits per second.
    pub pacing_bits_per_second: u64,
    /// Estimated delivery bandwidth in bits per second.
    pub bandwidth_bits_per_second: u64,
    /// Bytes acknowledged in this event.
    pub acked_bytes: u64,
    /// Bytes lost in this event.
    pub lost_bytes: u64,
    /// Bytes in flight after the last feedback event.
    pub in_flight: u64,
}

/// Configuration for the [`Bbr`] congestion controller
#[derive(Debug, Clone)]
pub struct BbrConfig {
    initial_window: u64,
    profile: Option<BbrProfile>,
    diagnostics: Option<fn(BbrDiagnostic)>,
}

impl BbrConfig {
    /// Default limit on the amount of outstanding data in bytes.
    ///
    /// Recommended value: `min(10 * max_datagram_size, max(2 * max_datagram_size, 14720))`
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }

    /// Enable Xray's BBR congestion tuning and rate-based pacing.
    pub fn profile(&mut self, profile: BbrProfile) -> &mut Self {
        self.profile = Some(profile);
        self
    }

    /// Report model state when starting or updating a profiled controller.
    pub fn diagnostics(&mut self, callback: fn(BbrDiagnostic)) -> &mut Self {
        self.diagnostics = Some(callback);
        self
    }

    fn window_for_mtu(&self, mtu: u64) -> u64 {
        self.profile.map_or(self.initial_window, |_| 32 * mtu)
    }
}

impl Default for BbrConfig {
    fn default() -> Self {
        Self {
            initial_window: K_MAX_INITIAL_CONGESTION_WINDOW * BASE_DATAGRAM_SIZE,
            profile: None,
            diagnostics: None,
        }
    }
}

impl ControllerFactory for BbrConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mut controller = Bbr::new(self, current_mtu);
        if controller.config.profile.is_some() {
            controller.probe_rtt_last_started_at = Some(now);
            controller.report_diagnostic("start", 0, 0);
        }
        Box::new(controller)
    }
}

#[derive(Debug, Default, Copy, Clone)]
struct AckAggregationState {
    max_ack_height: MinMax<AckObservation>,
    aggregation_epoch_start_time: Option<Instant>,
    aggregation_epoch_bytes: u64,
}

impl AckAggregationState {
    fn update_ack_aggregation_bytes(
        &mut self,
        newly_acked_bytes: u64,
        now: Instant,
        round: u64,
        max_bandwidth: u64,
        conservative: bool,
        reduce_on_growth: bool,
    ) -> u64 {
        if reduce_on_growth {
            self.max_ack_height
                .reweight(|sample| sample.excess(max_bandwidth));
        }
        let elapsed =
            now.saturating_duration_since(self.aggregation_epoch_start_time.unwrap_or(now));
        let expected_bytes_acked = estimated_bytes(elapsed, max_bandwidth);

        // Reset the current aggregation epoch as soon as the ack arrival rate is
        // less than or equal to the max bandwidth.
        let start_threshold = if conservative {
            expected_bytes_acked.saturating_mul(2)
        } else {
            expected_bytes_acked
        };
        if self.aggregation_epoch_bytes <= start_threshold {
            // Reset to start measuring a new aggregation epoch.
            self.aggregation_epoch_bytes = newly_acked_bytes;
            self.aggregation_epoch_start_time = Some(now);
            return 0;
        }

        // Compute how many extra bytes were delivered vs max bandwidth.
        // Include the bytes most recently acknowledged to account for stretch acks.
        self.aggregation_epoch_bytes += newly_acked_bytes;
        let sample = AckObservation {
            elapsed,
            bytes: self.aggregation_epoch_bytes,
        };
        let diff = sample.excess(max_bandwidth);
        self.max_ack_height.record(round, diff, sample);
        diff
    }
}

#[derive(Debug, Default, Copy, Clone)]
struct AckObservation {
    elapsed: Duration,
    bytes: u64,
}

impl AckObservation {
    fn excess(self, bandwidth: u64) -> u64 {
        self.bytes
            .saturating_sub(estimated_bytes(self.elapsed, bandwidth))
    }
}

fn estimated_bytes(elapsed: Duration, bandwidth: u64) -> u64 {
    let bytes = elapsed.as_nanos().saturating_mul(u128::from(bandwidth)) / 1_000_000_000;
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Mode {
    // Startup phase of the connection.
    Startup,
    // After achieving the highest possible bandwidth during the startup, lower
    // the pacing rate in order to drain the queue.
    Drain,
    // Cruising mode.
    ProbeBw,
    // Temporarily slow down sending in order to empty the buffer and measure
    // the real minimum RTT.
    ProbeRtt,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Startup => "STARTUP",
            Self::Drain => "DRAIN",
            Self::ProbeBw => "PROBE_BW",
            Self::ProbeRtt => "PROBE_RTT",
        }
    }
}

// Indicates how the congestion control limits the amount of bytes in flight.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum RecoveryState {
    // Do not limit.
    NotInRecovery,
    // Allow an extra outstanding byte for each byte acknowledged.
    Conservation,
    // Allow two extra outstanding bytes for each byte acknowledged (slow
    // start).
    Growth,
}

impl RecoveryState {
    pub(super) fn in_recovery(&self) -> bool {
        !matches!(self, Self::NotInRecovery)
    }
}

#[derive(Debug, Clone, Default)]
struct LossState {
    lost_bytes: u64,
}

impl LossState {
    pub(super) fn reset(&mut self) {
        self.lost_bytes = 0;
    }

    pub(super) fn has_losses(&self) -> bool {
        self.lost_bytes != 0
    }
}

fn calculate_min_window(current_mtu: u64) -> u64 {
    4 * current_mtu
}

// The cycle of gains used during the ProbeBw stage.
const K_PACING_GAIN: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

const K_STARTUP_GROWTH_TARGET: f64 = 1.25;

// Do not allow initial congestion window to be greater than 200 packets.
const K_MAX_INITIAL_CONGESTION_WINDOW: u64 = 200;
