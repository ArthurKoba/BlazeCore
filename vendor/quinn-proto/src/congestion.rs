//! Logic for controlling the rate at which data is sent

use crate::Instant;
use crate::connection::RttEstimator;
use std::any::Any;
use std::sync::Arc;

mod bbr;
mod cubic;
mod new_reno;
mod rate_pacer;

pub use bbr::{Bbr, BbrConfig, BbrDiagnostic, BbrProfile};
pub use cubic::{Cubic, CubicConfig};
pub use new_reno::{NewReno, NewRenoConfig};
pub use rate_pacer::RatePacer;

/// How a controller wants the next send to be paced.
pub enum Pacing {
    /// Use the transport's window-based pacer.
    Default,
    /// The controller has enough budget to send immediately.
    Ready,
    /// Wait until this deadline before sending.
    WaitUntil(Instant),
}

/// Common interface for different congestion controllers
pub trait Controller: Send + Sync {
    /// One or more packets were just sent
    #[allow(unused_variables)]
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {}

    /// Packet deliveries were confirmed
    ///
    /// `app_limited` indicates whether the connection was blocked on outgoing
    /// application data prior to receiving these acknowledgements.
    #[allow(unused_variables)]
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
    }

    /// Packets are acked in batches, all with the same `now` argument. This indicates one of those batches has completed.
    #[allow(unused_variables)]
    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
    }

    /// Packets were deemed lost or marked congested
    ///
    /// `in_persistent_congestion` indicates whether all packets sent within the persistent
    /// congestion threshold period ending when the most recent packet in this batch was sent were
    /// lost.
    /// `lost_bytes` indicates how many bytes were lost. This value will be 0 for ECN triggers.
    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    );

    /// The known MTU for the current network path has been updated
    fn on_mtu_update(&mut self, new_mtu: u16);

    /// Number of newly lost ack-eliciting packets on the active path.
    #[allow(unused_variables)]
    fn on_packets_lost(&mut self, now: Instant, count: u64) {}

    /// Observe the latest smoothed RTT for the active path.
    #[allow(unused_variables)]
    fn on_rtt_update(&mut self, rtt: crate::Duration) {}

    /// Observe the updated RTT estimator for the active path.
    fn on_rtt_sample(&mut self, rtt: &RttEstimator) {
        self.on_rtt_update(rtt.get());
    }

    /// Decide whether the path has congestion credit for another datagram.
    fn can_send(&self, in_flight: u64, next_datagram: u64) -> bool {
        in_flight.saturating_add(next_datagram) < self.window()
    }

    /// Optionally supply a send deadline independently of the congestion window.
    #[allow(unused_variables)]
    fn pacing(&self, now: Instant, next_datagram: u64) -> Pacing {
        Pacing::Default
    }

    /// Debit actual transmitted bytes while a datagram batch is built.
    #[allow(unused_variables)]
    fn on_paced_send(&mut self, now: Instant, bytes: u64) {}

    /// An application-data packet was sent. ACK-only packets report zero bytes.
    #[allow(unused_variables)]
    fn on_data_packet_sent(&mut self, now: Instant, number: u64, bytes: u64, in_flight: u64) {}

    /// An application-data packet was newly acknowledged on its validated path.
    #[allow(unused_variables)]
    fn on_data_packet_acked(&mut self, now: Instant, number: u64) {}

    /// An application-data packet is no longer tracked. Report zero lost bytes
    /// for MTU probes or packets from an old or unvalidated path.
    #[allow(unused_variables)]
    fn on_data_packet_removed(&mut self, number: u64, lost_bytes: u64) {}

    /// An application-data ACK or time-threshold loss event is about to run.
    #[allow(unused_variables)]
    fn on_data_feedback_start(&mut self, in_flight: u64) {}

    /// Process the event after acknowledging packets and detecting any losses.
    #[allow(unused_variables)]
    fn on_data_feedback_end(&mut self, now: Instant, in_flight: u64) {}

    /// Number of ack-eliciting bytes that may be in flight
    fn window(&self) -> u64;

    /// Retrieve implementation-specific metrics used to populate `qlog` traces when they are enabled
    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: None,
        }
    }

    /// Duplicate the controller's state
    fn clone_box(&self) -> Box<dyn Controller>;

    /// Initial congestion window
    fn initial_window(&self) -> u64;

    /// Returns Self for use in down-casting to extract implementation details
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

/// Common congestion controller metrics
#[derive(Default)]
#[non_exhaustive]
pub struct ControllerMetrics {
    /// Congestion window (bytes)
    pub congestion_window: u64,
    /// Slow start threshold (bytes)
    pub ssthresh: Option<u64>,
    /// Pacing rate (bits/s)
    pub pacing_rate: Option<u64>,
}

/// Constructs controllers on demand
pub trait ControllerFactory {
    /// Construct a fresh `Controller`
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller>;
}

const BASE_DATAGRAM_SIZE: u64 = 1200;
