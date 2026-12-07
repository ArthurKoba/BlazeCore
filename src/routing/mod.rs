//! TCP and UDP routing through outbound proxy chains.
//!
//! This module provides the `UdpRouter` which handles multi-destination UDP streams
//! (both `AsyncTargetedMessageStream` and `AsyncSessionMessageStream`) by creating
//! per-destination sessions that each route through the appropriate upstream chain
//! based on routing rules.

#[cfg(all(
    any(unix, windows),
    any(test, feature = "flow-stack", not(target_os = "linux"))
))]
pub(crate) mod packet_tcp;
#[cfg(all(
    any(unix, windows),
    any(test, feature = "flow-stack", not(target_os = "linux"))
))]
pub(crate) mod packet_udp;
mod quic_startup;
pub(crate) mod udp_relay;
mod udp_router;

pub use udp_router::{ServerStream, run_udp_routing};
pub(crate) mod ingress;
