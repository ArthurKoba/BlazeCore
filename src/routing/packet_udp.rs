//! UDP routing between packet stacks and proxy chains.

mod channel;
mod session;

#[cfg(any(not(target_os = "linux"), feature = "flow-stack"))]
pub(crate) use channel::UdpHandler;
#[cfg(any(not(target_os = "linux"), feature = "flow-stack"))]
pub(crate) use session::PacketUdpManager;
