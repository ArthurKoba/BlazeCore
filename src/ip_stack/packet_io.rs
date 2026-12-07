#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use std::time::Duration;
use std::{io, num::NonZeroU16};

use super::packet::PacketBuffer;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use super::wake::WakeReceiver;

/// Packet I/O for the userspace stack. Adapters own platform framing and readiness.
pub(crate) trait PacketIo: Send + 'static {
    fn receive(&mut self) -> io::Result<Option<PacketBuffer>>;

    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    fn send_ip(&self, packet: &[u8]) -> io::Result<()>;

    /// Reports whether the stack's packet was written or dropped by backpressure.
    fn send_stack(&self, packet: &mut [u8], segment_size: Option<NonZeroU16>) -> io::Result<bool>;

    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize>;

    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    fn wait(&self, wake: &WakeReceiver, delay: Option<Duration>) -> io::Result<bool>;
}
