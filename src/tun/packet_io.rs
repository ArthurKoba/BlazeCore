use std::{io, num::NonZeroU16, time::Duration};

use crate::ip_stack::{packet::PacketBuffer, wake::WakeReceiver};

/// Packet I/O for the userspace stack. Adapters own platform framing and readiness.
pub(super) trait PacketIo: Send + 'static {
    fn receive(&mut self) -> io::Result<Option<PacketBuffer>>;

    fn send_ip(&self, packet: &[u8]) -> io::Result<()>;

    /// Reports whether the stack's packet was written or dropped by backpressure.
    fn send_stack(&self, packet: &mut [u8], segment_size: Option<NonZeroU16>) -> io::Result<bool>;

    fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize>;

    fn wait(&self, wake: &WakeReceiver, delay: Option<Duration>) -> io::Result<bool>;
}
