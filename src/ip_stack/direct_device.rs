use std::{io, time::Duration};

use log::info;
use smoltcp::{
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    time::Instant as SmolInstant,
};

use super::{packet::PacketBuffer, packet_io::PacketIo, wake::WakeReceiver};

/// Adapts a packet source to a smoltcp interface.
pub(crate) struct DirectDevice<I> {
    io: I,
    mtu: usize,
    pending_rx: Option<PacketBuffer>,
    tx_buffer: Vec<u8>,
    gso_packets: u64,
    tx_error: Option<io::Error>,
}

impl<I: PacketIo> DirectDevice<I> {
    pub(crate) fn with_io(io: I, mtu: usize) -> Self {
        Self {
            io,
            mtu,
            pending_rx: None,
            tx_buffer: Vec::with_capacity(mtu),
            gso_packets: 0,
            tx_error: None,
        }
    }

    /// Try to read a packet (non-blocking) using pooled buffer.
    /// Returns:
    /// - Ok(Some(packet)) if a packet was read
    /// - Ok(None) if no packet was available (WouldBlock)
    /// - Err(e) if a fatal error occurred (including EOF)
    pub(crate) fn try_recv(&mut self) -> io::Result<Option<PacketBuffer>> {
        if let Some(pkt) = self.pending_rx.take() {
            return Ok(Some(pkt));
        }

        self.io.receive()
    }

    /// Store a packet for later processing by smoltcp.
    pub(crate) fn store_packet(&mut self, pkt: PacketBuffer) {
        self.pending_rx = Some(pkt);
    }

    /// Send a complete IP packet through the platform adapter.
    pub(crate) fn write_packet(&self, data: &[u8]) -> io::Result<()> {
        self.io.send_ip(data)
    }

    pub(crate) fn wait(&self, wake: &WakeReceiver, delay: Option<Duration>) -> io::Result<bool> {
        self.io.wait(wake, delay)
    }

    pub(crate) fn take_send_error(&mut self) -> Option<io::Error> {
        self.tx_error.take()
    }

    #[cfg(all(unix, test))]
    pub(crate) fn segmented_packets(&self) -> u64 {
        self.gso_packets
    }
}

impl<I: PacketIo> Device for DirectDevice<I> {
    type RxToken<'a>
        = DirectRxToken
    where
        I: 'a;
    type TxToken<'a>
        = DirectTxToken<'a, I>
    where
        I: 'a;

    fn receive(
        &mut self,
        timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buffer = self.pending_rx.take()?;
        let rx = DirectRxToken { buffer };
        let tx = self.transmit(timestamp)?;
        Some((rx, tx))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(DirectTxToken {
            io: &self.io,
            buffer: &mut self.tx_buffer,
            segment_size: None,
            gso_packets: &mut self.gso_packets,
            error: &mut self.tx_error,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum.ipv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.tcp = smoltcp::phy::Checksum::Tx;
        if let Some(max_packet) = self.io.max_ipv4_tcp_segmented_packet() {
            caps.checksum.tcp = smoltcp::phy::Checksum::None;
            caps.segmentation.tcpv4 = std::num::NonZeroUsize::new(max_packet);
            // smoltcp 0.14 does not forward IPv6 segmentation metadata.
            caps.segmentation.tcpv6 = None;
        }
        caps.checksum.udp = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv6 = smoltcp::phy::Checksum::Tx;
        caps
    }
}

pub(crate) struct DirectRxToken {
    buffer: PacketBuffer,
}

impl RxToken for DirectRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buffer)
        // buffer is returned to pool when dropped
    }
}

pub(crate) struct DirectTxToken<'a, I> {
    io: &'a I,
    buffer: &'a mut Vec<u8>,
    segment_size: Option<std::num::NonZeroU16>,
    gso_packets: &'a mut u64,
    error: &'a mut Option<io::Error>,
}

impl<I: PacketIo> TxToken for DirectTxToken<'_, I> {
    fn set_meta(&mut self, meta: smoltcp::phy::PacketMeta) {
        self.segment_size = meta.segmentation_offload_size;
    }

    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        self.buffer.clear();
        self.buffer.resize(len, 0);
        let result = f(self.buffer);

        let write_result = self.io.send_stack(self.buffer, self.segment_size);
        if self.segment_size.is_some() && matches!(write_result, Ok(true)) {
            *self.gso_packets += 1;
            if *self.gso_packets == 1 {
                info!("TUN TCPv4 transmit segmentation active");
            }
        }
        if let Err(e) = write_result {
            self.error.get_or_insert(e);
        }

        result
    }
}
