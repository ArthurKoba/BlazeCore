//! Bridges smoltcp and the bounded packet output queue.

use crate::{atomic::AtomicU64, ip_stack::packet::PacketBuffer};
use smoltcp::{
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    time::Instant,
};
use std::sync::{Arc, atomic::Ordering};
use tokio::sync::mpsc;

pub(super) struct QueueDevice {
    pub(super) packet: Option<PacketBuffer>,
    pub(super) output: mpsc::Sender<PacketBuffer>,
    pub(super) mtu: usize,
    pub(super) drops: Arc<AtomicU64>,
}
impl QueueDevice {
    pub(super) fn emit(&self, packet: PacketBuffer) {
        if packet.len() > self.mtu || self.output.try_send(packet).is_err() {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }
}
pub(super) struct Rx(PacketBuffer);
pub(super) struct Tx<'a>(&'a QueueDevice);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = PacketBuffer::with_capacity(len);
        packet.resize(len);
        let result = f(&mut packet);
        self.0.emit(packet);
        result
    }
}
impl Device for QueueDevice {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.packet.take()?), Tx(self)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(self))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}
