use std::{collections::VecDeque, io, num::NonZeroU16, sync::Arc, time::Duration};

use parking_lot::Mutex;

use crate::ip_stack::{
    packet::PacketBuffer,
    wake::{Wake, WakeReceiver},
};

use super::super::packet_io::PacketIo;

const MAX_QUEUED_PACKETS: usize = 128;
const MAX_QUEUED_BYTES: usize = 512 * 1024;

#[derive(Default)]
struct Queue {
    packets: VecDeque<PacketBuffer>,
    bytes: usize,
    closed: bool,
}

#[derive(Clone)]
pub(crate) struct PacketFlowInput {
    queue: Arc<Mutex<Queue>>,
    wake: Wake,
}

impl PacketFlowInput {
    pub(crate) fn submit<'a>(&self, packets: impl IntoIterator<Item = &'a [u8]>) -> usize {
        let mut queue = self.queue.lock();
        if queue.closed {
            return 0;
        }
        let mut accepted = 0;
        for packet in packets {
            if queue.packets.len() == MAX_QUEUED_PACKETS
                || packet.len() > MAX_QUEUED_BYTES - queue.bytes
                || !valid_packet(packet)
            {
                break;
            }
            queue.bytes += packet.len();
            queue
                .packets
                .push_back(PacketBuffer::copy_from_slice(packet));
            accepted += 1;
        }
        drop(queue);
        if accepted != 0 {
            self.wake.notify();
        }
        accepted
    }
}

type PacketWriter = Box<dyn Fn(&[u8]) -> bool + Send>;

pub(crate) struct PacketFlowDevice {
    input: PacketFlowInput,
    receiver: Option<WakeReceiver>,
    write: PacketWriter,
}

impl PacketFlowDevice {
    pub(crate) fn new(
        write: impl Fn(&[u8]) -> bool + Send + 'static,
    ) -> io::Result<(Self, PacketFlowInput)> {
        let (wake, receiver) = Wake::new()?;
        let input = PacketFlowInput {
            queue: Arc::new(Mutex::new(Queue::default())),
            wake,
        };
        let device = Self {
            input: input.clone(),
            receiver: Some(receiver),
            write: Box::new(write),
        };
        Ok((device, input))
    }

    pub(in crate::tun) fn take_wake(&mut self) -> (Wake, WakeReceiver) {
        (
            self.input.wake.clone(),
            self.receiver
                .take()
                .expect("packet flow can start only once"),
        )
    }
}

impl Drop for PacketFlowDevice {
    fn drop(&mut self) {
        let mut queue = self.input.queue.lock();
        queue.closed = true;
        queue.packets.clear();
        queue.bytes = 0;
    }
}

impl PacketIo for PacketFlowDevice {
    fn receive(&mut self) -> io::Result<Option<PacketBuffer>> {
        let mut queue = self.input.queue.lock();
        Ok(queue.packets.pop_front().inspect(|packet| {
            queue.bytes -= packet.len();
        }))
    }

    fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        (self.write)(packet);
        Ok(())
    }

    fn send_stack(&self, packet: &mut [u8], _segment_size: Option<NonZeroU16>) -> io::Result<bool> {
        Ok((self.write)(packet))
    }

    fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize> {
        None
    }

    fn wait(&self, wake: &WakeReceiver, delay: Option<Duration>) -> io::Result<bool> {
        wake.wait(-1, delay)
    }
}

fn valid_packet(packet: &[u8]) -> bool {
    if packet.len() > usize::from(u16::MAX) {
        return false;
    }
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.len() >= 20,
        Some(6) => packet.len() >= 40,
        _ => false,
    }
}

#[cfg(test)]
mod tests;
