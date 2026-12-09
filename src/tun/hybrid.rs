//! One physical attachment for site IP routes and policy-controlled flows.

use std::{
    io,
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    time::Duration,
};

use ipnetwork::IpNetwork;
use tokio::sync::{Semaphore, oneshot};

use super::{StackConfig, TcpStackDirect, relay_tun};
use crate::{
    client_proxy_selector::ClientProxySelector,
    config::ResolvedTunConfig,
    ip_stack::{
        packet::PacketBuffer,
        packet_io::PacketIo,
        wake::{Wake, WakeReceiver},
    },
    packet_router::{self, tun::PacketPump},
    resolver::Resolver,
    resources::ResourceScope,
};

const QUEUE_LIMIT: usize = 64;
const BATCH_LIMIT: usize = 32;

pub(super) struct FlowClients<'a> {
    pub(super) selector: Arc<ClientProxySelector>,
    pub(super) resolver: Arc<dyn Resolver>,
    pub(super) resources: &'a Arc<ResourceScope>,
    pub(super) admission: Option<Arc<Semaphore>>,
}

pub(super) async fn run(
    config: ResolvedTunConfig,
    device: impl PacketIo,
    (wake, mut reader): (Wake, WakeReceiver),
    shutdown: oneshot::Receiver<()>,
    ready: &mut Option<oneshot::Sender<io::Result<()>>>,
    clients: FlowClients<'_>,
) -> io::Result<()> {
    let handle = config
        .packet_port
        .as_ref()
        .ok_or_else(|| io::Error::other("hybrid packet port is not prepared"))?;
    let stack = StackConfig::from(&config);
    stack.resource_limits.validate()?;
    let (to_stack, stack_input) = mpsc::sync_channel(QUEUE_LIMIT);
    let (from_stack, stack_output) = mpsc::sync_channel(QUEUE_LIMIT);
    let closed = Arc::new(AtomicBool::new(false));
    let (stack_wake, stack_reader) = Wake::new()?;
    let worker = TcpStackDirect::with_device_and_wake(
        FlowDevice {
            input: stack_input,
            output: from_stack,
            peer: wake.clone(),
            closed: closed.clone(),
        },
        stack.clone(),
        clients.admission,
        (stack_wake.clone(), stack_reader),
    )?;
    let raw = handle.attach(wake.clone())?;
    let mut splitter = Splitter {
        device,
        raw,
        raw_destinations: config.settings.raw_destinations,
        flow: FlowPort {
            to_stack,
            stack_output,
            stack_wake,
            closed,
        },
    };
    let mut pump = PacketPump::spawn(wake, move |running| splitter.pump(&mut reader, running))?;
    let relay = relay_tun(
        worker,
        stack,
        clients.selector,
        clients.resolver,
        shutdown,
        ready,
        clients.resources,
    );
    tokio::pin!(relay);
    tokio::select! {
        _relay_result = &mut relay => _relay_result,
        _pump_result = pump.wait() => {
            _pump_result?;
            relay.await
        }
    }
}

struct FlowDevice {
    input: Receiver<PacketBuffer>,
    output: SyncSender<PacketBuffer>,
    peer: Wake,
    closed: Arc<AtomicBool>,
}

impl FlowDevice {
    fn send(&self, bytes: &[u8]) -> io::Result<bool> {
        let sent = offer(&self.output, PacketBuffer::copy_from_slice(bytes))?;
        if sent {
            self.peer.notify();
        }
        Ok(sent)
    }
}

impl Drop for FlowDevice {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.peer.notify();
    }
}

impl PacketIo for FlowDevice {
    fn receive(&mut self) -> io::Result<Option<PacketBuffer>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        receive(&self.input)
    }

    fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        self.send(packet).map(|_| ())
    }

    fn send_stack(&self, packet: &mut [u8], _segment_size: Option<NonZeroU16>) -> io::Result<bool> {
        self.send(packet)
    }

    fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize> {
        None
    }

    fn wait(&self, wake: &WakeReceiver, delay: Option<Duration>) -> io::Result<bool> {
        wake.wait(-1, delay)
    }
}

struct FlowPort {
    to_stack: SyncSender<PacketBuffer>,
    stack_output: Receiver<PacketBuffer>,
    stack_wake: Wake,
    closed: Arc<AtomicBool>,
}

impl Drop for FlowPort {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.stack_wake.notify();
    }
}

struct Splitter<D> {
    device: D,
    raw: packet_router::Attachment,
    raw_destinations: Vec<IpNetwork>,
    flow: FlowPort,
}

impl<D: PacketIo> Splitter<D> {
    fn pump(&mut self, wake: &mut WakeReceiver, running: &AtomicBool) -> io::Result<()> {
        while running.load(Ordering::Relaxed) && !self.flow.closed.load(Ordering::Acquire) {
            wake.drain()?;
            if self.raw.input.is_closed() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let progress = self.split_ingress().and_then(|ingress| {
                Ok(ingress
                    | self.write_flow()?
                    | packet_router::tun::send_batch(&self.device, &mut self.raw)?)
            });
            match progress {
                Ok(false) => {
                    self.device.wait(wake, None)?;
                }
                Ok(true) => {}
                Err(error)
                    if error.kind() == io::ErrorKind::BrokenPipe
                        && self.flow.closed.load(Ordering::Acquire) =>
                {
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn split_ingress(&mut self) -> io::Result<bool> {
        let mut progress = false;
        for _ in 0..BATCH_LIMIT {
            let Some(packet) = self.device.receive()? else {
                break;
            };
            progress = true;
            let Some(destination) = packet_router::destination(&packet) else {
                continue;
            };
            if self
                .raw_destinations
                .iter()
                .any(|prefix| prefix.contains(destination))
            {
                self.raw.offer(packet)?;
            } else if offer(&self.flow.to_stack, packet)? {
                self.flow.stack_wake.notify();
            }
        }
        Ok(progress)
    }

    fn write_flow(&self) -> io::Result<bool> {
        let mut progress = false;
        for _ in 0..BATCH_LIMIT {
            let Some(mut packet) = receive(&self.flow.stack_output)? else {
                break;
            };
            self.device.send_stack(&mut packet, None)?;
            progress = true;
        }
        Ok(progress)
    }
}

fn receive(queue: &Receiver<PacketBuffer>) -> io::Result<Option<PacketBuffer>> {
    match queue.try_recv() {
        Ok(packet) => Ok(Some(packet)),
        Err(TryRecvError::Empty) => Ok(None),
        Err(TryRecvError::Disconnected) => Err(io::ErrorKind::BrokenPipe.into()),
    }
}

fn offer(queue: &SyncSender<PacketBuffer>, packet: PacketBuffer) -> io::Result<bool> {
    match queue.try_send(packet) {
        Ok(()) => Ok(true),
        Err(TrySendError::Full(_)) => Ok(false),
        Err(TrySendError::Disconnected(_)) => Err(io::ErrorKind::BrokenPipe.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_stack::udp_packet::build_udp_packet;
    use std::collections::VecDeque;

    struct Packets(VecDeque<PacketBuffer>);

    impl PacketIo for Packets {
        fn receive(&mut self) -> io::Result<Option<PacketBuffer>> {
            Ok(self.0.pop_front())
        }
        fn send_ip(&self, _: &[u8]) -> io::Result<()> {
            unreachable!()
        }
        fn send_stack(&self, _: &mut [u8], _: Option<NonZeroU16>) -> io::Result<bool> {
            unreachable!()
        }
        fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize> {
            None
        }
        fn wait(&self, _: &WakeReceiver, _: Option<Duration>) -> io::Result<bool> {
            unreachable!()
        }
    }

    #[test]
    fn hybrid_sends_site_packets_and_flow_packets_to_their_own_planes() {
        let site = build_udp_packet(
            b"site",
            "10.1.0.2:3000".parse().unwrap(),
            "10.2.0.2:443".parse().unwrap(),
        )
        .unwrap();
        let other = build_udp_packet(
            b"flow",
            "[fd11::2]:3000".parse().unwrap(),
            "[2001:db8::2]:53".parse().unwrap(),
        )
        .unwrap();
        let expected = [site.to_vec(), other.to_vec()];
        let (raw_input, mut raw_receiver) = tokio::sync::mpsc::channel(2);
        let (_raw_reply, raw_output) = tokio::sync::mpsc::channel(2);
        let (to_stack, stack_input) = mpsc::sync_channel(2);
        let (_from_stack, stack_output) = mpsc::sync_channel(2);
        let (stack_wake, _stack_reader) = Wake::new().unwrap();
        let mut splitter = Splitter {
            device: Packets(VecDeque::from([site, other])),
            raw: packet_router::Attachment {
                input: raw_input,
                output: raw_output,
                budget: Arc::new(Semaphore::new(65536)),
                drops: Arc::new(crate::atomic::AtomicU64::new(0)),
            },
            raw_destinations: vec!["10.2.0.0/24".parse().unwrap()],
            flow: FlowPort {
                to_stack,
                stack_output,
                stack_wake,
                closed: Arc::default(),
            },
        };
        assert!(splitter.split_ingress().unwrap());
        assert_eq!(&raw_receiver.try_recv().unwrap()[..], &expected[0]);
        assert_eq!(&stack_input.try_recv().unwrap()[..], &expected[1]);
        assert!(raw_receiver.try_recv().is_err());
        assert!(stack_input.try_recv().is_err());
    }
}
