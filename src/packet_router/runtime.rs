use super::{
    Action, Plan, icmp,
    packet::{self, Header},
};
use crate::{
    atomic::AtomicU64,
    config::ValidatedConfigs,
    ip_stack::{packet::PacketBuffer, wake::Wake},
    rules::Outcome,
    tcp::chain_builder::ClientTransportFactory,
};
use blazecore_application::packet_routing::{self as application, Context, Selection};
use blazecore_domain::packet_routing::{Forward, Port};
use parking_lot::Mutex;
use std::{
    io,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::{
    sync::{Semaphore, mpsc},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

pub(super) const QUEUE_PACKETS: usize = 128;
const QUEUE_BYTES: usize = 8 * 1024 * 1024;
const CONTROL_PER_SECOND: u16 = 128;

#[derive(Clone)]
pub(crate) struct PortHandle(Arc<Mutex<Option<Binding>>>);
struct Binding {
    generation: Arc<()>,
    input: mpsc::Sender<PacketBuffer>,
    output: Option<mpsc::Receiver<PacketBuffer>>,
    budget: Arc<Semaphore>,
    drops: Arc<AtomicU64>,
    wake: Option<Wake>,
}
impl std::fmt::Debug for PortHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacketPort")
            .field("active", &self.0.lock().is_some())
            .finish()
    }
}
pub(crate) struct Attachment {
    pub(crate) input: mpsc::Sender<PacketBuffer>,
    pub(crate) output: mpsc::Receiver<PacketBuffer>,
    pub(crate) budget: Arc<Semaphore>,
    pub(crate) drops: Arc<AtomicU64>,
}
impl Attachment {
    pub(crate) fn offer(&self, packet: PacketBuffer) -> io::Result<()> {
        let Some(packet) = packet.reserve(&self.budget) else {
            self.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        match self.input.try_send(packet) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.drops.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}

impl PortHandle {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(None)))
    }

    fn activate(&self, binding: Binding) -> io::Result<()> {
        let mut state = self.0.lock();
        if state.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "raw IP generation is already active",
            ));
        }
        *state = Some(binding);
        Ok(())
    }
    pub(crate) fn attach(&self, wake: Wake) -> io::Result<Attachment> {
        let mut state = self.0.lock();
        let binding = state.as_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "raw IP packet port is not active",
            )
        })?;
        let output = binding.output.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "raw IP packet port is already attached",
            )
        })?;
        binding.wake = Some(wake);
        Ok(Attachment {
            input: binding.input.clone(),
            output,
            budget: binding.budget.clone(),
            drops: binding.drops.clone(),
        })
    }
    fn notify(&self) {
        if let Some(binding) = self.0.lock().as_ref()
            && let Some(wake) = &binding.wake
        {
            wake.notify();
        }
    }
    fn deactivate(&self, generation: &Arc<()>) {
        let mut state = self.0.lock();
        if !state
            .as_ref()
            .is_some_and(|binding| Arc::ptr_eq(&binding.generation, generation))
        {
            return;
        }
        if let Some(binding) = state.take()
            && let Some(wake) = binding.wake
        {
            wake.notify();
        }
    }
}

pub(crate) struct Prepared {
    plan: Plan,
    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    providers: Vec<(Port, crate::wireguard::packet_provider::Prepared)>,
}
impl Prepared {
    pub(crate) async fn new(
        validated: &ValidatedConfigs,
        ranges: &[ipnetwork::IpNetwork],
        transport: &ClientTransportFactory<'_>,
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))] resolver: Arc<
            dyn crate::resolver::Resolver,
        >,
    ) -> io::Result<Option<Self>> {
        let Some(mut plan) = validated.packet_plan.clone() else {
            return Ok(None);
        };
        plan.exclude_synthetic(ranges)?;
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        {
            let mut providers = Vec::new();
            for &(port, device_index) in &plan.devices {
                providers.push((
                    port,
                    crate::wireguard::packet_provider::Prepared::new(
                        validated.wireguard_endpoints[device_index].clone(),
                        resolver.clone(),
                        transport,
                        validated,
                    )
                    .await?,
                ));
            }
            Ok(Some(Self { plan, providers }))
        }
        #[cfg(not(any(feature = "wireguard", feature = "amneziawg")))]
        {
            let _ = transport;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "raw IP tunnel provider is not built",
            ))
        }
    }

    pub(crate) async fn start(&self) -> io::Result<Running> {
        let cancel = CancellationToken::new();
        let generation = Arc::new(());
        let budget = Arc::new(Semaphore::new(QUEUE_BYTES));
        let drops = Arc::new(AtomicU64::default());
        let Channels {
            ingress,
            egress,
            inputs,
            mut outputs,
        } = Channels::new(&self.plan, &budget, &drops, &generation)?;
        let core = Arc::new(Router {
            plan: self.plan.clone(),
            egress,
            budget: budget.clone(),
            drops: drops.clone(),
            control: Mutex::new(ControlLimit::new()),
        });
        let mut running = Running {
            generation: generation.clone(),
            cancel: cancel.clone(),
            tasks: JoinSet::new(),
            handles: self
                .plan
                .ports
                .iter()
                .map(|port| port.handle.clone())
                .collect(),
            core: Some(core.clone()),
            #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
            providers: Vec::new(),
        };
        for (index, mut incoming) in ingress.into_iter().enumerate() {
            let core = core.clone();
            let shutdown = cancel.clone();
            let handle = self.plan.ports[index].handle.clone();
            let generation = generation.clone();
            running.tasks.spawn(async move {
                loop {
                    tokio::select! { biased; _ = shutdown.cancelled() => break,
                        _packet = incoming.recv() => match _packet { Some(packet) => core.receive(Port(index), packet), None => break }, }
                    tokio::task::consume_budget().await;
                }
                handle.deactivate(&generation);
            });
        }
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        for (port, provider) in &self.providers {
            match provider
                .start(
                    inputs[port.0].clone(),
                    outputs[port.0].take().unwrap(),
                    drops.clone(),
                    budget.clone(),
                    cancel.clone(),
                )
                .await
            {
                Ok(provider) => running.providers.push(provider),
                Err(error) => {
                    running.stop().await;
                    return Err(error);
                }
            }
        }
        for (index, output) in outputs.into_iter().enumerate() {
            if let Some(output) = output
                && let Some(binding) = self.plan.ports[index].handle.0.lock().as_mut()
            {
                binding.output = Some(output);
            }
        }
        Ok(running)
    }
}

struct Channels {
    ingress: Vec<mpsc::Receiver<PacketBuffer>>,
    egress: Vec<mpsc::Sender<PacketBuffer>>,
    inputs: Vec<mpsc::Sender<PacketBuffer>>,
    outputs: Vec<Option<mpsc::Receiver<PacketBuffer>>>,
}
impl Channels {
    fn new(
        plan: &Plan,
        budget: &Arc<Semaphore>,
        drops: &Arc<AtomicU64>,
        generation: &Arc<()>,
    ) -> io::Result<Self> {
        let mut channels = Self {
            ingress: Vec::new(),
            egress: Vec::new(),
            inputs: Vec::new(),
            outputs: Vec::new(),
        };
        let mut activated: Vec<PortHandle> = Vec::new();
        for config in &plan.ports {
            log::debug!(
                "Preparing raw IP packet port {} with MTU {}",
                config.name,
                config.mtu
            );
            let (input, incoming) = mpsc::channel(QUEUE_PACKETS);
            let (outgoing, output) = mpsc::channel(QUEUE_PACKETS);
            if let Err(error) = config.handle.activate(Binding {
                generation: generation.clone(),
                input: input.clone(),
                output: None,
                budget: budget.clone(),
                drops: drops.clone(),
                wake: None,
            }) {
                for handle in activated {
                    handle.deactivate(generation);
                }
                return Err(error);
            }
            activated.push(config.handle.clone());
            channels.inputs.push(input);
            channels.ingress.push(incoming);
            channels.egress.push(outgoing);
            channels.outputs.push(Some(output));
        }
        Ok(channels)
    }
}

pub(crate) struct Running {
    generation: Arc<()>,
    cancel: CancellationToken,
    tasks: JoinSet<()>,
    handles: Vec<PortHandle>,
    core: Option<Arc<Router>>,
    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    providers: Vec<crate::wireguard::packet_provider::Running>,
}
impl Running {
    pub(crate) async fn stop(&mut self) {
        self.cancel.cancel();
        // Close provider plaintext receive queues before their teardown locks.
        self.tasks.shutdown().await;
        for handle in self.handles.drain(..) {
            handle.deactivate(&self.generation);
        }
        self.core.take();
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        for provider in self.providers.drain(..) {
            provider.stop().await;
        }
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.cancel.cancel();
        for handle in &self.handles {
            handle.deactivate(&self.generation);
        }
    }
}

struct ControlLimit {
    since: Instant,
    available: u16,
}
impl ControlLimit {
    fn new() -> Self {
        Self {
            since: Instant::now(),
            available: CONTROL_PER_SECOND,
        }
    }
    fn admit(&mut self) -> bool {
        let now = Instant::now();
        if now.duration_since(self.since) >= Duration::from_secs(1) {
            self.since = now;
            self.available = CONTROL_PER_SECOND;
        }
        if self.available == 0 {
            return false;
        }
        self.available -= 1;
        true
    }
}

struct Router {
    plan: Plan,
    egress: Vec<mpsc::Sender<PacketBuffer>>,
    budget: Arc<Semaphore>,
    drops: Arc<AtomicU64>,
    control: Mutex<ControlLimit>,
}
impl Router {
    fn receive(&self, ingress: Port, packet: PacketBuffer) {
        let Ok(header) = packet::parse(&packet) else {
            self.drop_packet();
            return;
        };
        let context = PacketContext {
            router: self,
            ingress,
            header,
        };
        match application::decide(&context) {
            Selection::Block => self.drop_packet(),
            Selection::Local => {
                if self.control.lock().admit()
                    && let Some(reply) = icmp::echo(&packet, header, header.destination)
                {
                    self.output(ingress, reply);
                }
            }
            Selection::Unreachable => {
                self.error(ingress, &packet, header, icmp::Error::Unreachable)
            }
            Selection::Forward(route) => self.forward(ingress, packet, header, route),
        }
    }
    fn forward(&self, ingress: Port, packet: PacketBuffer, header: Header, route: Forward) {
        match packet::forward(
            packet,
            header,
            self.plan.ports[route.port.0].mtu,
            route.decrement_hop,
        ) {
            Ok(packets) => {
                for packet in packets {
                    self.output(route.port, packet);
                }
            }
            Err((packet::Failure::HopLimit, packet)) => {
                self.error(ingress, &packet, header, icmp::Error::HopLimit)
            }
            Err((packet::Failure::Mtu(mtu), packet)) => {
                self.error(ingress, &packet, header, icmp::Error::Mtu(mtu))
            }
            Err(_) => self.drop_packet(),
        }
    }
    fn output(&self, port: Port, packet: PacketBuffer) {
        let Some(packet) = packet.reserve(&self.budget) else {
            self.drop_packet();
            return;
        };
        if self.egress[port.0].try_send(packet).is_ok() {
            self.plan.ports[port.0].handle.notify();
        } else {
            self.drop_packet();
        }
    }
    fn error(&self, ingress: Port, bytes: &[u8], header: Header, kind: icmp::Error) {
        let source = self.plan.ports[ingress.0]
            .local
            .iter()
            .copied()
            .find(|source| {
                source.is_ipv4() == header.source.is_ipv4()
                    && packet::link_local(*source) == packet::link_local(header.source)
            });
        if let Some(source) = source
            && self.control.lock().admit()
            && let Some(reply) = icmp::error(bytes, header, source, kind)
        {
            self.output(ingress, reply);
        }
    }
    fn drop_packet(&self) {
        self.drops.fetch_add(1, Ordering::Relaxed);
    }
}

struct PacketContext<'a> {
    router: &'a Router,
    ingress: Port,
    header: Header,
}
impl PacketContext<'_> {
    fn action(&self) -> Action {
        match &self.router.plan.ports[self.ingress.0].rules {
            None => Action::Fib,
            Some(rules) => rules
                .iter()
                .find(|rule| {
                    rule.predicate
                        .evaluate(None, Some(self.header.destination), 0)
                        == Outcome::Match
                })
                .map_or(Action::Block, |rule| rule.action.clone()),
        }
    }
    fn select(&self, port: Option<Port>) -> Selection {
        port.map_or(Selection::Unreachable, |port| {
            Selection::Forward(Forward::between(
                port,
                self.router.plan.ports[self.ingress.0].kind,
                self.router.plan.ports[port.0].kind,
            ))
        })
    }
}
impl Context for PacketContext<'_> {
    fn authenticated_source(&self) -> bool {
        self.router
            .plan
            .table
            .route(self.header.source)
            .is_none_or(|owner| owner == self.ingress)
            && self.router.plan.ports[self.ingress.0]
                .sources
                .iter()
                .any(|prefix| prefix.contains(self.header.source))
    }
    fn excluded_destination(&self) -> bool {
        self.router.plan.forbidden.iter().any(|range| {
            range.contains(self.header.source) || range.contains(self.header.destination)
        })
    }
    fn select_route(&self) -> Selection {
        match self.action() {
            Action::Block => Selection::Block,
            Action::Port(port) => self.select(Some(port)),
            Action::Fib => {
                let owned = self.router.plan.table.route(self.header.destination);
                if owned.is_some_and(|port| {
                    self.router.plan.ports[port.0].kind
                        == blazecore_domain::packet_routing::Kind::Host
                }) {
                    return self.select(owned);
                }
                let local = self
                    .router
                    .plan
                    .ports
                    .iter()
                    .enumerate()
                    .any(|(index, port)| {
                        (!packet::link_local(self.header.destination) || index == self.ingress.0)
                            && port.local.contains(&self.header.destination)
                    });
                if local {
                    Selection::Local
                } else {
                    self.select(owned)
                }
            }
        }
    }
    fn permits_egress(&self, route: Forward) -> bool {
        if route.port != self.ingress
            && (packet::link_local(self.header.source)
                || packet::link_local(self.header.destination))
        {
            return false;
        }
        let egress = &self.router.plan.ports[route.port.0];
        let source_allowed = egress.remote_sources.is_empty()
            || egress
                .remote_sources
                .iter()
                .any(|prefix| prefix.contains(self.header.source));
        source_allowed
            && egress
                .destinations
                .iter()
                .any(|prefix| prefix.contains(self.header.destination))
    }
}

#[cfg(test)]
mod tests {
    use super::super::PortConfig;
    use super::*;
    use blazecore_domain::packet_routing::{Kind, Prefix, Table};

    fn router() -> (Router, Vec<mpsc::Receiver<PacketBuffer>>) {
        let mut receivers = Vec::new();
        let mut egress = Vec::new();
        let mut ports = Vec::new();
        for index in 1..=2 {
            let (sender, receiver) = mpsc::channel(QUEUE_PACKETS);
            egress.push(sender);
            receivers.push(receiver);
            ports.push(PortConfig {
                name: format!("site-{index}"),
                kind: Kind::Tunnel,
                mtu: 1408,
                local: vec![format!("10.{index}.0.1").parse().unwrap()],
                sources: vec![format!("10.{index}.0.0/24").parse().unwrap()],
                destinations: vec![format!("10.{index}.0.0/24").parse().unwrap()],
                remote_sources: Vec::new(),
                rules: None,
                handle: PortHandle::new(),
            });
        }
        let table = Table::new(vec![
            (
                Prefix::new("10.1.0.0".parse().unwrap(), 24).unwrap(),
                Port(0),
            ),
            (
                Prefix::new("10.2.0.0".parse().unwrap(), 24).unwrap(),
                Port(1),
            ),
        ])
        .unwrap();
        (
            Router {
                plan: Plan {
                    ports,
                    table,
                    devices: Vec::new(),
                    forbidden: Vec::new(),
                },
                egress,
                budget: Arc::new(Semaphore::new(QUEUE_BYTES)),
                drops: Arc::default(),
                control: Mutex::new(ControlLimit::new()),
            },
            receivers,
        )
    }

    #[test]
    fn authenticated_source_is_owned_by_ingress_and_link_local_is_port_scoped() {
        let (mut router, _) = router();
        let bytes = super::super::tests::v4(&[1; 8], 0, 253);
        let header = packet::parse(&bytes).unwrap();
        let context = PacketContext {
            router: &router,
            ingress: Port(0),
            header,
        };
        assert!(context.authenticated_source());
        assert_eq!(
            application::decide(&context),
            Selection::Forward(Forward {
                port: Port(1),
                decrement_hop: true
            })
        );
        let wrong = PacketContext {
            router: &router,
            ingress: Port(1),
            header,
        };
        assert!(!wrong.authenticated_source());
        router.plan.ports[1]
            .sources
            .push("0.0.0.0/0".parse().unwrap());
        let broad_upstream = PacketContext {
            router: &router,
            ingress: Port(1),
            header,
        };
        assert!(!broad_upstream.authenticated_source());
        router.plan.ports[0]
            .sources
            .push("169.254.0.0/16".parse().unwrap());
        let header = Header {
            source: "169.254.1.2".parse().unwrap(),
            ..header
        };
        let scoped = PacketContext {
            router: &router,
            ingress: Port(0),
            header,
        };
        assert_eq!(application::decide(&scoped), Selection::Block);
    }

    #[test]
    fn full_egress_drops_without_blocking_another_port_and_memory_is_released() {
        let (router, mut receivers) = router();
        for _ in 0..QUEUE_PACKETS + 1 {
            router.output(Port(0), PacketBuffer::copy_from_slice(&[1; 8]));
        }
        assert_eq!(router.drops.load(Ordering::Relaxed), 1);
        router.output(Port(1), PacketBuffer::copy_from_slice(&[2; 8]));
        assert_eq!(&*receivers[1].try_recv().unwrap(), &[2; 8]);
        drop(receivers);
        assert_eq!(router.budget.available_permits(), QUEUE_BYTES);
    }

    #[test]
    fn control_errors_are_rate_limited() {
        let mut limiter = ControlLimit::new();
        for _ in 0..CONTROL_PER_SECOND {
            assert!(limiter.admit());
        }
        assert!(!limiter.admit());
        limiter.since -= Duration::from_secs(1);
        assert!(limiter.admit());
    }

    struct MockPackets {
        input: std::collections::VecDeque<PacketBuffer>,
        output: mpsc::Sender<Vec<u8>>,
    }
    impl crate::ip_stack::packet_io::PacketIo for MockPackets {
        fn receive(&mut self) -> io::Result<Option<PacketBuffer>> {
            Ok(self.input.pop_front())
        }
        #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
        fn send_ip(&self, bytes: &[u8]) -> io::Result<()> {
            self.output
                .try_send(bytes.to_vec())
                .map_err(io::Error::other)
        }
        fn send_stack(
            &self,
            bytes: &mut [u8],
            segment: Option<std::num::NonZeroU16>,
        ) -> io::Result<bool> {
            assert!(segment.is_none());
            Ok(self.output.try_send(bytes.to_vec()).is_ok())
        }
        #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
        fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize> {
            None
        }
        fn wait(
            &self,
            wake: &crate::ip_stack::wake::WakeReceiver,
            delay: Option<Duration>,
        ) -> io::Result<bool> {
            wake.wait(-1, delay.or(Some(Duration::from_millis(10))))
        }
    }

    #[tokio::test]
    async fn portable_tun_pump_carries_unsolicited_reverse_and_stops_on_generation_shutdown() {
        let (router, _) = router();
        let mut plan = router.plan;
        plan.ports[0].kind = Kind::Host;
        // A raw client's local tunnel address is also the host TUN address.
        // Reverse traffic must reach the OS instead of local ICMP handling.
        let host_address = "10.1.0.5".parse().unwrap();
        plan.ports[0].local = vec![host_address];
        plan.ports[1].local.push(host_address);
        let host = plan.ports[0].handle.clone();
        let tunnel = plan.ports[1].handle.clone();
        let prepared = Prepared {
            plan,
            #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
            providers: Vec::new(),
        };
        let mut running = prepared.start().await.unwrap();
        assert_eq!(
            prepared.start().await.err().unwrap().kind(),
            io::ErrorKind::AlreadyExists
        );
        let mut remote = tunnel.attach(Wake::new().unwrap().0).unwrap();
        let bytes = super::super::tests::v4(&[5; 8], 0, 253);
        let (output, mut received) = mpsc::channel(8);
        let device = MockPackets {
            input: [PacketBuffer::copy_from_slice(&bytes)].into(),
            output,
        };
        let (_shutdown, shutdown) = tokio::sync::oneshot::channel();
        let (ready, started) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(async move {
            super::super::tun::run(
                device,
                host,
                Wake::new().unwrap(),
                shutdown,
                &mut Some(ready),
            )
            .await
        });
        started.await.unwrap().unwrap();
        let forwarded = tokio::time::timeout(Duration::from_secs(2), remote.output.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&*forwarded, bytes.as_slice());
        let mut reverse = bytes.clone();
        reverse[12..16].copy_from_slice(&bytes[16..20]);
        reverse[16..20].copy_from_slice(&bytes[12..16]);
        reverse[8] = 1;
        packet::update_v4_checksum(&mut reverse[..20]);
        remote
            .input
            .send(PacketBuffer::copy_from_slice(&reverse))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap()
                .unwrap(),
            reverse
        );
        running.stop().await;
        let error = tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(tunnel.attach(Wake::new().unwrap().0).is_err());
        let mut replacement = prepared.start().await.unwrap();
        drop(running);
        assert!(tunnel.attach(Wake::new().unwrap().0).is_ok());
        replacement.stop().await;
    }
}
