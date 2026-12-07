//! Connection admission and state for the queued IP stack.

use super::{AcceptedTcp, Command, FlowCounts, device::QueueDevice, frame::PacketInfo, now};
use crate::{
    ip_stack::{
        packet::PacketBuffer,
        tcp_conn::{
            TcpConnection, TcpConnectionControl,
            stack::{
                self, TCP_HANDSHAKE_TIMEOUT, TCP_PEER_SILENCE_TIMEOUT, pump_tcp, tcp_poll_delay,
            },
        },
        udp::{UdpConnection, UdpControl},
        wake::Wake,
    },
    resources::{Budget, PacketResourceLimits},
};
use parking_lot::Mutex;
use smoltcp::{
    iface::{Interface, PollResult, SocketHandle, SocketSet},
    socket::tcp::{Socket as TcpSocket, State},
    time::{Duration, Instant},
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering},
};
use tokio::sync::{mpsc, oneshot};

pub(super) const FIRST_EPHEMERAL_PORT: u16 = 49152;
pub(super) const LAST_EPHEMERAL_PORT: u16 = 65535;

pub(super) fn tcp_socket(buffer_size: usize) -> TcpSocket<'static> {
    let mut socket = stack::tcp_socket(buffer_size);
    socket.set_timeout(Some(TCP_HANDSHAKE_TIMEOUT));
    socket
}

pub(super) struct TcpEntry {
    pub(super) control: Arc<TcpConnectionControl>,
    pub(super) remote: SocketAddr,
    pub(super) local: SocketAddr,
    pub(super) outbound: bool,
    pub(super) established: bool,
    pub(super) pending_connect: Option<(oneshot::Sender<io::Result<TcpConnection>>, TcpConnection)>,
    pub(super) pending_accept: Option<(mpsc::OwnedPermit<AcceptedTcp>, AcceptedTcp)>,
}
impl TcpEntry {
    pub(super) fn pump(&mut self, handle: SocketHandle, socket: &mut TcpSocket<'_>, now: Instant) {
        if !self.established && matches!(socket.state(), State::Established | State::CloseWait) {
            self.established = true;
            socket.set_timeout(Some(TCP_PEER_SILENCE_TIMEOUT));
        }
        if let Some((result, _)) = &self.pending_connect {
            if result.is_closed() {
                self.pending_connect = None;
                socket.abort();
            } else if self.established {
                let (result, connection) = self.pending_connect.take().unwrap();
                let _ = result.send(Ok(connection));
            } else if socket.state() == State::Closed {
                let (result, _) = self.pending_connect.take().unwrap();
                let _ = result.send(Err(io::ErrorKind::ConnectionRefused.into()));
            }
        }
        if self.established
            && let Some((permit, connection)) = self.pending_accept.take()
        {
            // Unlike OwnedPermit::send, try_send drops the connection if the receiver is gone.
            let _ = permit.release().try_send(connection);
        }
        pump_tcp(handle, socket, &self.control, now);
    }
}
impl Drop for TcpEntry {
    fn drop(&mut self) {
        self.control.set_closed();
    }
}
pub(super) struct UdpEntry(pub(super) Arc<Mutex<UdpControl>>);
impl Drop for UdpEntry {
    fn drop(&mut self) {
        self.0.lock().close();
    }
}

pub(super) fn reconcile_tcp(
    tcp: &mut HashMap<SocketHandle, TcpEntry>,
    sockets: &mut SocketSet<'_>,
    counts: &FlowCounts,
) -> bool {
    let mut local_work = false;
    tcp.retain(|handle, entry| {
        let socket = sockets.get::<TcpSocket>(*handle);
        if socket.state() == State::Closed && socket.remote_endpoint().is_none() {
            sockets.remove(*handle);
            return false;
        }
        local_work |= socket.can_recv() && !entry.control.recv_buffer_full()
            || socket.can_send() && !entry.control.send_buffer_empty()
            || socket.state() != State::Closed && entry.control.should_abort();
        true
    });
    counts.tcp.store(tcp.len(), Ordering::Relaxed);
    local_work
}

pub(super) fn allocate_local(
    addresses: &[IpAddr],
    target: SocketAddr,
    next_port: &mut u16,
    tcp: &HashMap<SocketHandle, TcpEntry>,
    udp: &HashMap<SocketAddr, UdpEntry>,
) -> io::Result<SocketAddr> {
    let ip = addresses
        .iter()
        .find(|ip| ip.is_ipv4() == target.is_ipv4())
        .copied()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "WireGuard endpoint has no local address for this family",
            )
        })?;
    for _ in FIRST_EPHEMERAL_PORT..=LAST_EPHEMERAL_PORT {
        let port = *next_port;
        *next_port = if port == LAST_EPHEMERAL_PORT {
            FIRST_EPHEMERAL_PORT
        } else {
            port + 1
        };
        let local = SocketAddr::new(ip, port);
        if !udp.contains_key(&local) && !tcp.values().any(|entry| entry.local == local) {
            return Ok(local);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "WireGuard ephemeral ports exhausted",
    ))
}

type ConnectResult = oneshot::Sender<io::Result<TcpConnection>>;

pub(super) struct FlowTable {
    udp: HashMap<SocketAddr, UdpEntry>,
    tcp: HashMap<SocketHandle, TcpEntry>,
    sockets: SocketSet<'static>,
    addresses: Vec<IpAddr>,
    next_port: u16,
    limits: PacketResourceLimits,
    udp_budget: Arc<Budget>,
    wake: Wake,
}

impl FlowTable {
    pub(super) fn new(addresses: Vec<IpAddr>, limits: PacketResourceLimits, wake: Wake) -> Self {
        Self {
            udp: HashMap::new(),
            tcp: HashMap::new(),
            sockets: SocketSet::new(vec![]),
            addresses,
            next_port: FIRST_EPHEMERAL_PORT,
            udp_budget: Arc::new(Budget::new(limits.max_udp_queued_bytes)),
            limits,
            wake,
        }
    }

    pub(super) fn handle_command(
        &mut self,
        command: Command,
        iface: &mut Interface,
        device: &QueueDevice,
    ) {
        let target = match &command {
            Command::Tcp(target, _) | Command::Udp(target, _) => *target,
        };
        // Release closed UDP flows before admitting replacements.
        self.udp.retain(|_, entry| !entry.0.lock().closed);
        // Keep the port cursor progressing even if the command was canceled.
        let local = allocate_local(
            &self.addresses,
            target,
            &mut self.next_port,
            &self.tcp,
            &self.udp,
        );
        match command {
            Command::Tcp(_, result) if !result.is_closed() => {
                self.connect_tcp(iface, target, local, result);
            }
            Command::Udp(_, result) if !result.is_closed() => {
                let connection = local.and_then(|local| self.open_udp(target, local, device));
                let _ = result.send(connection);
            }
            _ => {}
        }
    }

    fn connect_tcp(
        &mut self,
        iface: &mut Interface,
        target: SocketAddr,
        local: io::Result<SocketAddr>,
        result: ConnectResult,
    ) {
        let local = match local {
            Ok(local) => local,
            Err(error) => {
                let _ = result.send(Err(error));
                return;
            }
        };
        if self.tcp_limit_reached() {
            let _ = result.send(Err(crate::resources::exhausted()));
            return;
        }
        let mut socket = tcp_socket(self.limits.tcp_buffer_size);
        if socket.connect(iface.context(), target, local).is_err() {
            let _ = result.send(Err(io::ErrorKind::InvalidInput.into()));
            return;
        }
        let (control, connection) = self.new_tcp_connection();
        self.tcp.insert(
            self.sockets.add(socket),
            TcpEntry {
                control,
                remote: target,
                local,
                outbound: true,
                established: false,
                pending_connect: Some((result, connection)),
                pending_accept: None,
            },
        );
    }

    fn tcp_limit_reached(&self) -> bool {
        self.limits
            .tcp_connection_limit()
            .is_some_and(|limit| self.tcp.len() >= limit)
    }

    fn new_tcp_connection(&self) -> (Arc<TcpConnectionControl>, TcpConnection) {
        let size = self.limits.tcp_buffer_size;
        let control = Arc::new(TcpConnectionControl::new(size, size));
        let connection = TcpConnection::new(control.clone(), self.wake.clone());
        (control, connection)
    }

    fn open_udp(
        &mut self,
        remote: SocketAddr,
        local: SocketAddr,
        device: &QueueDevice,
    ) -> io::Result<UdpConnection> {
        if [
            self.limits.max_udp_sessions,
            self.limits.max_udp_destinations,
        ]
        .into_iter()
        .flatten()
        .any(|limit| self.udp.len() >= limit)
        {
            return Err(crate::resources::exhausted());
        }
        let control = Arc::new(Mutex::new(UdpControl {
            local,
            remote,
            incoming: Default::default(),
            outgoing: Default::default(),
            reader: None,
            writer: None,
            closed: false,
            budget: self.udp_budget.clone(),
        }));
        let connection = UdpConnection {
            control: control.clone(),
            wake: self.wake.clone(),
            mtu: device.mtu,
            drops: device.drops.clone(),
        };
        self.udp.insert(local, UdpEntry(control));
        Ok(connection)
    }

    /// Reports whether the worker should count a drop.
    pub(super) fn receive_udp(
        &self,
        mut packet: PacketBuffer,
        info: PacketInfo,
        inbound: Option<&mpsc::Sender<PacketBuffer>>,
    ) -> bool {
        if let Some(entry) = self.udp.get(&info.target) {
            let mut control = entry.0.lock();
            if control.remote == info.source {
                packet.retain_range(info.transport_offset + 8..info.length);
                return !control.receive(packet);
            }
            return false;
        }
        inbound.is_some_and(|queue| queue.try_send(packet).is_err())
    }

    pub(super) fn receive_tcp(
        &mut self,
        packet: PacketBuffer,
        info: PacketInfo,
        iface: &mut Interface,
        device: &mut QueueDevice,
        accepted: Option<&mpsc::Sender<AcceptedTcp>>,
    ) {
        let known = self.tcp.iter().find_map(|(handle, entry)| {
            (entry.remote == info.source && entry.local == info.target).then_some(*handle)
        });
        match known {
            Some(handle) => {
                self.poll_ingress(iface, device, packet);
                self.remove_reset_open(handle);
            }
            // Let smoltcp reset stale flows without admitting new flows.
            None if !info.syn => self.poll_ingress(iface, device, packet),
            None => {
                if let Some(accepted) = accepted {
                    self.accept_tcp(packet, info, iface, device, accepted);
                }
            }
        }
    }

    fn accept_tcp(
        &mut self,
        packet: PacketBuffer,
        info: PacketInfo,
        iface: &mut Interface,
        device: &mut QueueDevice,
        accepted: &mpsc::Sender<AcceptedTcp>,
    ) {
        if self
            .tcp
            .values()
            .any(|entry| entry.outbound && entry.local == info.target)
            || self.tcp_limit_reached()
        {
            return;
        }
        let Ok(permit) = accepted.clone().try_reserve_owned() else {
            return;
        };
        let mut socket = tcp_socket(self.limits.tcp_buffer_size);
        if socket.listen(info.target).is_err() {
            return;
        }
        let handle = self.sockets.add(socket);
        self.poll_ingress(iface, device, packet);
        // Admit the flow once smoltcp accepts the SYN.
        if self.sockets.get::<TcpSocket>(handle).state() != State::SynReceived {
            self.sockets.remove(handle);
            return;
        }
        let (control, connection) = self.new_tcp_connection();
        let accepted = AcceptedTcp {
            connection,
            source: info.source,
            target: info.target,
        };
        self.tcp.insert(
            handle,
            TcpEntry {
                control,
                remote: info.source,
                local: info.target,
                outbound: false,
                established: false,
                pending_connect: None,
                pending_accept: Some((permit, accepted)),
            },
        );
    }

    fn poll_ingress(
        &mut self,
        iface: &mut Interface,
        device: &mut QueueDevice,
        packet: PacketBuffer,
    ) {
        device.packet = Some(packet);
        iface.poll_ingress_single(now(), device, &mut self.sockets);
    }

    fn remove_reset_open(&mut self, handle: SocketHandle) {
        // Release a reset passive open before smoltcp can match another peer's SYN to it.
        let socket = self.sockets.get::<TcpSocket>(handle);
        if !self.tcp[&handle].outbound
            && matches!(socket.state(), State::Listen | State::Closed)
            && socket.remote_endpoint().is_none()
        {
            self.sockets.remove(handle);
            self.tcp.remove(&handle);
        }
    }

    pub(super) fn pump(&mut self, device: &QueueDevice) {
        for (&handle, entry) in &mut self.tcp {
            entry.pump(handle, self.sockets.get_mut::<TcpSocket>(handle), now());
        }
        self.udp.retain(|_, entry| {
            let mut control = entry.0.lock();
            if control.closed {
                return false;
            }
            while let Some(datagram) = control.outgoing.pop_front() {
                device.emit(datagram.packet);
            }
            if let Some(writer) = control.writer.take() {
                writer.wake();
            }
            true
        });
    }

    pub(super) fn flush_egress(&mut self, iface: &mut Interface, device: &mut QueueDevice) {
        for _ in 0..8 {
            if iface.poll_egress(now(), device, &mut self.sockets) == PollResult::None {
                break;
            }
        }
    }

    pub(super) fn reconcile(&mut self, counts: &FlowCounts) -> bool {
        let local_work = reconcile_tcp(&mut self.tcp, &mut self.sockets, counts);
        counts.outbound_udp.store(self.udp.len(), Ordering::Relaxed);
        local_work
    }

    pub(super) fn next_delay(&self, iface: &mut Interface, timestamp: Instant) -> Option<Duration> {
        tcp_poll_delay(
            timestamp,
            iface.poll_delay(timestamp, &self.sockets),
            self.tcp.values().map(|entry| &*entry.control),
        )
    }
}
