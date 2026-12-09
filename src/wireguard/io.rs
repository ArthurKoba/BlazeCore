use crate::atomic::AtomicU64;
use crate::ip_stack::{packet::PacketBuffer, wake::Wake};
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
};
use tokio::sync::{mpsc, oneshot};

const WSAEMSGSIZE: i32 = 10040;
const WSAECONNRESET: i32 = 10054;

pub(super) struct IpSink {
    pub sender: mpsc::Sender<PacketBuffer>,
    pub wake: Option<Wake>,
    pub mtu: u16,
    pub drops: Arc<AtomicU64>,
    pub budget: Option<Arc<tokio::sync::Semaphore>>,
}
impl IpSink {
    pub fn notify(&self) {
        if let Some(wake) = &self.wake {
            wake.notify();
        }
    }

    pub fn packet(&self, bytes: &[u8]) -> Option<PacketBuffer> {
        let packet = PacketBuffer::copy_from_slice(bytes);
        match &self.budget {
            Some(budget) => packet.reserve(budget),
            None => Some(packet),
        }
    }
}
#[cfg(feature = "amneziawg")]
impl IpSink {
    pub fn send_datagram(&self, packet: &[u8]) -> io::Result<()> {
        if packet.len() > self.mtu as usize {
            self.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let Some(packet) = self.packet(packet) else {
            self.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        match self.sender.try_send(packet) {
            Ok(()) => self.notify(),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.drops.fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
        Ok(())
    }
}
pub(super) struct IpSource {
    pub receiver: mpsc::Receiver<PacketBuffer>,
    #[cfg(feature = "wireguard")]
    pub mtu: u16,
}

struct Socket {
    socket: Option<tokio::net::UdpSocket>,
    closed: Option<oneshot::Sender<()>>,
    ipv6: bool,
    drops: Arc<AtomicU64>,
}
impl Drop for Socket {
    fn drop(&mut self) {
        // Releases the bind before notifying shutdown waiters.
        drop(self.socket.take());
        if let Some(closed) = self.closed.take() {
            let _ = closed.send(());
        }
    }
}
#[derive(Clone)]
pub(super) struct Udp(
    Arc<Socket>,
    #[cfg(windows)] Option<Arc<WindowsBridgeRouteGuard>>,
);
pub(super) struct Factory(Option<(UdpSender, UdpReceiver)>);

#[derive(Clone)]
pub(super) enum UdpSender {
    Direct(Udp),
    Detour(super::detour::Sender),
}

pub(super) enum UdpReceiver {
    Direct(Udp),
    Detour(super::detour::Receiver),
}

impl Factory {
    pub fn new(
        listen: Option<SocketAddr>,
        interface: Option<String>,
        drops: Arc<AtomicU64>,
        egress: &crate::socket_util::EgressSockets,
    ) -> io::Result<(Self, oneshot::Receiver<()>, SocketAddr)> {
        let socket = if let Some(listen) = listen {
            let socket = egress.udp_bound(listen.is_ipv6(), interface, Some(listen), None)?;
            tokio::net::UdpSocket::from_std(socket.into())?
        } else {
            egress.hostname_udp(interface)?
        };
        let local = socket.local_addr()?;
        let (closed, released) = oneshot::channel();
        let udp = Udp(
            Arc::new(Socket {
                socket: Some(socket),
                closed: Some(closed),
                ipv6: local.is_ipv6(),
                drops,
            }),
            #[cfg(windows)]
            None,
        );
        Ok((
            Self(Some((
                UdpSender::Direct(udp.clone()),
                UdpReceiver::Direct(udp),
            ))),
            released,
            local,
        ))
    }

    #[cfg(windows)]
    pub(super) fn guard_windows_bridge(
        &mut self,
        bridge: uuid::Uuid,
        network: crate::resources::NetworkRevision,
    ) {
        if let Some((UdpSender::Direct(socket), _)) = &mut self.0 {
            socket.1 = Some(Arc::new(WindowsBridgeRouteGuard {
                bridge,
                network,
                allowed: parking_lot::Mutex::default(),
            }));
        }
    }

    pub fn detour(sender: super::detour::Sender, receiver: super::detour::Receiver) -> Self {
        Self(Some((
            UdpSender::Detour(sender),
            UdpReceiver::Detour(receiver),
        )))
    }

    #[cfg(feature = "amneziawg")]
    pub fn into_pair(mut self) -> (UdpSender, UdpReceiver) {
        self.take_pair()
            .expect("unused UDP factory always contains transport")
    }

    pub(super) fn take_pair(&mut self) -> Option<(UdpSender, UdpReceiver)> {
        self.0.take()
    }
}

impl UdpSender {
    pub async fn send_datagram(&self, packet: &[u8], target: SocketAddr) -> io::Result<()> {
        match self {
            Self::Direct(socket) => socket.send_datagram(packet, target).await,
            Self::Detour(sender) => sender.send_to(packet, target),
        }
    }

    #[cfg(feature = "amneziawg")]
    pub fn supports_roaming(&self) -> bool {
        match self {
            Self::Direct(_) => true,
            Self::Detour(_) => false,
        }
    }
}

#[cfg(feature = "amneziawg")]
impl UdpReceiver {
    pub async fn recv_datagram(&mut self, dst: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Direct(socket) => socket.recv_datagram(dst).await,
            Self::Detour(receiver) => {
                let (datagram, source) = receiver.recv_datagram().await?;
                dst.get_mut(..datagram.len())
                    .ok_or(io::ErrorKind::InvalidInput)?
                    .copy_from_slice(&datagram);
                Ok((datagram.len(), source))
            }
        }
    }
}

#[cfg(windows)]
struct WindowsBridgeRouteGuard {
    bridge: uuid::Uuid,
    network: crate::resources::NetworkRevision,
    allowed: parking_lot::Mutex<BridgeRouteCache>,
}

#[cfg(windows)]
#[derive(Default)]
struct BridgeRouteCache {
    at: crate::resources::NetworkCheckpoint,
    endpoints: std::collections::HashSet<std::net::IpAddr>,
}

#[cfg(windows)]
impl WindowsBridgeRouteGuard {
    fn check(&self, address: std::net::IpAddr) -> io::Result<()> {
        let checkpoint = self.network.checkpoint();
        if checkpoint.cacheable() {
            let allowed = self.allowed.lock();
            if allowed.at == checkpoint && allowed.endpoints.contains(&address) {
                return Ok(());
            }
        }
        let routes_to_bridge = crate::desktop::bridge_transport_route(self.bridge)?;
        if routes_to_bridge(address)? {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "WireGuard transport route points to the packet bridge",
            ));
        }
        self.network.if_current(checkpoint, || {
            if checkpoint.cacheable() {
                let mut allowed = self.allowed.lock();
                if allowed.at != checkpoint || allowed.endpoints.len() == 64 {
                    allowed.at = checkpoint;
                    allowed.endpoints.clear();
                }
                allowed.endpoints.insert(address);
            }
        })?;
        Ok(())
    }
}

impl Udp {
    async fn send_datagram(&self, packet: &[u8], mut target: SocketAddr) -> io::Result<()> {
        #[cfg(windows)]
        if let Some(bridge) = &self.1 {
            bridge.check(target.ip().to_canonical())?;
        }
        if self.0.ipv6
            && let std::net::IpAddr::V4(ip) = target.ip()
        {
            target.set_ip(ip.to_ipv6_mapped().into());
        }
        let len = self
            .0
            .socket
            .as_ref()
            .unwrap()
            .send_to(packet, target)
            .await?;
        if len != packet.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
    #[cfg(feature = "wireguard")]
    pub(super) fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.0.socket.as_ref().unwrap().local_addr().map(Some)
    }

    pub(super) async fn recv_datagram(&self, dst: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let socket = self.0.socket.as_ref().unwrap();
        loop {
            match socket.recv_from(dst).await {
                Ok((len, source)) => return Ok((len, super::canonical_socket_addr(source))),
                // Winsock reports oversized datagrams and ICMP port unreachable here.
                Err(error)
                    if cfg!(windows)
                        && matches!(error.raw_os_error(), Some(WSAEMSGSIZE | WSAECONNRESET)) =>
                {
                    self.0.drops.fetch_add(1, Ordering::Relaxed);
                    tokio::task::yield_now().await;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

#[cfg(all(test, feature = "wireguard"))]
mod tests {
    use super::*;
    use gotatun::{packet::PacketBufPool, tun::IpSend};

    #[tokio::test]
    async fn decrypted_packets_wait_for_capacity_and_fail_only_when_closed() {
        let (sender, mut receiver) = mpsc::channel(1);
        let (wake, _wake_rx) = Wake::new().unwrap();
        let drops = Arc::default();
        let mut sink = IpSink {
            sender,
            wake: Some(wake),
            mtu: 1408,
            drops: Arc::clone(&drops),
            budget: None,
        };
        let bytes = crate::ip_stack::udp_packet::build_udp_packet(
            b"packet",
            "10.77.0.1:1".parse().unwrap(),
            "10.77.0.2:2".parse().unwrap(),
        )
        .unwrap();
        let pool: PacketBufPool = PacketBufPool::new(4);
        sink.sender
            .send(PacketBuffer::copy_from_slice(b"full"))
            .await
            .unwrap();
        let packet = pool.get().overwrite_with(&*bytes).try_into_ip().unwrap();
        {
            let send = sink.send(packet);
            tokio::pin!(send);
            assert!(futures::poll!(&mut send).is_pending());
            assert_eq!(&*receiver.recv().await.unwrap(), b"full");
            send.await.unwrap();
        }
        assert_eq!(&*receiver.recv().await.unwrap(), &*bytes);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        drop(receiver);
        let packet = pool.get().overwrite_with(&*bytes).try_into_ip().unwrap();
        assert_eq!(
            sink.send(packet).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
