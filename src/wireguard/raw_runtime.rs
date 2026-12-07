//! Bounded packet relay for the standalone WireGuard raw-IP path.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    sync::{Arc, atomic::Ordering},
};

use tokio::{
    io::unix::AsyncFd,
    sync::{mpsc, oneshot},
};

use crate::{
    atomic::AtomicU64,
    config::raw_tun::RawTunnelPlan,
    ip_stack::{packet::PacketBuffer, packet_io::PacketIo, raw_packet},
    socket_util::EgressSockets,
};

use super::{
    PeerSettings,
    backend::Backend,
    io::{Factory, IpSink, IpSource},
    raw_policy::{Direction, RawIpPolicy},
    report_backend_fallback,
};

const QUEUE_PACKETS: usize = 64;

pub(crate) async fn run(
    mut tun: AsyncFd<impl PacketIo + AsRawFd>,
    plan: RawTunnelPlan,
    egress: EgressSockets,
    shutdown: oneshot::Receiver<()>,
    ready: &mut Option<oneshot::Sender<io::Result<()>>>,
) -> io::Result<()> {
    let config = &plan.device;
    let peer = peer_settings(&plan)?;
    let bind = bind_address(plan.endpoint);
    let drops = Arc::new(AtomicU64::default());
    report_backend_fallback(0, config, plan.backend);
    let (udp, released, _) = Factory::new(
        Some(bind),
        config.bind_interface.clone(),
        drops.clone(),
        &egress,
    )?;
    let (to_peer, peer_input) = mpsc::channel(QUEUE_PACKETS);
    let (peer_output, mut from_peer) = mpsc::channel(QUEUE_PACKETS);
    let mut device = Backend::start(
        plan.backend.provider,
        config,
        vec![peer],
        udp,
        IpSink {
            sender: peer_output,
            wake: None,
            mtu: config.mtu,
            drops: drops.clone(),
        },
        IpSource {
            receiver: peer_input,
            #[cfg(feature = "wireguard")]
            mtu: config.mtu,
        },
    )
    .await?;
    let result = if ready.take().is_none_or(|ready| ready.send(Ok(())).is_ok()) {
        tokio::select! {
            biased;
            _ = shutdown => Ok(()),
            _ = device.wait() => Err(io::Error::other("raw WireGuard backend stopped unexpectedly")),
            _result = relay(&mut tun, &to_peer, &mut from_peer, &plan.policy, config.mtu, &drops) => _result,
        }
    } else {
        Ok(())
    };
    // Close the receive queue before taking the backend's teardown lock.
    // GotaTun may be holding a read lock while waiting for capacity here.
    drop(from_peer);
    drop(to_peer);
    drop(tun);
    device.stop().await;
    let _ = released.await;
    log::info!(
        "Raw IP TUN stopped, packet drops={}",
        drops.load(Ordering::Relaxed)
    );
    result
}

fn peer_settings(plan: &RawTunnelPlan) -> io::Result<PeerSettings> {
    let [peer] = plan.device.peers.as_slice() else {
        return Err(io::Error::other("raw WireGuard plan requires one peer"));
    };
    let allowed_ips = peer
        .allowed_ips
        .iter()
        .map(|prefix| {
            prefix
                .parse()
                .map_err(|_| io::Error::other("invalid raw WireGuard peer CIDR"))
        })
        .collect::<io::Result<_>>()?;
    Ok(PeerSettings {
        public_key: peer.public_key.clone(),
        preshared_key: peer.pre_shared_key.clone(),
        allowed_ips,
        endpoint: Some(plan.endpoint),
        keepalive: (peer.persistent_keepalive != 0).then_some(peer.persistent_keepalive),
    })
}

fn bind_address(peer: SocketAddr) -> SocketAddr {
    let address = if peer.is_ipv6() {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    SocketAddr::new(address, 0)
}

async fn relay(
    tun: &mut AsyncFd<impl PacketIo + AsRawFd>,
    to_peer: &mpsc::Sender<PacketBuffer>,
    from_peer: &mut mpsc::Receiver<PacketBuffer>,
    policy: &RawIpPolicy,
    mtu: u16,
    drops: &AtomicU64,
) -> io::Result<()> {
    loop {
        tokio::task::consume_budget().await;
        tokio::select! {
            _packet = receive(tun) => {
                let packet = _packet?;
                let sent = if allowed(&packet, policy, mtu, Direction::FromTun) {
                    enqueue(to_peer, packet)?
                } else {
                    false
                };
                if !sent {
                    drops.fetch_add(1, Ordering::Relaxed);
                }
            }
            _packet = from_peer.recv() => {
                let mut packet = _packet.ok_or_else(|| io::Error::other("raw WireGuard input closed"))?;
                if !allowed(&packet, policy, mtu, Direction::FromPeer)
                    || !tun.get_ref().send_stack(&mut packet, None)?
                {
                    drops.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

async fn receive(tun: &mut AsyncFd<impl PacketIo + AsRawFd>) -> io::Result<PacketBuffer> {
    loop {
        let mut readable = tun.readable_mut().await?;
        if let Ok(result) = readable.try_io(|tun| {
            tun.get_mut()
                .receive()?
                .ok_or_else(|| io::ErrorKind::WouldBlock.into())
        }) {
            return result;
        }
    }
}

fn allowed(packet: &[u8], policy: &RawIpPolicy, mtu: u16, direction: Direction) -> bool {
    raw_packet::addresses(packet, mtu).is_ok_and(|addresses| policy.allows(addresses, direction))
}

fn enqueue(sender: &mpsc::Sender<PacketBuffer>, packet: PacketBuffer) -> io::Result<bool> {
    match sender.try_send(packet) {
        Ok(()) => Ok(true),
        Err(mpsc::error::TrySendError::Full(_)) => Ok(false),
        Err(mpsc::error::TrySendError::Closed(_)) => {
            Err(io::Error::other("raw WireGuard output closed"))
        }
    }
}
