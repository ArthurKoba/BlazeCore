use std::net::SocketAddr;

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

const MAX_QUIC_DATAGRAM: usize = 4096;
const MAX_IP_SOCKS_HEADER: usize = 22;

pub(super) async fn bridge_socks(
    bridge: &UdpSocket,
    client: SocketAddr,
    socks: &Socks5UdpAssociation,
    target: SocketAddr,
    done: &CancellationToken,
) {
    bridge_socks_observed(bridge, client, socks, target, done, |_| {}).await;
}

pub(super) async fn bridge_socks_observed(
    bridge: &UdpSocket,
    client: SocketAddr,
    socks: &Socks5UdpAssociation,
    target: SocketAddr,
    done: &CancellationToken,
    mut observe: impl FnMut(&[u8]),
) {
    let relay = socks.relay_addr();
    for address in [bridge.local_addr().unwrap(), client, relay, target] {
        assert!(address.ip().is_loopback() && address.port() != 0);
    }

    let target = SocksDestination::Ip(target);
    let header = encode_udp_datagram(&target, &[]).unwrap();
    // The extra byte lets us detect truncation on sockets that return the
    // received prefix instead of an error when the supplied buffer is short.
    let mut from_client = [0; MAX_QUIC_DATAGRAM + 1];
    let mut from_socks = [0; MAX_QUIC_DATAGRAM + MAX_IP_SOCKS_HEADER + 1];

    loop {
        tokio::select! {
            biased;
            _ = done.cancelled() => return,
            _received = bridge.recv_from(&mut from_client) => {
                let (length, sender) = _received.expect("receive from owned Quinn client");
                assert_eq!(sender, client);
                assert!(length <= MAX_QUIC_DATAGRAM);
                let packet = &from_client[..length];
                observe(packet);
                let frame = encode_udp_datagram(&target, packet).unwrap();
                if !send(socks.socket(), &frame, relay, done).await {
                    return;
                }
            }
            _received = socks.socket().recv_from(&mut from_socks) => {
                let (length, sender) = _received.expect("receive from owned SOCKS relay");
                assert_eq!(sender, relay);
                let packet = from_socks[..length]
                    .strip_prefix(header.as_slice())
                    .expect("unfragmented SOCKS response from the exact selected target");
                assert!(packet.len() <= MAX_QUIC_DATAGRAM);
                if !send(bridge, packet, client, done).await {
                    return;
                }
            }
        }
    }
}

async fn send(
    socket: &UdpSocket,
    packet: &[u8],
    destination: SocketAddr,
    done: &CancellationToken,
) -> bool {
    tokio::select! {
        _ = done.cancelled() => false,
        _sent = socket.send_to(packet, destination) => {
            assert_eq!(_sent.expect("send complete local UDP datagram"), packet.len());
            true
        }
    }
}
