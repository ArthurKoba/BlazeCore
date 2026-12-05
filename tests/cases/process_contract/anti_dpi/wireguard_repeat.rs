use std::{net::SocketAddr, sync::Arc, time::Duration};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use etherparse::PacketBuilder;
use gotatun::{
    noise::{Tunn, TunnResult, index_table::IndexTable, rate_limiter::RateLimiter},
    packet::{Packet, WgKind},
    x25519::{PublicKey, StaticSecret},
};
use serde_json::json;
use tokio::{net::UdpSocket, time::timeout};

use super::{Process, replace_config};

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(3);
const QUIET_WINDOW: Duration = Duration::from_millis(350);

pub(super) fn tunnel(secret: u8, peer_secret: u8) -> Tunn {
    let private = StaticSecret::from([secret; 32]);
    let peer = PublicKey::from(&StaticSecret::from([peer_secret; 32]));
    let limiter = Arc::new(RateLimiter::new(&PublicKey::from(&private), 10));
    Tunn::new(
        private,
        peer,
        None,
        None,
        IndexTable::from_os_rng(),
        limiter,
    )
}

fn decode_wireguard(datagram: &[u8]) -> WgKind {
    Packet::from_bytes(datagram.into()).try_into_wg().unwrap()
}

async fn expect_native(origin: &UdpSocket, expected: &[u8]) -> (SocketAddr, Vec<u8>) {
    let mut buffer = vec![0; 2048];
    let (length, peer) = timeout(EXCHANGE_TIMEOUT, origin.recv_from(&mut buffer))
        .await
        .expect("expected the UDP datagram at the selected local origin")
        .unwrap();
    buffer.truncate(length);
    assert_eq!(buffer, expected);
    (peer, buffer)
}

async fn complete_handshake(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    client: &mut Tunn,
    server: &mut Tunn,
) -> SocketAddr {
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let first = client
        .format_handshake_initiation(false)
        .unwrap()
        .into_bytes();
    assert_eq!(first.as_ref().len(), 148);
    let (response, (peer, expected)) = tokio::join!(
        socks.send_to_with_timeout(target.clone(), first.as_ref(), EXCHANGE_TIMEOUT),
        async {
            // Only the second, byte-identical datagram reaches the fresh WireGuard peer.
            let (peer, _) = expect_native(origin, first.as_ref()).await;
            assert!(peer.ip().is_loopback());
            let (copy_peer, copy) = expect_native(origin, first.as_ref()).await;
            assert_eq!(copy_peer, peer);
            let TunnResult::WriteToNetwork(WgKind::HandshakeResp(response)) =
                server.handle_incoming_packet(decode_wireguard(&copy))
            else {
                panic!("the WireGuard responder did not accept the copied initiation");
            };
            let response = response.into_bytes();
            origin.send_to(response.as_ref(), peer).await.unwrap();
            (peer, response)
        },
    );
    let response = response.unwrap();
    assert_eq!(response, expected.as_ref());
    let TunnResult::WriteToNetwork(WgKind::Data(keepalive)) =
        client.handle_incoming_packet(decode_wireguard(&response))
    else {
        panic!("the WireGuard initiator did not accept the tunneled response");
    };

    let keepalive = keepalive.into_bytes();
    let frame = encode_udp_datagram(&target, keepalive.as_ref()).unwrap();
    socks
        .socket()
        .send_to(&frame, socks.relay_addr())
        .await
        .unwrap();
    let (sender, received) = expect_native(origin, keepalive.as_ref()).await;
    assert_eq!(sender, peer);
    assert!(matches!(
        server.handle_incoming_packet(decode_wireguard(&received)),
        TunnResult::WriteToTunnel(packet) if packet.is_empty()
    ));
    peer
}

fn test_ip_packet(source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::new();
    PacketBuilder::ipv4(source, destination, 64)
        .udp(41001, 41002)
        .write(&mut packet, payload)
        .unwrap();
    packet
}

fn assert_decrypted(tunnel: &mut Tunn, datagram: &[u8], expected: &[u8]) {
    let TunnResult::WriteToTunnel(packet) =
        tunnel.handle_incoming_packet(decode_wireguard(datagram))
    else {
        panic!("the WireGuard peer did not authenticate the transport datagram");
    };
    assert_eq!(packet.as_ref(), expected);
}

async fn exchange_transport(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    peer: SocketAddr,
    client: &mut Tunn,
    server: &mut Tunn,
) {
    let client_ip = [10, 23, 0, 2];
    let server_ip = [10, 23, 0, 1];
    let request = test_ip_packet(client_ip, server_ip, b"protected local request");
    let reply = test_ip_packet(server_ip, client_ip, b"protected local response");
    let encrypted = client
        .encapsulate_with_session(Packet::from_bytes(request.as_slice().into()))
        .unwrap()
        .into_bytes();
    let (received, expected_wire_reply) = tokio::join!(
        socks.send_to_with_timeout(
            SocksDestination::Ip(origin.local_addr().unwrap()),
            encrypted.as_ref(),
            EXCHANGE_TIMEOUT,
        ),
        async {
            let (sender, wire) = expect_native(origin, encrypted.as_ref()).await;
            assert_eq!(sender, peer);
            assert_decrypted(server, &wire, &request);
            let response = server
                .encapsulate_with_session(Packet::from_bytes(reply.as_slice().into()))
                .unwrap()
                .into_bytes();
            origin.send_to(response.as_ref(), peer).await.unwrap();
            response
        },
    );
    let response = received.unwrap();
    assert_eq!(response, expected_wire_reply.as_ref());
    assert_decrypted(client, &response, &reply);
}

async fn check_wireguard_route(proxy: SocketAddr, origin: &UdpSocket) {
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let mut client = tunnel(41, 42);
    let mut server = tunnel(42, 41);
    let peer = complete_handshake(&socks, origin, &mut client, &mut server).await;
    exchange_transport(&socks, origin, peer, &mut client, &mut server).await;

    let follow_up = b"ordinary UDP on the established destination";
    let (reply, ()) = tokio::join!(
        socks.send_to_with_timeout(
            SocksDestination::Ip(origin.local_addr().unwrap()),
            follow_up,
            EXCHANGE_TIMEOUT,
        ),
        async {
            assert_eq!(expect_native(origin, follow_up).await.0, peer);
            origin.send_to(follow_up, peer).await.unwrap();
        },
    );
    assert_eq!(reply.unwrap(), follow_up);
    assert!(
        timeout(QUIET_WINDOW, origin.recv_from(&mut [0; 2048]))
            .await
            .is_err(),
        "the selected destination received an extra datagram"
    );
}

#[tokio::test]
async fn anti_dpi_wireguard_repeat_completes_native_handshake_and_transport_after_first_loss() {
    let fixed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mapped = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let route = |origin: &UdpSocket| {
        json!({"all": [
            {"network": "udp"},
            {"destination_port": [origin.local_addr().unwrap().port()]},
        ]})
    };
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "initiation": {"strategy": "wireguard_initiation_repeat"},
        }}},
        {"client_group": "wireguard-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"wireguard": "initiation", "unmatched": "reject"}}},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": route(&fixed), "anti_dpi": "initiation"},
            {"conditions": route(&mapped), "client_chain": "wireguard-direct"},
            {"conditions": {"any_destination": true}, "action": "block"},
        ]},
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(reservation);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    timeout(Duration::from_secs(12), async {
        check_wireguard_route(proxy, &fixed).await;
        check_wireguard_route(proxy, &mapped).await;
    })
    .await
    .expect("the native WireGuard SOCKS exchanges did not finish");
}
