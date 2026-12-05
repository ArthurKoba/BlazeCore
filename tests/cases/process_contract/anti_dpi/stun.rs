use std::{net::SocketAddr, time::Duration};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use serde_json::json;
use tokio::{net::UdpSocket, time::timeout};

use super::diagnostics::{SECRET, configured_anti_dpi_plans, rules_snapshot};
use super::{Process, replace_config};

const STUN_COOKIE: u32 = 0x2112_a442;
const UDP_TIMEOUT: Duration = Duration::from_secs(3);

#[path = "stun_dtls.rs"]
mod dtls;

pub(super) fn binding_packet(message_type: u16, transaction: &[u8; 12]) -> [u8; 20] {
    let mut packet = [0; 20];
    packet[..2].copy_from_slice(&message_type.to_be_bytes());
    packet[4..8].copy_from_slice(&STUN_COOKIE.to_be_bytes());
    packet[8..].copy_from_slice(transaction);
    packet
}

pub(super) fn binding_success(request: &[u8; 20], peer: SocketAddr) -> [u8; 32] {
    let SocketAddr::V4(peer) = peer else {
        panic!("expected the native IPv4 outbound peer");
    };
    assert!(peer.ip().is_loopback());
    let mut reply = [0; 32];
    reply[..20].copy_from_slice(request);
    reply[..4].copy_from_slice(&[0x01, 0x01, 0, 12]);
    // XOR-MAPPED-ADDRESS for the peer actually seen by the owned origin.
    reply[20..26].copy_from_slice(&[0, 0x20, 0, 8, 0, 1]);
    reply[26..28].copy_from_slice(&(peer.port() ^ 0x2112).to_be_bytes());
    let address = u32::from_be_bytes(peer.ip().octets()) ^ STUN_COOKIE;
    reply[28..].copy_from_slice(&address.to_be_bytes());
    reply
}

async fn receive_packet(origin: &UdpSocket, expected: &[u8]) -> SocketAddr {
    let mut incoming = [0; 1200];
    let (length, peer) = timeout(UDP_TIMEOUT, origin.recv_from(&mut incoming))
        .await
        .expect("expected STUN datagram at the loopback origin")
        .unwrap();
    assert_eq!(&incoming[..length], expected);
    peer
}

async fn binding_exchange(
    origin: &UdpSocket,
    socks: &Socks5UdpAssociation,
    request: &[u8; 20],
    expected_transmissions: usize,
) -> SocketAddr {
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let (reply, (peer, expected_reply)) = tokio::join!(
        socks.send_to_with_timeout(target, request, UDP_TIMEOUT),
        async {
            let peer = receive_packet(origin, request).await;
            for _ in 1..expected_transmissions {
                assert_eq!(receive_packet(origin, request).await, peer);
            }
            let reply = binding_success(request, peer);
            origin.send_to(&reply, peer).await.unwrap();
            (peer, reply)
        }
    );
    assert_eq!(reply.unwrap(), expected_reply);
    peer
}

#[tokio::test]
async fn anti_dpi_stun_binding_repeat_copies_only_the_first_binding_request() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "binding": {"strategy": "stun_binding_repeat", "repeat_copies": 2}
        }}},
        {"client_group": "stun-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"stun": "binding", "unmatched": "reject"}}},
        {"clash_api_address": controller, "secret": SECRET},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"protocol": "stun"}, "client_chain": "stun-direct"},
            {"conditions": {"any_destination": true}, "action": "block"}
        ]}
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        [
            Some(json!({
                "udp_protocols": {"stun": "stun_binding_repeat", "unmatched": "reject"},
                "udp_repeats": {"stun": {
                    "repeat_copies": 2, "repeat_delay_ms": null, "repeat_window_ms": null,
                    "max_repeat_payload_bytes": null,
                }},
            })),
            None,
        ]
    );

    timeout(Duration::from_secs(10), async {
        let binding = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
            .await
            .unwrap();
        let first = binding_packet(0x0001, b"binding-one!");
        let next = binding_packet(0x0001, b"binding-two!");
        let peer = binding_exchange(&origin, &binding, &first, 3).await;
        assert_eq!(binding_exchange(&origin, &binding, &next, 1).await, peer);

        let indication = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
            .await
            .unwrap();
        let incoming = binding_packet(0x0011, b"first-indic!");
        let frame = encode_udp_datagram(&SocksDestination::Ip(origin_addr), &incoming).unwrap();
        indication
            .socket()
            .send_to(&frame, indication.relay_addr())
            .await
            .unwrap();
        let indication_peer = receive_packet(&origin, &incoming).await;
        assert_ne!(indication_peer, peer);
        let late = binding_packet(0x0001, b"after-indic!");
        assert_eq!(
            binding_exchange(&origin, &indication, &late, 1).await,
            indication_peer
        );

        let mut extra = [0; 1200];
        assert!(
            timeout(Duration::from_millis(200), origin.recv_from(&mut extra))
                .await
                .is_err()
        );
    })
    .await
    .expect("the STUN SOCKS exchange timed out");
}
