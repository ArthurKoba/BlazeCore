use std::{
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr},
    ops::AsyncFnOnce,
    panic::AssertUnwindSafe,
};

use etherparse::PacketBuilder;
use futures::FutureExt;
use serde_json::{Value, json};
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, TcpPacket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

use super::{PacketRelay, STEP_TIMEOUT};

const CLIENT: [u8; 4] = [10, 23, 0, 2];
const TARGET: [u8; 4] = [198, 51, 100, 9];
const CLIENT_PORT: u16 = 12001;
const TARGET_PORT: u16 = 8080;
const REQUEST_HOST: &str = "protected.test";
const REQUEST_HEAD: &[u8] = b"POST /case HTTP/1.1\r\nHost:\t protected.test:8080 \r\n";
const EXPECTED_HEAD: &[u8] = b"POST /case HTTP/1.1\r\nhOsT:\t PrOtEcTeD.TeSt:8080 \r\n";
const REMAINDER: &[u8] =
    b"Content-Length: 4\r\n\r\nbodyGET /next HTTP/1.1\r\nHost: protected.test\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

fn client_packet(sequence: u32, ack: Option<u32>, fin: bool, payload: &[u8]) -> Vec<u8> {
    let builder =
        PacketBuilder::ipv4(CLIENT, TARGET, 64).tcp(CLIENT_PORT, TARGET_PORT, sequence, 8192);
    let builder = match ack {
        Some(ack) => builder.ack(ack),
        None => builder.syn(),
    };
    let builder = if fin { builder.fin() } else { builder };
    let mut bytes = Vec::new();
    builder.write(&mut bytes, payload).unwrap();
    bytes
}

fn reply_packet(bytes: &[u8]) -> TcpPacket<&[u8]> {
    let ip = Ipv4Packet::new_checked(bytes).unwrap();
    assert_eq!(ip.src_addr().octets(), TARGET);
    assert_eq!(ip.dst_addr().octets(), CLIENT);
    assert_eq!(ip.next_header(), IpProtocol::Tcp);
    assert_eq!(usize::from(ip.total_len()), bytes.len());
    assert!(ip.verify_checksum());
    let tcp = TcpPacket::new_checked(&bytes[usize::from(ip.header_len())..]).unwrap();
    assert_eq!(tcp.src_port(), TARGET_PORT);
    assert_eq!(tcp.dst_port(), CLIENT_PORT);
    assert!(tcp.verify_checksum(
        &IpAddress::from(ip.src_addr()),
        &IpAddress::from(ip.dst_addr())
    ));
    tcp
}

async fn send_request(relay: &mut PacketRelay, half_close: bool) -> (u32, u32) {
    relay.send(&client_packet(100, None, false, &[]));
    let bytes = relay.recv().await;
    let syn_ack = reply_packet(&bytes);
    assert!(syn_ack.syn() && syn_ack.ack() && !syn_ack.rst());
    assert_eq!(syn_ack.ack_number().0, 101);
    let ack = (syn_ack.seq_number().0 as u32).wrapping_add(1);
    let mut sequence = 101;
    relay.send(&client_packet(sequence, Some(ack), false, &[]));
    for fragment in [&REQUEST_HEAD[..5], &REQUEST_HEAD[5..], REMAINDER] {
        relay.send(&client_packet(sequence, Some(ack), false, fragment));
        sequence += fragment.len() as u32;
    }
    if half_close {
        relay.send(&client_packet(sequence, Some(ack), true, &[]));
        sequence += 1;
    }
    (sequence, ack)
}

async fn receive_response(relay: &mut PacketRelay, sequence: u32, mut ack: u32) {
    let mut received = Vec::new();
    loop {
        let bytes = relay.recv().await;
        let tcp = reply_packet(&bytes);
        assert!(!tcp.rst());
        if tcp.payload().is_empty() && !tcp.fin() {
            continue;
        }
        let offset = tcp.seq_number().0.wrapping_sub(ack as i32);
        if offset < 0 {
            // Repeat the ACK if a retransmission arrived before the earlier ACK was processed.
            relay.send(&client_packet(sequence, Some(ack), false, &[]));
            continue;
        }
        assert_eq!(offset, 0);
        received.extend_from_slice(tcp.payload());
        ack = ack.wrapping_add(tcp.payload().len() as u32 + u32::from(tcp.fin()));
        relay.send(&client_packet(sequence, Some(ack), false, &[]));
        if tcp.fin() {
            break;
        }
    }
    assert_eq!(received, RESPONSE);
}

async fn serve_origin(origin: &TcpListener) {
    let (mut stream, _) = origin.accept().await.unwrap();
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, [EXPECTED_HEAD, REMAINDER].concat());
    stream.write_all(RESPONSE).await.unwrap();
    stream.shutdown().await.unwrap();
}

fn http_profiles() -> Value {
    json!({
        "http-case": {
            "strategy": "http_host_case",
            "host_spelling": "hOsT",
            "mix_domain_case": true,
        },
    })
}

fn http_rules(origin: SocketAddr, fallback: Value) -> Value {
    json!([
        {
            "conditions": {"all": [{"protocol": "http"}, {"domain": [REQUEST_HOST]}]},
            "action": "allow",
            "anti_dpi": "http-case",
            "override_address": origin,
        },
        fallback,
    ])
}

async fn with_relay(
    mut relay: PacketRelay,
    stalled: &str,
    exchange: impl AsyncFnOnce(&mut PacketRelay),
) {
    let result = AssertUnwindSafe(timeout(STEP_TIMEOUT, exchange(&mut relay)))
        .catch_unwind()
        .await;
    relay.stop().await;
    match result {
        Ok(result) => result.expect(stalled),
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

async fn expect_http_exchange(relay: PacketRelay, origin: &TcpListener) {
    with_relay(relay, "packet-flow HTTP exchange stalled", async |relay| {
        let client = async {
            let (sequence, ack) = send_request(relay, true).await;
            receive_response(relay, sequence, ack).await;
        };
        tokio::join!(serve_origin(origin), client);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packet_flow_tcp_sniffed_host_selects_http_profile() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rules = http_rules(origin.local_addr().unwrap(), json!("block-all"));
    let relay = PacketRelay::start(http_profiles(), rules, true).await;
    expect_http_exchange(relay, &origin).await;
}

#[tokio::test]
async fn packet_flow_stop_releases_active_tcp_and_udp_children() {
    use crate::ip_stack::udp_packet::build_udp_packet;

    let tcp_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rules = http_rules(
        tcp_origin.local_addr().unwrap(),
        json!({
            "conditions": {"network": "udp"},
            "client_chain": "direct",
            "override_address": udp_origin.local_addr().unwrap(),
        }),
    );
    let mut relay = PacketRelay::start(http_profiles(), rules, true).await;
    let (mut upstream, udp_binding) = timeout(STEP_TIMEOUT, async {
        let (_, accepted) = tokio::join!(send_request(&mut relay, false), tcp_origin.accept());
        let (mut upstream, _) = accepted.unwrap();
        let expected = [EXPECTED_HEAD, REMAINDER].concat();
        let mut received = vec![0; expected.len()];
        upstream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);

        let source = "192.0.2.2:41001".parse().unwrap();
        let destination = "192.0.2.3:8081".parse().unwrap();
        relay.send(&build_udp_packet(b"active", source, destination).unwrap());
        let mut received = [0; 32];
        let (len, peer) = udp_origin.recv_from(&mut received).await.unwrap();
        assert_eq!(&received[..len], b"active");
        assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
        // The wire source is loopback, but Direct binds its outbound socket to the wildcard.
        let binding = SocketAddr::from((Ipv4Addr::UNSPECIFIED, peer.port()));
        assert_eq!(
            std::net::UdpSocket::bind(binding).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
        assert_eq!(
            upstream.try_read(&mut [0]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        (upstream, binding)
    })
    .await
    .expect("both local packet relay flows did not become active");

    relay.stop().await;
    // Bind synchronously so a detached destination cannot be reaped by another poll.
    let _rebound =
        std::net::UdpSocket::bind(udp_binding).expect("UDP destination outlived relay stop");
    match timeout(STEP_TIMEOUT, upstream.read(&mut [0]))
        .await
        .unwrap()
    {
        Ok(0) => {}
        Err(error) if error.kind() == ErrorKind::ConnectionReset => {}
        other => panic!("TCP origin did not observe a closed relay socket: {other:?}"),
    }
}

#[cfg(windows)]
async fn receive_rejection(relay: &mut PacketRelay) {
    let (sequence, ack) = send_request(relay, true).await;
    loop {
        let bytes = relay.recv().await;
        let tcp = reply_packet(&bytes);
        assert!(tcp.payload().is_empty(), "rejected flow returned TCP data");
        if tcp.rst() {
            return;
        }
        if tcp.fin() {
            assert_eq!(tcp.seq_number().0 as u32, ack);
            relay.send(&client_packet(
                sequence,
                Some(ack.wrapping_add(1)),
                false,
                &[],
            ));
            return;
        }
    }
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packet_flow_tcp_http_profile_honors_managed_windows_egress() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rules = http_rules(
        origin.local_addr().unwrap(),
        json!({
            "conditions": {"network": "tcp"},
            "action": "allow",
            "override_address": fallback.local_addr().unwrap(),
        }),
    );
    let (egress, policy, index) = super::managed_loopback_egress();
    let relay = PacketRelay::start_with_egress(http_profiles(), rules.clone(), true, &egress).await;
    expect_http_exchange(relay, &origin).await;

    policy.set_tunnel(index);
    let relay = PacketRelay::start_with_egress(http_profiles(), rules, true, &egress).await;
    with_relay(relay, "managed TCP flow did not close", async |relay| {
        tokio::select! {
            biased;
            _result = origin.accept() => panic!("managed TCP flow reached the selected origin: {_result:?}"),
            _result = fallback.accept() => panic!("managed TCP flow reached the fallback origin: {_result:?}"),
            () = receive_rejection(relay) => {}
        }
    })
    .await;
}
