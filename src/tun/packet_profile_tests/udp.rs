use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Duration};

use serde_json::{Value, json};
use tokio::{net::UdpSocket, time::timeout};
use tokio_util::sync::CancellationToken;

use crate::ip_stack::{
    packet::PacketBuffer,
    udp_packet::{build_udp_packet, parse_udp_packet},
};
use crate::sniff::udp::{RepeatInitial, RepeatProgress};

use super::{PacketRelay, STEP_TIMEOUT};

mod paced;
mod paced_lifecycle;

const QUIET_WINDOW: Duration = Duration::from_millis(150);

fn quinn_client(roots: rustls::RootCertStore) -> quinn::Endpoint {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let config = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(config)));
    endpoint
}

pub(crate) async fn quinn_initial() -> Vec<u8> {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = quinn_client(rustls::RootCertStore::empty());
    let _connecting = endpoint
        .connect(sink.local_addr().unwrap(), "quic.test")
        .unwrap();
    let mut datagram = vec![0; 2048];
    let length = timeout(STEP_TIMEOUT, sink.recv(&mut datagram))
        .await
        .expect("Quinn did not emit an Initial datagram")
        .unwrap();
    endpoint.close(0u32.into(), b"");
    datagram.truncate(length);
    assert_eq!(&datagram[1..5], &1u32.to_be_bytes());
    assert!(matches!(
        RepeatInitial::start(&datagram),
        Some(RepeatProgress::Complete { repeat: true })
    ));
    datagram
}

async fn expect_datagram(origin: &UdpSocket, payload: &[u8]) -> SocketAddr {
    let mut buffer = [0; 2048];
    let (length, peer) = timeout(STEP_TIMEOUT, origin.recv_from(&mut buffer))
        .await
        .expect("the expected UDP datagram did not reach its selected origin")
        .unwrap();
    assert_eq!(&buffer[..length], payload);
    peer
}

async fn assert_no_extra_copy(origin: &UdpSocket) {
    let mut buffer = [0; 2048];
    assert!(
        timeout(QUIET_WINDOW, origin.recv_from(&mut buffer))
            .await
            .is_err(),
        "the profile emitted more than one additional copy"
    );
}

async fn reply(
    origin: &UdpSocket,
    relay: &mut PacketRelay,
    outbound_peer: SocketAddr,
    source: SocketAddr,
    destination: SocketAddr,
) {
    let payload = b"loopback reply";
    origin.send_to(payload, outbound_peer).await.unwrap();
    let expected = build_udp_packet(payload, destination, source).unwrap();
    assert_eq!(&relay.recv().await[..], &expected[..]);
}

fn repeat_config(named: &UdpSocket, fallback: &UdpSocket) -> (Value, Value) {
    let profiles = json!({"repeat": {"strategy": "quic_initial_repeat"}});
    let rules = json!([
        {"conditions": {"protocol": "quic"}, "anti_dpi": "repeat", "override_address": named.local_addr().unwrap()},
        {"conditions": {"network": "udp"}, "override_address": fallback.local_addr().unwrap()},
    ]);
    (profiles, rules)
}

async fn repeat_exchange(
    relay: &mut PacketRelay,
    origin: &UdpSocket,
    initial: &[u8],
    source: SocketAddr,
    destination: SocketAddr,
) -> SocketAddr {
    relay.send(&build_udp_packet(initial, source, destination).unwrap());
    let peer = expect_datagram(origin, initial).await;
    assert_eq!(expect_datagram(origin, initial).await, peer);
    assert_no_extra_copy(origin).await;
    reply(origin, relay, peer, source, destination).await;
    peer
}

#[tokio::test]
async fn packet_flow_repeats_direct_quic_initial_and_routes_ordinary_udp_to_fallback() {
    let named = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (profiles, rules) = repeat_config(&named, &fallback);
    let mut relay = PacketRelay::start(profiles, rules, false).await;
    let source = "192.0.2.2:41001".parse().unwrap();
    let destination = "192.0.2.99:443".parse().unwrap();
    let initial = quinn_initial().await;
    repeat_exchange(&mut relay, &named, &initial, source, destination).await;

    let source = "192.0.2.2:41002".parse().unwrap();
    let ordinary = b"ordinary UDP";
    relay.send(&build_udp_packet(ordinary, source, destination).unwrap());
    let peer = expect_datagram(&fallback, ordinary).await;
    reply(&fallback, &mut relay, peer, source, destination).await;
    relay.stop().await;
}

const QUIC_HOST: &str = "quic.test";

fn quinn_peers() -> (quinn::Endpoint, quinn::Endpoint) {
    let cert = rcgen::generate_simple_self_signed(vec![QUIC_HOST.into()]).unwrap();
    let certificate = cert.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let server =
        quinn::ServerConfig::with_single_cert(vec![certificate.clone()], key.into()).unwrap();
    let origin = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    (quinn_client(roots), origin)
}

async fn exchange_quic_stream(
    client: &quinn::Endpoint,
    ingress: SocketAddr,
    origin: &quinn::Endpoint,
) {
    let connecting = client.connect(ingress, QUIC_HOST).unwrap();
    let accepting = async { origin.accept().await.unwrap().await };
    let (client, server) = tokio::join!(connecting, accepting);
    let client = client.unwrap();
    let server = server.unwrap();
    let request = b"packet-flow request";
    let response = b"trusted QUIC response";
    tokio::join!(
        async {
            let (mut send, mut receive) = client.open_bi().await.unwrap();
            send.write_all(request).await.unwrap();
            send.finish().unwrap();
            assert_eq!(receive.read_to_end(response.len()).await.unwrap(), response);
        },
        async {
            let (mut send, mut receive) = server.accept_bi().await.unwrap();
            assert_eq!(receive.read_to_end(request.len()).await.unwrap(), request);
            send.write_all(response).await.unwrap();
            send.finish().unwrap();
            assert_eq!(send.stopped().await.unwrap(), None);
        },
    );
}

async fn bridge_quic_client(
    relay: &mut PacketRelay,
    ingress: &UdpSocket,
    client: SocketAddr,
    source: SocketAddr,
    destination: SocketAddr,
    done: &CancellationToken,
) {
    let mut buffer = [0; 2048];
    loop {
        tokio::select! {
            biased;
            _ = done.cancelled() => return,
            _datagram = ingress.recv_from(&mut buffer) => {
                let (length, sender) = _datagram.unwrap();
                assert_eq!(sender, client);
                relay.send(&build_udp_packet(&buffer[..length], source, destination).unwrap());
            }
            _wire = relay.recv() => {
                let (payload, sender, target) = parse_udp_packet(PacketBuffer::copy_from_slice(&_wire)).unwrap();
                assert_eq!((sender, target), (destination, source));
                ingress.send_to(&payload, client).await.unwrap();
            }
        }
    }
}

async fn forward_after_initial_loss(
    socket: &UdpSocket,
    origin: SocketAddr,
    done: &CancellationToken,
) -> bool {
    let mut buffer = [0; 2048];
    let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
    let first = &buffer[..length];
    assert!(matches!(
        RepeatInitial::start(first),
        Some(RepeatProgress::Complete { repeat: true })
    ));
    assert_eq!(expect_datagram(socket, first).await, peer);
    // Drop the original and let only the identical copy reach the QUIC origin.
    socket.send_to(first, origin).await.unwrap();
    let mut seen = HashSet::from([first.to_vec()]);
    let mut saw_short_header = false;
    loop {
        let datagram = tokio::select! {
            biased;
            _ = done.cancelled() => return saw_short_header,
            _datagram = socket.recv_from(&mut buffer) => _datagram,
        };
        let (length, sender) = datagram.unwrap();
        let packet = &buffer[..length];
        let destination = if sender == origin {
            peer
        } else {
            assert_eq!(sender, peer);
            record_unique_quic_datagram(&mut seen, packet);
            saw_short_header |= packet[0] & 0x80 == 0;
            origin
        };
        socket.send_to(packet, destination).await.unwrap();
    }
}

fn record_unique_quic_datagram(seen: &mut HashSet<Vec<u8>>, packet: &[u8]) {
    assert!(
        seen.len() < 64,
        "too many QUIC datagrams before test completion"
    );
    assert!(
        seen.insert(packet.to_vec()),
        "unexpected additional QUIC copy"
    );
}

#[tokio::test]
async fn packet_flow_completes_trusted_quic_exchange_after_initial_loss() {
    let (client, origin) = quinn_peers();
    let ingress = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let loss = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (profiles, rules) = repeat_config(&loss, &fallback);
    let mut relay = PacketRelay::start(profiles, rules, false).await;
    let source = "192.0.2.2:41001".parse().unwrap();
    let destination = "192.0.2.99:443".parse().unwrap();
    let done = CancellationToken::new();
    let result = timeout(STEP_TIMEOUT, async {
        tokio::join!(
            async {
                exchange_quic_stream(&client, ingress.local_addr().unwrap(), &origin).await;
                tokio::time::sleep(QUIET_WINDOW).await;
                done.cancel();
            },
            bridge_quic_client(
                &mut relay,
                &ingress,
                client.local_addr().unwrap(),
                source,
                destination,
                &done
            ),
            forward_after_initial_loss(&loss, origin.local_addr().unwrap(), &done),
        )
    })
    .await;
    relay.stop().await;
    let ((), (), saw_short_header) =
        result.expect("QUIC exchange after Initial loss did not finish");
    assert!(
        saw_short_header,
        "expected protected traffic after the handshake"
    );
}

#[cfg(windows)]
async fn expect_no_delivery(named: &UdpSocket, fallback: &UdpSocket) {
    let mut named_buffer = [0; 2048];
    let mut fallback_buffer = [0; 2048];
    let received = timeout(QUIET_WINDOW, async {
        tokio::select! {
            _datagram = named.recv_from(&mut named_buffer) => ("selected", _datagram),
            _datagram = fallback.recv_from(&mut fallback_buffer) => ("fallback", _datagram),
        }
    })
    .await;
    assert!(
        received.is_err(),
        "a denied UDP flow reached an origin ({received:?})"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn managed_windows_packet_flow_rejects_new_quic_egress_bound_to_tunnel() {
    let named = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (egress, policy, index) = super::managed_loopback_egress();
    let (profiles, rules) = repeat_config(&named, &fallback);
    let mut relay = PacketRelay::start_with_egress(profiles, rules, false, &egress).await;
    let source = "192.0.2.2:41001".parse().unwrap();
    let destination = "192.0.2.99:443".parse().unwrap();
    let initial = quinn_initial().await;
    let peer = repeat_exchange(&mut relay, &named, &initial, source, destination).await;

    policy.set_tunnel(index);
    let error = egress
        .udp_for(named.local_addr().unwrap(), None)
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    let fresh = "192.0.2.2:41002".parse().unwrap();
    relay.send(&build_udp_packet(&initial, fresh, destination).unwrap());

    // The existing flow should still move packets while the new flow is refused.
    let control = b"existing UDP flow";
    relay.send(&build_udp_packet(control, source, destination).unwrap());
    assert_eq!(expect_datagram(&named, control).await, peer);
    reply(&named, &mut relay, peer, source, destination).await;
    expect_no_delivery(&named, &fallback).await;
    relay.stop().await;
}
