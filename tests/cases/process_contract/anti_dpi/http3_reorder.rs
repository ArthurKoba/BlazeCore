use std::{
    collections::HashSet,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use blazecore_test_support::{
    quic::h3_alpn_with_extra_offers,
    socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram},
};
use bytes::{Bytes, BytesMut};
use quinn_proto::{
    FixedLengthConnectionIdParser, PartialDecode, TokenLog, TokenReuseError, TokenStore,
};
use rustls::NamedGroup;
use serde_json::{Value, json};
use tokio::{
    net::UdpSocket,
    sync::Notify,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::super::{PROTECTED, Process, quic_relay::bridge_socks, quinn_initials, replace_config};
use super::{
    Reply, origin, origin_configured,
    retry::{client, client_configured, get, initial_token, retry_token, serve_retry},
    serve_probe_connection,
};

const BODY: &[u8] = b"trusted HTTP/3 after QUIC Initial reordering";
const HOLD_MS: u64 = 100;
const INTER_SEND_DELAY_MS: u64 = 45;
const TIMING_TOLERANCE_MS: u64 = 20;
const PAIR: usize = 2;
const WIDE_FLIGHT: usize = 4;
const QUIET_WINDOW: Duration = Duration::from_millis(HOLD_MS + 50);
const TEST_TIMEOUT: Duration = Duration::from_secs(12);

async fn datagram(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = vec![0; 4096];
    let (length, sender) = socket.recv_from(&mut buffer).await.unwrap();
    buffer.truncate(length);
    (buffer, sender)
}

async fn send_socks(socks: &Socks5UdpAssociation, target: SocketAddr, payload: &[u8]) {
    let frame = encode_udp_datagram(&SocksDestination::Ip(target), payload).unwrap();
    let written = socks
        .socket()
        .send_to(&frame, socks.relay_addr())
        .await
        .unwrap();
    assert_eq!(written, frame.len());
}

async fn observed_initial(
    bridge: &UdpSocket,
    client_addr: SocketAddr,
    expected_token: &[u8],
) -> Vec<u8> {
    let (packet, sender) = datagram(bridge).await;
    assert_eq!(sender, client_addr);
    assert!(
        initial_token(&packet) == Some(expected_token),
        "the Initial did not carry the expected validation token"
    );
    assert_eq!(packet.len(), 1200);
    let cid = FixedLengthConnectionIdParser::new(0);
    let (_, tail) =
        PartialDecode::new(BytesMut::from(packet.as_slice()), &cid, &[1], false).unwrap();
    assert!(tail.is_none(), "expected a standalone QUIC v1 Initial");
    packet
}

async fn client_initial_flight(
    bridge: &UdpSocket,
    client_addr: SocketAddr,
    expected_token: &[u8],
    count: usize,
) -> Vec<Vec<u8>> {
    // Collect the genuine client flight before starting the hold at the proxy.
    let mut flight = Vec::with_capacity(count);
    for _ in 0..count {
        let packet = observed_initial(bridge, client_addr, expected_token).await;
        assert!(
            !flight.contains(&packet),
            "expected distinct packets in the initial flight"
        );
        flight.push(packet);
    }
    let first_ids = long_header_ids(&flight[0]);
    assert!(
        flight
            .iter()
            .all(|packet| long_header_ids(packet) == first_ids),
        "all Initials must belong to one client flight"
    );
    flight
}

#[derive(Clone, Copy)]
enum NativeOrder<'a> {
    InOrder,
    Reversed,
    Paced(&'a [usize]),
}

async fn observe_native_order(
    socks: &Socks5UdpAssociation,
    relay: &UdpSocket,
    flight: &[Vec<u8>],
    order: NativeOrder<'_>,
) -> (SocketAddr, Vec<Vec<u8>>) {
    let target = relay.local_addr().unwrap();
    let positions: Vec<_> = match order {
        NativeOrder::InOrder => (0..flight.len()).collect(),
        NativeOrder::Reversed => (0..flight.len()).rev().collect(),
        NativeOrder::Paced(positions) => positions.to_vec(),
    };
    assert_eq!(positions.len(), flight.len());
    let send = async {
        for packet in flight {
            send_socks(socks, target, packet).await;
        }
    };
    let receive = async {
        let mut native = Vec::with_capacity(flight.len());
        let mut peer = None;
        let mut previous_arrival = None;
        for (index, expected) in positions.into_iter().enumerate() {
            let (packet, sender) = datagram(relay).await;
            let arrival = Instant::now();
            assert_eq!(*peer.get_or_insert(sender), sender);
            assert!(sender.ip().is_loopback());
            assert!(
                packet == flight[expected],
                "the selected Direct socket produced a different Initial at index {index}"
            );
            if matches!(order, NativeOrder::Paced(_))
                && let Some(previous) = previous_arrival
            {
                let gap = arrival.duration_since(previous);
                assert!(
                    gap >= Duration::from_millis(INTER_SEND_DELAY_MS - TIMING_TOLERANCE_MS),
                    "the native gap before Initial {index} was only {gap:?}"
                );
            }
            previous_arrival = Some(arrival);
            native.push(packet);
        }
        (peer.expect("expected a native Direct peer"), native)
    };
    let (observed, ()) = tokio::join!(biased; receive, send);
    observed
}

async fn send_to_origin(relay: &UdpSocket, origin_addr: SocketAddr, flight: &[Vec<u8>]) {
    for packet in flight {
        assert_eq!(
            relay.send_to(packet, origin_addr).await.unwrap(),
            packet.len()
        );
    }
}

fn long_header_ids(packet: &[u8]) -> (&[u8], &[u8]) {
    let (destination_len, fields) = packet[5..].split_first().unwrap();
    let (destination, rest) = fields.split_at(usize::from(*destination_len));
    let (source_len, rest) = rest.split_first().unwrap();
    (destination, &rest[..usize::from(*source_len)])
}

async fn receive_actual_retry(
    relay: &UdpSocket,
    origin_addr: SocketAddr,
    socks: &Socks5UdpAssociation,
    peer: SocketAddr,
) -> Vec<u8> {
    let (retry, sender) = datagram(relay).await;
    assert_eq!(sender, origin_addr);
    assert!(retry_token(&retry).is_some_and(|token| !token.is_empty()));
    assert_eq!(relay.send_to(&retry, peer).await.unwrap(), retry.len());
    let (framed, sender) = datagram(socks.socket()).await;
    assert_eq!(sender, socks.relay_addr());
    let target = SocksDestination::Ip(relay.local_addr().unwrap());
    let header = encode_udp_datagram(&target, &[]).unwrap();
    assert!(
        framed.strip_prefix(header.as_slice()) == Some(retry.as_slice()),
        "the Retry must pass through the same SOCKS association unchanged"
    );
    retry
}

async fn observe_retry_exchange(
    bridge: &UdpSocket,
    client_addr: SocketAddr,
    socks: &Socks5UdpAssociation,
    relay: &UdpSocket,
    origin_addr: SocketAddr,
    order: NativeOrder<'_>,
    initial_datagrams: usize,
) -> (SocketAddr, Vec<Vec<u8>>) {
    let flight = client_initial_flight(bridge, client_addr, &[], initial_datagrams).await;
    let (peer, cold) = observe_native_order(socks, relay, &flight, order).await;
    // As in the Retry loss fixture, only the header-bearing cold Initial elicits Retry.
    let cold_head = &flight[0];
    send_to_origin(relay, origin_addr, std::slice::from_ref(cold_head)).await;
    let retry = receive_actual_retry(relay, origin_addr, socks, peer).await;
    let token = retry_token(&retry).unwrap();
    let (cold_destination, cold_source) = long_header_ids(cold_head);
    let (retry_destination, retry_source) = long_header_ids(&retry);
    assert!(
        !retry_source.is_empty()
            && retry_source != cold_destination
            && retry_destination == cold_source,
        "the real Retry must correlate to the cold flight and supply a new destination ID"
    );
    assert_eq!(
        bridge.send_to(&retry, client_addr).await.unwrap(),
        retry.len()
    );

    let post_retry = client_initial_flight(bridge, client_addr, token, initial_datagrams).await;
    observe_delayed_cold_initial(socks, relay, cold_head, peer).await;

    let (post_retry_peer, retried) = observe_native_order(socks, relay, &post_retry, order).await;
    assert_eq!(post_retry_peer, peer);
    assert_retried_connection_ids(&retried, retry_source, cold_source);
    send_to_origin(relay, origin_addr, &retried).await;
    (peer, cold.into_iter().chain(retried).collect())
}

async fn observe_delayed_cold_initial(
    socks: &Socks5UdpAssociation,
    relay: &UdpSocket,
    cold_head: &[u8],
    peer: SocketAddr,
) {
    // Let a delayed cold datagram reach the same egress before the fresh flight.
    // Do not feed it to the origin and elicit another Retry.
    send_socks(socks, relay.local_addr().unwrap(), cold_head).await;
    let (delayed, delayed_peer) = datagram(relay).await;
    assert_eq!(delayed_peer, peer);
    assert!(delayed.as_slice() == cold_head);
}

fn assert_retried_connection_ids(retried: &[Vec<u8>], retry_source: &[u8], cold_source: &[u8]) {
    for packet in retried {
        assert!(
            long_header_ids(packet) == (retry_source, cold_source),
            "both post-Retry Initials must carry the new destination ID and the original source ID"
        );
    }
}

async fn relay_remaining_flight(
    relay: &UdpSocket,
    origin_addr: SocketAddr,
    peer: SocketAddr,
    initial_packets: &[Vec<u8>],
    done: &CancellationToken,
) {
    let mut buffer = [0; 4096];
    loop {
        let received = tokio::select! {
            biased;
            _ = done.cancelled() => return,
            _received = relay.recv_from(&mut buffer) => _received,
        };
        let (length, sender) = received.unwrap();
        let payload = &buffer[..length];
        let destination = if sender == origin_addr {
            peer
        } else {
            assert_eq!(sender, peer);
            assert!(
                initial_packets
                    .iter()
                    .all(|initial| initial.as_slice() != payload),
                "the selected Direct socket sent a duplicate Initial"
            );
            origin_addr
        };
        relay.send_to(payload, destination).await.unwrap();
    }
}

#[derive(Clone, Copy)]
enum Handshake<'a> {
    WithoutRetry {
        expected_token: &'a [u8],
        initial_datagrams: usize,
    },
    Retry {
        initial_datagrams: usize,
    },
}

async fn check_trusted_h3_order(
    proxy: SocketAddr,
    relay: &UdpSocket,
    origin: &quinn::Endpoint,
    endpoint: &quinn::Endpoint,
    order: NativeOrder<'_>,
    handshake: Handshake<'_>,
) {
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let bridge = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = endpoint.local_addr().unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let done = CancellationToken::new();
    let server_done = Notify::new();
    let request = async {
        get(endpoint, bridge.local_addr().unwrap(), origin_addr, BODY).await;
        // Continue observing after the GET so a leftover hold cannot send a third copy.
        sleep(QUIET_WINDOW).await;
        done.cancel();
        server_done.notify_one();
    };
    let forward = async {
        let (peer, initials) = match handshake {
            Handshake::Retry { initial_datagrams } => {
                observe_retry_exchange(
                    &bridge,
                    client_addr,
                    &socks,
                    relay,
                    origin_addr,
                    order,
                    initial_datagrams,
                )
                .await
            }
            Handshake::WithoutRetry {
                expected_token,
                initial_datagrams,
            } => {
                let flight =
                    client_initial_flight(&bridge, client_addr, expected_token, initial_datagrams)
                        .await;
                if initial_datagrams == WIDE_FLIGHT || matches!(order, NativeOrder::Paced(_)) {
                    // This is before any bytes reach the origin or the profile starts its hold.
                    assert!(
                        timeout(Duration::from_millis(20), datagram(&bridge))
                            .await
                            .is_err(),
                        "the hybrid client emitted more than {initial_datagrams} initial datagrams"
                    );
                }
                let (peer, flight) = observe_native_order(&socks, relay, &flight, order).await;
                send_to_origin(relay, origin_addr, &flight).await;
                (peer, flight)
            }
        };
        tokio::join!(
            bridge_socks(
                &bridge,
                client_addr,
                &socks,
                relay.local_addr().unwrap(),
                &done
            ),
            relay_remaining_flight(relay, origin_addr, peer, &initials, &done),
        );
    };
    let serve = async {
        match handshake {
            Handshake::Retry { .. } => {
                serve_retry(origin, relay.local_addr().unwrap(), BODY, &server_done).await
            }
            Handshake::WithoutRetry { expected_token, .. } => {
                let incoming = origin.accept().await.unwrap();
                if !expected_token.is_empty() {
                    assert!(incoming.remote_address().ip().is_loopback());
                    assert!(
                        incoming.remote_address_validated(),
                        "the origin did not validate the returning client with NEW_TOKEN"
                    );
                }
                serve_probe_connection(
                    incoming.await.unwrap(),
                    Reply::Get(Some(BODY)),
                    &server_done,
                )
                .await;
            }
        }
    };
    timeout(TEST_TIMEOUT, async {
        tokio::join!(request, serve, forward)
    })
    .await
    .expect("trusted HTTP/3 did not complete over the observed QUIC path");
}

async fn check_lone_initial_flush(proxy: SocketAddr, relay: &UdpSocket) {
    let [first, _]: [Vec<u8>; 2] = quinn_initials(NamedGroup::X25519MLKEM768, 2)
        .await
        .try_into()
        .expect("expected the two hybrid Initial fragments");
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let target = relay.local_addr().unwrap();
    let sent_at = Instant::now();
    send_socks(&socks, target, &first).await;
    let (received, peer) = datagram(relay).await;
    assert_eq!(received, first);
    assert!(
        sent_at.elapsed() >= Duration::from_millis(HOLD_MS - 20),
        "the lone Initial was forwarded without the configured hold"
    );

    let ordinary = b"ordinary UDP after the lone Initial";
    let (reply, ()) = tokio::join!(
        socks.send_to_with_timeout(SocksDestination::Ip(target), ordinary, TEST_TIMEOUT),
        async {
            let (received, sender) = datagram(relay).await;
            assert_eq!(received, ordinary);
            assert_eq!(sender, peer);
            relay.send_to(ordinary, peer).await.unwrap();
        }
    );
    assert_eq!(reply.unwrap(), ordinary);
    assert!(timeout(QUIET_WINDOW, datagram(relay)).await.is_err());
}

fn udp_ports(ports: &[u16]) -> Value {
    json!({"all": [{"network": "udp"}, {"destination_port": ports}]})
}

async fn start_reorder_proxy(
    path: &Path,
    mut rules: Vec<Value>,
    wide_profile: Option<Value>,
) -> (SocketAddr, Process) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    rules.push(json!({"conditions": {"any_destination": true}, "action": "block"}));
    let mut profiles = json!({
        "reorder": {"strategy": "quic_initial_reorder", "hold_ms": HOLD_MS},
    });
    if let Some(profile) = wide_profile {
        profiles["reorder-wide"] = profile;
    }
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": profiles}},
        {"client_group": "reorder-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"quic": "reorder", "unmatched": "reject"}}},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": rules},
    ]);
    replace_config(path, &config);
    drop(reservation);
    let mut process = Process::start(path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    (proxy, process)
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_preserves_trusted_http3_and_flushes_a_lone_initial() {
    let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fixed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mapped = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let lone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = |socket: &UdpSocket| socket.local_addr().unwrap().port();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_reorder_proxy(
        &directory.path().join("config.yaml"),
        vec![
            json!({"conditions": udp_ports(&[port(&plain)]), "client_chain": "direct"}),
            json!({"conditions": udp_ports(&[port(&fixed)]), "anti_dpi": "reorder"}),
            json!({
                "conditions": udp_ports(&[port(&mapped), port(&lone)]),
                "client_chain": "reorder-direct"
            }),
        ],
        None,
    )
    .await;
    let (origin, ca) = origin();
    for (relay, order) in [
        (&plain, NativeOrder::InOrder),
        (&fixed, NativeOrder::Reversed),
        (&mapped, NativeOrder::Reversed),
    ] {
        let endpoint = client(&ca, NamedGroup::X25519MLKEM768, Ipv4Addr::LOCALHOST.into());
        check_trusted_h3_order(
            proxy,
            relay,
            &origin,
            &endpoint,
            order,
            Handshake::WithoutRetry {
                expected_token: &[],
                initial_datagrams: PAIR,
            },
        )
        .await;
    }
    timeout(TEST_TIMEOUT, check_lone_initial_flush(proxy, &lone))
        .await
        .expect("the lone Initial and later UDP did not arrive");
}

#[derive(Default)]
struct ObservedNewToken {
    token: Mutex<Option<Bytes>>,
    received: Notify,
}

impl TokenStore for ObservedNewToken {
    fn insert(&self, server_name: &str, token: Bytes) {
        assert_eq!(server_name, PROTECTED);
        assert!(!token.is_empty());
        *self.token.lock().unwrap() = Some(token);
        self.received.notify_one();
    }

    fn take(&self, server_name: &str) -> Option<Bytes> {
        assert_eq!(server_name, PROTECTED);
        self.token.lock().unwrap().take()
    }
}

#[derive(Default)]
struct TestTokenLog(Mutex<HashSet<u128>>);

impl TokenLog for TestTokenLog {
    fn check_and_insert(
        &self,
        nonce: u128,
        _: SystemTime,
        _: Duration,
    ) -> Result<(), TokenReuseError> {
        self.0
            .lock()
            .unwrap()
            .insert(nonce)
            .then_some(())
            .ok_or(TokenReuseError)
    }
}

async fn warm_new_token(
    endpoint: &quinn::Endpoint,
    origin: &quinn::Endpoint,
    tokens: &ObservedNewToken,
) -> Bytes {
    let first = endpoint
        .connect(origin.local_addr().unwrap(), PROTECTED)
        .unwrap();
    let accepting = async {
        let incoming = origin.accept().await.unwrap();
        assert!(!incoming.remote_address_validated());
        assert!(incoming.remote_address().ip().is_loopback());
        incoming.await.unwrap()
    };
    let (client, _server) = tokio::join!(first, accepting);
    let _client = client.unwrap();
    // Keep both trusted connections alive until the client processes NEW_TOKEN.
    tokens.received.notified().await;
    tokens.token.lock().unwrap().as_ref().unwrap().clone()
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_preserves_server_issued_new_token_and_trusted_http3() {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_reorder_proxy(
        &directory.path().join("config.yaml"),
        vec![json!({
            "conditions": udp_ports(&[relay.local_addr().unwrap().port()]),
            "client_chain": "reorder-direct"
        })],
        None,
    )
    .await;
    let loopback = Ipv4Addr::LOCALHOST.into();
    let (origin, ca) = origin_configured(loopback, |server| {
        let mut config = quinn_proto::ValidationTokenConfig::default();
        config.sent(1).log(Arc::new(TestTokenLog::default()));
        server.validation_token_config(config);
    });
    let tokens = Arc::new(ObservedNewToken::default());
    let endpoint = client_configured(
        &ca,
        NamedGroup::X25519MLKEM768,
        loopback,
        Some(tokens.clone()),
        |_| {},
    );
    let expected_token = timeout(TEST_TIMEOUT, warm_new_token(&endpoint, &origin, &tokens))
        .await
        .expect("the trusted origin did not issue NEW_TOKEN");
    check_trusted_h3_order(
        proxy,
        &relay,
        &origin,
        &endpoint,
        NativeOrder::Reversed,
        Handshake::WithoutRetry {
            expected_token: &expected_token,
            initial_datagrams: PAIR,
        },
    )
    .await;
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_reverses_real_retry_flight_and_preserves_trusted_http3() {
    let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let profiled = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_reorder_proxy(
        &directory.path().join("config.yaml"),
        vec![
            json!({
                "conditions": udp_ports(&[plain.local_addr().unwrap().port()]),
                "client_chain": "direct"
            }),
            json!({
                "conditions": udp_ports(&[profiled.local_addr().unwrap().port()]),
                "client_chain": "reorder-direct"
            }),
        ],
        None,
    )
    .await;
    let (origin, ca) = origin();
    for (relay, order) in [
        (&plain, NativeOrder::InOrder),
        (&profiled, NativeOrder::Reversed),
    ] {
        let endpoint = client(&ca, NamedGroup::X25519MLKEM768, Ipv4Addr::LOCALHOST.into());
        check_trusted_h3_order(
            proxy,
            relay,
            &origin,
            &endpoint,
            order,
            Handshake::Retry {
                initial_datagrams: PAIR,
            },
        )
        .await;
    }
}

async fn check_extended_reorder(
    max_initial_datagrams: usize,
    additional_alpn_offers: u8,
    handshake: Handshake<'_>,
) {
    let default_limit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wide_limit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_reorder_proxy(
        &directory.path().join("config.yaml"),
        vec![
            json!({
                "conditions": udp_ports(&[default_limit.local_addr().unwrap().port()]),
                "anti_dpi": "reorder"
            }),
            json!({
                "conditions": udp_ports(&[wide_limit.local_addr().unwrap().port()]),
                "anti_dpi": "reorder-wide"
            }),
        ],
        Some(json!({
            "strategy": "quic_initial_reorder",
            "hold_ms": HOLD_MS,
            "max_initial_datagrams": max_initial_datagrams,
        })),
    )
    .await;
    let (origin, ca) = origin();
    for (relay, order) in [
        (&default_limit, NativeOrder::InOrder),
        (&wide_limit, NativeOrder::Reversed),
    ] {
        let endpoint = client_configured(
            &ca,
            NamedGroup::X25519MLKEM768,
            Ipv4Addr::LOCALHOST.into(),
            None,
            |tls| tls.alpn_protocols = h3_alpn_with_extra_offers(additional_alpn_offers),
        );
        check_trusted_h3_order(proxy, relay, &origin, &endpoint, order, handshake).await;
    }
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_reverses_four_genuine_initials_when_opted_in() {
    check_extended_reorder(
        WIDE_FLIGHT,
        9,
        Handshake::WithoutRetry {
            expected_token: &[],
            initial_datagrams: WIDE_FLIGHT,
        },
    )
    .await;
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_reverses_three_genuine_initials_after_retry() {
    const INITIAL_DATAGRAMS: usize = 3;
    check_extended_reorder(
        INITIAL_DATAGRAMS,
        6,
        Handshake::Retry {
            initial_datagrams: INITIAL_DATAGRAMS,
        },
    )
    .await;
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_paces_custom_order_and_projects_shorter_flights() {
    let full = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let shorter = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_ports = [
        full.local_addr().unwrap().port(),
        shorter.local_addr().unwrap().port(),
    ];
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_reorder_proxy(
        &directory.path().join("config.yaml"),
        vec![json!({
            "conditions": udp_ports(&target_ports),
            "anti_dpi": "reorder-wide",
        })],
        Some(json!({
            "strategy": "quic_initial_reorder",
            "hold_ms": HOLD_MS,
            "max_initial_datagrams": WIDE_FLIGHT,
            "initial_order": [3, 1, 4, 2],
            "inter_send_delay_ms": INTER_SEND_DELAY_MS,
        })),
    )
    .await;
    let (origin, ca) = origin();
    for (relay, additional_alpn_offers, positions) in [
        (&full, 9, [2, 0, 3, 1].as_slice()),
        (&shorter, 6, [2, 0, 1].as_slice()),
    ] {
        let endpoint = client_configured(
            &ca,
            NamedGroup::X25519MLKEM768,
            Ipv4Addr::LOCALHOST.into(),
            None,
            |tls| tls.alpn_protocols = h3_alpn_with_extra_offers(additional_alpn_offers),
        );
        check_trusted_h3_order(
            proxy,
            relay,
            &origin,
            &endpoint,
            NativeOrder::Paced(positions),
            Handshake::WithoutRetry {
                expected_token: &[],
                initial_datagrams: positions.len(),
            },
        )
        .await;
    }
}
