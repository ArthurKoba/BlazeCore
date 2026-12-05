use std::{
    collections::HashSet,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use blazecore_test_support::socks5::Socks5UdpAssociation;
use bytes::{Buf, Bytes};
use quinn_proto::{TimeSource, TokenLog, TokenReuseError, TokenStore, ValidationTokenConfig};
use rustls::{
    NamedGroup,
    pki_types::{CertificateDer, pem::PemObject},
};
use serde_json::json;
use tokio::{net::UdpSocket, sync::Notify, time::timeout};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use super::super::quic_relay::bridge_socks;
use super::{PROTECTED, Process, Reply, origin_configured, origin_on, serve_probe_connection};

const FIXTURE_TIMEOUT: Duration = Duration::from_secs(12);
const RESPONSE: &[u8] = b"validated QUIC Retry";
const INITIAL_MTU: u16 = 1200;
const QUOTA_COLD_COPIES: u8 = 2;

fn long_header_payload(packet: &[u8], kind: u8) -> Option<&[u8]> {
    let (header, remaining) = packet.split_at_checked(5)?;
    if header[0] & 0xf0 != kind || header[1..] != 1u32.to_be_bytes() {
        return None;
    }
    let remaining = strip_connection_id(remaining)?;
    strip_connection_id(remaining)
}

fn strip_connection_id(bytes: &[u8]) -> Option<&[u8]> {
    let (&length, rest) = bytes.split_first()?;
    rest.get(usize::from(length)..)
}

pub(super) fn initial_token(packet: &[u8]) -> Option<&[u8]> {
    let bytes = long_header_payload(packet, 0xc0)?;
    let field_width = 1 << (bytes.first()? >> 6);
    let (field, body) = bytes.split_at_checked(field_width)?;
    let length = field[1..]
        .iter()
        .fold(u64::from(field[0] & 0x3f), |length, &byte| {
            (length << 8) | u64::from(byte)
        });
    body.get(..usize::try_from(length).ok()?)
}

pub(super) fn retry_token(packet: &[u8]) -> Option<&[u8]> {
    let body = long_header_payload(packet, 0xf0)?;
    body.get(..body.len().checked_sub(16)?)
}

struct RetryRelay {
    initials_before_retry: usize,
    peer: Option<SocketAddr>,
    cold_initials: Vec<Vec<u8>>,
    cold_token: Bytes,
    expected_cold_copies: Option<u8>,
    cold_copies: u8,
    server_token: Option<Vec<u8>>,
    retry_initials: Vec<Vec<u8>>,
    copy_forwarded: bool,
    protected: HashSet<Vec<u8>>,
}

impl RetryRelay {
    fn new(initials_before_retry: usize, expected_cold_copies: Option<u8>) -> Self {
        Self {
            initials_before_retry,
            peer: None,
            cold_initials: Vec::new(),
            cold_token: Bytes::new(),
            expected_cold_copies,
            cold_copies: 0,
            server_token: None,
            retry_initials: Vec::new(),
            copy_forwarded: false,
            protected: HashSet::new(),
        }
    }

    fn forward<'a>(
        &'a mut self,
        packet: &'a [u8],
        source: SocketAddr,
        origin: SocketAddr,
    ) -> Option<(SocketAddr, &'a [u8])> {
        if source == origin {
            if let Some(token) = retry_token(packet) {
                assert!(!token.is_empty());
                assert!(
                    token != self.cold_token.as_ref(),
                    "expected a distinct Retry token"
                );
                assert!(self.server_token.replace(token.to_vec()).is_none());
            }
            return self.peer.map(|peer| (peer, packet));
        }
        assert_eq!(*self.peer.get_or_insert(source), source);
        if self.server_token.is_none() {
            return self.admit_cold_initial(packet).map(|first| (origin, first));
        }
        if let Some(token) = initial_token(packet) {
            return (self.server_token.as_deref() == Some(token)
                && self.admit_retry_initial(packet))
            .then_some((origin, packet));
        }
        self.admit_protected(packet).then_some((origin, packet))
    }

    fn admit_cold_initial(&mut self, packet: &[u8]) -> Option<&[u8]> {
        if let Some(expected_copies) = self.expected_cold_copies {
            return self.wait_for_cold_copies(packet, expected_copies);
        }
        if self.cold_initials.len() == self.initials_before_retry
            || self.cold_initials.iter().any(|initial| initial == packet)
        {
            return None;
        }
        self.assert_cold_token(packet);
        self.cold_initials.push(packet.to_vec());
        // Wait for the full initial flight to leave the proxy before eliciting Retry.
        if self.cold_initials.len() < self.initials_before_retry {
            return None;
        }
        self.cold_initials.first().map(Vec::as_slice)
    }

    fn assert_cold_token(&self, packet: &[u8]) {
        assert!(
            initial_token(packet) == Some(self.cold_token.as_ref()),
            "the first flight did not carry the expected validation token",
        );
    }

    fn wait_for_cold_copies(&mut self, packet: &[u8], expected_copies: u8) -> Option<&[u8]> {
        self.assert_cold_token(packet);
        assert_eq!(packet.len(), usize::from(INITIAL_MTU));
        if self.cold_initials.is_empty() {
            self.cold_initials.push(packet.to_vec());
            return None;
        }
        let original = self.cold_initials[0].as_slice();
        assert!(packet == original, "expected an exact copy before Retry");
        self.cold_copies += 1;
        assert!(self.cold_copies <= expected_copies);
        (self.cold_copies == expected_copies).then_some(original)
    }

    fn admit_retry_initial(&mut self, packet: &[u8]) -> bool {
        if self.retry_initials.is_empty() {
            if self.expected_cold_copies.is_some() {
                assert_eq!(packet.len(), usize::from(INITIAL_MTU));
            }
            self.retry_initials.push(packet.to_vec());
            return false;
        }
        if self.retry_initials[0].as_slice() == packet {
            assert!(
                !self.copy_forwarded,
                "unexpected extra copy of dropped Initial"
            );
            self.copy_forwarded = true;
            return true;
        }
        if !self.copy_forwarded {
            // A new packet number must not recover the selected loss in this test.
            return false;
        }
        if self.retry_initials.iter().any(|initial| initial == packet) {
            return false;
        }
        self.retry_initials.push(packet.to_vec());
        true
    }

    fn admit_protected(&mut self, packet: &[u8]) -> bool {
        if !self.copy_forwarded {
            return false;
        }
        if packet.first().is_some_and(|byte| byte & 0x80 == 0) {
            assert!(
                self.protected.insert(packet.to_vec()),
                "unexpected 1-RTT copy"
            );
        }
        true
    }
}

async fn observe(
    socket: UdpSocket,
    origin: SocketAddr,
    mut relay: RetryRelay,
    done: &CancellationToken,
) -> RetryRelay {
    let mut buffer = [0; 2048];
    loop {
        let received = tokio::select! {
            biased;
            _ = done.cancelled() => return relay,
            _received = socket.recv_from(&mut buffer) => _received,
        };
        let (length, source) = match received {
            Ok(received) => received,
            Err(error) if error.kind() == ErrorKind::ConnectionReset && relay.copy_forwarded => {
                continue;
            }
            Err(error) => panic!("Retry relay receive failed: {error}"),
        };
        let packet = &buffer[..length];
        if let Some((destination, payload)) = relay.forward(packet, source, origin) {
            socket.send_to(payload, destination).await.unwrap();
        }
    }
}

pub(super) fn client(ca: &str, group: NamedGroup, ip: IpAddr) -> quinn::Endpoint {
    client_configured(ca, group, ip, None, |_| {})
}

pub(super) fn client_configured(
    ca: &str,
    group: NamedGroup,
    ip: IpAddr,
    token_store: Option<Arc<dyn quinn_proto::TokenStore>>,
    configure: impl FnOnce(&mut rustls::ClientConfig),
) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
        .unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|supported| supported.name() == group);
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    if token_store.is_some() {
        tls.resumption = rustls::client::Resumption::disabled();
    }
    configure(&mut tls);
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    if let Some(token_store) = token_store {
        config.token_store(token_store);
    }
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(INITIAL_MTU)
        .min_mtu(INITIAL_MTU)
        .mtu_discovery_config(None);
    config.transport_config(Arc::new(transport));
    // Keep an explicit IPv6 loopback bind single-family on Winsock.
    let socket = std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
    let mut endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    endpoint.set_default_client_config(config);
    endpoint
}

pub(super) async fn get(
    endpoint: &quinn::Endpoint,
    bridge: SocketAddr,
    origin: SocketAddr,
    expected_body: &[u8],
) {
    let connection = endpoint.connect(bridge, PROTECTED).unwrap().await.unwrap();
    let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let _driver = AbortOnDropHandle::new(tokio::spawn(async move {
        std::future::poll_fn(|cx| driver.poll_close(cx)).await
    }));
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!(
            "https://{PROTECTED}:{}/test?phase=http3",
            origin.port()
        ))
        .body(())
        .unwrap();
    let mut stream = client.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    loop {
        let response = stream.recv_response().await.unwrap();
        if !response.status().is_informational() {
            assert_eq!(response.status(), http::StatusCode::OK);
            break;
        }
    }
    let mut body = Vec::new();
    while body.len() < expected_body.len() {
        let mut data = stream
            .recv_data()
            .await
            .unwrap()
            .expect("missing response body");
        let length = data.remaining();
        body.extend_from_slice(&data.copy_to_bytes(length));
    }
    assert_eq!(body, expected_body);
}

pub(super) async fn serve_retry(
    origin: &quinn::Endpoint,
    relay: SocketAddr,
    body: &'static [u8],
    done: &Notify,
) {
    let first = origin.accept().await.unwrap();
    assert_eq!(first.remote_address(), relay);
    assert!(!first.remote_address_validated());
    assert!(first.may_retry());
    first.retry().unwrap();
    let validated = origin.accept().await.unwrap();
    assert_eq!(validated.remote_address(), relay);
    assert!(validated.remote_address_validated());
    assert!(!validated.may_retry());
    serve_probe_connection(validated.await.unwrap(), Reply::Get(Some(body)), done).await;
}

pub(super) async fn run_retry_exchange(
    group: NamedGroup,
    initials_per_flight: usize,
    ingress_ip: IpAddr,
    egress_ip: IpAddr,
) {
    run_retry_exchange_with_payload_quota(group, initials_per_flight, ingress_ip, egress_ip, None)
        .await;
}

async fn run_retry_exchange_with_payload_quota(
    group: NamedGroup,
    initials_per_flight: usize,
    ingress_ip: IpAddr,
    egress_ip: IpAddr,
    repeat_payload_quota: Option<u32>,
) {
    assert!(ingress_ip.is_loopback() && egress_ip.is_loopback());
    let (origin, ca) = origin_on(egress_ip);
    let endpoint = client(&ca, group, ingress_ip);
    let mut profile = json!({"strategy": "quic_initial_repeat"});
    if let Some(quota) = repeat_payload_quota {
        profile["repeat_copies"] = json!(QUOTA_COLD_COPIES);
        profile["max_repeat_payload_bytes"] = json!(quota);
    }
    let relay = RetryRelay::new(
        initials_per_flight,
        repeat_payload_quota.map(|_| QUOTA_COLD_COPIES),
    );
    let evidence = run_profiled_retry_exchange(&origin, &endpoint, profile, relay).await;
    assert_eq!(evidence.cold_initials.len(), initials_per_flight);
    assert!(evidence.retry_initials.len() >= initials_per_flight);
    if repeat_payload_quota.is_some() {
        assert_eq!(evidence.cold_copies, QUOTA_COLD_COPIES);
    }
}

async fn run_profiled_retry_exchange(
    origin: &quinn::Endpoint,
    endpoint: &quinn::Endpoint,
    profile: serde_json::Value,
    observation: RetryRelay,
) -> RetryRelay {
    let client_addr = endpoint.local_addr().unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let ingress = SocketAddr::new(client_addr.ip(), 0);
    let relay = UdpSocket::bind(SocketAddr::new(origin_addr.ip(), 0))
        .await
        .unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind(ingress).unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": profile}}},
        {
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [{
                "conditions": {"network": "udp"},
                "client_chain": "direct",
                "anti_dpi": "repeat",
                "override_address": relay_addr,
            }],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stand.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    let bridge = UdpSocket::bind(ingress).await.unwrap();
    let done = CancellationToken::new();
    let server_done = Notify::new();
    let (_, _, _, evidence) = timeout(FIXTURE_TIMEOUT, async {
        let socks = Socks5UdpAssociation::connect(&proxy_addr.ip().to_string(), proxy_addr.port())
            .await
            .unwrap();
        tokio::join!(
            async {
                get(
                    endpoint,
                    bridge.local_addr().unwrap(),
                    origin_addr,
                    RESPONSE,
                )
                .await;
                done.cancel();
                server_done.notify_one();
            },
            serve_retry(origin, relay_addr, RESPONSE, &server_done),
            bridge_socks(&bridge, client_addr, &socks, origin_addr, &done),
            observe(relay, origin_addr, observation, &done),
        )
    })
    .await
    .expect("HTTP/3 GET stalled waiting for the byte-identical Retry Initial copy");
    assert_eq!(
        evidence.peer.expect("observed native UDP peer").ip(),
        origin_addr.ip()
    );
    assert!(evidence.copy_forwarded);
    assert!(
        !evidence.protected.is_empty(),
        "expected protected 1-RTT traffic"
    );
    evidence
}

#[derive(Default)]
struct CapturedValidationToken {
    token: Mutex<Option<Bytes>>,
    received: Notify,
}

impl TokenStore for CapturedValidationToken {
    fn insert(&self, server_name: &str, token: Bytes) {
        assert_eq!(server_name, PROTECTED);
        assert!(!token.is_empty());
        // The test compares the server-issued bytes in memory and never logs them.
        *self.token.lock().unwrap() = Some(token);
        self.received.notify_one();
    }

    fn take(&self, server_name: &str) -> Option<Bytes> {
        assert_eq!(server_name, PROTECTED);
        self.token.lock().unwrap().take()
    }
}

#[derive(Default)]
struct ValidationTokenLog(Mutex<HashSet<u128>>);

impl TokenLog for ValidationTokenLog {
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

#[derive(Default)]
struct ValidationClock {
    expired: AtomicBool,
}

impl TimeSource for ValidationClock {
    fn now(&self) -> SystemTime {
        let seconds = if self.expired.load(Ordering::Relaxed) {
            3
        } else {
            1
        };
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }
}

async fn capture_validation_token(
    origin: &quinn::Endpoint,
    client: &quinn::Endpoint,
    tokens: &CapturedValidationToken,
) -> Bytes {
    let connect = client
        .connect(origin.local_addr().unwrap(), PROTECTED)
        .unwrap();
    let accept = async {
        let incoming = origin.accept().await.unwrap();
        assert!(!incoming.remote_address_validated());
        assert_eq!(incoming.remote_address(), client.local_addr().unwrap());
        incoming.await.unwrap()
    };
    let (connected, _server) = tokio::join!(connect, accept);
    let _client = connected.unwrap();
    tokens.received.notified().await;
    tokens.token.lock().unwrap().as_ref().unwrap().clone()
}

#[tokio::test]
async fn anti_dpi_http3_recovers_retry_initial_loss_after_expired_new_token() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let clock = Arc::new(ValidationClock::default());
    let (origin, ca) = origin_configured(ip, |server| {
        let mut validation = ValidationTokenConfig::default();
        validation
            .sent(1)
            .lifetime(Duration::from_secs(1))
            .log(Arc::new(ValidationTokenLog::default()));
        server
            .validation_token_config(validation)
            .time_source(clock.clone());
    });
    let tokens = Arc::new(CapturedValidationToken::default());
    let endpoint = client_configured(&ca, NamedGroup::X25519, ip, Some(tokens.clone()), |_| {});
    let token = timeout(
        FIXTURE_TIMEOUT,
        capture_validation_token(&origin, &endpoint, &tokens),
    )
    .await
    .expect("the trusted origin did not issue a validation token");
    // Expire only the genuine NEW_TOKEN. The new Retry is issued at the new time.
    clock.expired.store(true, Ordering::Relaxed);

    let mut observation = RetryRelay::new(1, Some(1));
    observation.cold_token = token;
    let evidence = run_profiled_retry_exchange(
        &origin,
        &endpoint,
        json!({
            "strategy": "quic_initial_repeat",
            "repeat_copies": 1,
            "max_initial_datagrams": 2,
            "max_repeat_payload_bytes": 2 * u32::from(INITIAL_MTU),
        }),
        observation,
    )
    .await;
    assert_eq!(evidence.cold_initials.len(), 1);
    assert_eq!(evidence.cold_copies, 1);
    assert!(evidence.server_token.is_some());
}

#[tokio::test]
async fn anti_dpi_http3_recovers_first_retry_initial_loss_over_socks() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    run_retry_exchange(NamedGroup::X25519, 1, ip, ip).await;
}

#[tokio::test]
async fn anti_dpi_http3_retry_shares_repeat_payload_budget_across_flights() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let quota = 3 * u32::from(INITIAL_MTU);
    run_retry_exchange_with_payload_quota(NamedGroup::X25519, 1, ip, ip, Some(quota)).await;
}

#[tokio::test]
async fn anti_dpi_http3_recovers_fragmented_hybrid_retry_initial_loss_over_socks() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    run_retry_exchange(NamedGroup::X25519MLKEM768, 2, ip, ip).await;
}
