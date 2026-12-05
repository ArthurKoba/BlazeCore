use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use blazecore_test_support::{
    quic::rfc9369_v2_client_initial,
    socks5::{Socks5UdpAssociation, SocksDestination},
};
use bytes::Buf;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde_json::json;
use tokio::{net::UdpSocket, sync::Notify, time::timeout};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use super::{
    super::{Process, http3::server_config_with_name, quic_relay::bridge_socks, replace_config},
    http3::{config, initial_for_name, serve_connection},
};

const VERSION: u32 = 0x6b33_43cf;
const APPLICATION_BODY: &[u8] = b"trusted HTTP/3 after QUIC v2 Retry";

fn endpoint(server: Option<quinn::ServerConfig>) -> quinn::Endpoint {
    let mut config = quinn::EndpointConfig::default();
    config.supported_versions(vec![VERSION]);
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    quinn::Endpoint::new(config, server, socket, Arc::new(quinn::TokioRuntime)).unwrap()
}

fn client(ca: &str) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
        .unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols.push(b"h3".to_vec());
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    client.version(VERSION);
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(1200)
        .min_mtu(1200)
        .mtu_discovery_config(None);
    client.transport_config(Arc::new(transport));
    let mut endpoint = endpoint(None);
    endpoint.set_default_client_config(client);
    endpoint
}

async fn request(client: &quinn::Endpoint, bridge: SocketAddr, authority: SocketAddr) {
    let connection = client.connect(bridge, "127.0.0.1").unwrap().await.unwrap();
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let _driver = AbortOnDropHandle::new(tokio::spawn(async move {
        std::future::poll_fn(|cx| driver.poll_close(cx)).await
    }));
    let request = http::Request::builder()
        .uri(format!("https://{authority}/app"))
        .body(())
        .unwrap();
    let mut stream = sender.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    let reply = stream.recv_response().await.unwrap();
    assert_eq!(reply.status(), http::StatusCode::OK);
    let mut body = Vec::new();
    while let Some(mut data) = stream.recv_data().await.unwrap() {
        let length = data.remaining();
        body.extend_from_slice(&data.copy_to_bytes(length));
        assert!(body.len() <= APPLICATION_BODY.len());
    }
    assert_eq!(body, APPLICATION_BODY);
}

async fn serve_retry(
    origin: &quinn::Endpoint,
    gateway: SocketAddr,
    path: &str,
    body: &'static [u8],
) -> h3::server::Connection<h3_quinn::Connection, bytes::Bytes> {
    let first = origin.accept().await.unwrap();
    assert_eq!(first.remote_address(), gateway);
    assert!(first.may_retry() && !first.remote_address_validated());
    first.retry().unwrap();
    let retried = origin.accept().await.unwrap();
    assert_eq!(retried.remote_address(), gateway);
    assert!(retried.remote_address_validated());
    serve_connection(
        retried.await.unwrap(),
        &gateway.to_string(),
        None,
        path,
        body,
    )
    .await
}

fn after_id(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&length, bytes) = bytes.split_first()?;
    bytes.split_at_checked(usize::from(length))
}

fn long_header(packet: &[u8], kind: u8) -> Option<(&[u8], &[u8])> {
    let (header, bytes) = packet.split_at_checked(5)?;
    if header[0] & 0xf0 != kind || header[1..] != VERSION.to_be_bytes() {
        return None;
    }
    let (destination_id, bytes) = after_id(bytes)?;
    let (_, body) = after_id(bytes)?;
    Some((destination_id, body))
}

fn initial(packet: &[u8]) -> Option<(&[u8], &[u8])> {
    let (id, body) = long_header(packet, 0xd0)?;
    let width = 1 << (body.first()? >> 6);
    let (field, body) = body.split_at_checked(width)?;
    let length = field[1..]
        .iter()
        .fold(u64::from(field[0] & 0x3f), |size, byte| {
            size * 256 + u64::from(*byte)
        });
    Some((id, body.get(..usize::try_from(length).ok()?)?))
}

fn retry_token<'a>(packet: &'a [u8], original_id: &[u8]) -> Option<&'a [u8]> {
    let (body, tag) = packet.split_at_checked(packet.len().checked_sub(16)?)?;
    let (_, token) = long_header(body, 0xc0)?;
    assert!(!token.is_empty());
    // RFC 9369 section 3.3.3 binds the Retry to the original destination CID.
    let key = 0x8fb4_b01b_56ac_48e2_60fb_cbce_ad7c_cc92_u128.to_be_bytes();
    let nonce = [
        0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
    ];
    let mut pseudo = vec![u8::try_from(original_id.len()).unwrap()];
    pseudo.extend_from_slice(original_id);
    pseudo.extend_from_slice(body);
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap());
    assert!(
        key.open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(pseudo.as_slice()),
            &mut tag.to_vec()
        )
        .is_ok()
    );
    Some(token)
}

#[derive(Default)]
struct Flight {
    original_id: Vec<u8>,
    token: Vec<u8>,
    retry_initial: Vec<u8>,
    exact_repeat: bool,
    protected: bool,
}

impl Flight {
    fn client_packet(&mut self, packet: &[u8], require_repeat: bool) -> bool {
        if let Some((id, token)) = initial(packet) {
            if self.original_id.is_empty() {
                assert!(token.is_empty());
                self.original_id = id.to_vec();
                return true;
            }
            if self.token.is_empty() || token != self.token.as_slice() {
                return false;
            }
            if self.retry_initial.is_empty() {
                self.retry_initial = packet.to_vec();
                return !require_repeat;
            }
            self.exact_repeat |= packet == self.retry_initial.as_slice();
        }
        self.protected |= packet[0] & 0x80 == 0;
        !require_repeat || self.exact_repeat
    }

    fn server_packet(&mut self, packet: &[u8]) {
        if let Some(token) = retry_token(packet, &self.original_id) {
            assert!(
                self.token.is_empty(),
                "the fixture server must issue one Retry per flow"
            );
            self.token = token.to_vec();
        }
    }
}

async fn relay(
    gateway: &UdpSocket,
    origin: SocketAddr,
    done: &CancellationToken,
) -> Vec<(SocketAddr, Flight)> {
    let mut flows = Vec::<(SocketAddr, Flight)>::new();
    let mut buffer = [0; 4096];
    loop {
        let event = tokio::select! {
            biased;
            _ = done.cancelled() => return flows,
            _event = gateway.recv_from(&mut buffer) => _event,
        };
        let (length, sender) = match event {
            Ok(event) => event,
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(error) => panic!("local QUIC v2 relay receive: {error}"),
        };
        let packet = &buffer[..length];
        if packet[0] & 0x80 != 0 {
            assert_eq!(
                packet[1..5],
                VERSION.to_be_bytes(),
                "unexpected long-header version"
            );
        }
        if sender == origin {
            let (peer, flight) = flows.last_mut().unwrap();
            flight.server_packet(packet);
            gateway.send_to(packet, *peer).await.unwrap();
            continue;
        }
        if let Some((id, [])) = initial(packet)
            && flows
                .iter()
                .all(|(_, flight)| flight.original_id.as_slice() != id)
        {
            assert!(
                flows.len() < 2,
                "expected one internal probe and one caller flow"
            );
            flows.push((sender, Flight::default()));
        }
        let require_repeat = flows.len() == 2;
        let (peer, flight) = flows.last_mut().unwrap();
        if sender == *peer && flight.client_packet(packet, require_repeat) {
            gateway.send_to(packet, origin).await.unwrap();
        }
    }
}

async fn reject_v1(gateway: &UdpSocket, proxy: SocketAddr, target: SocketAddr) {
    let v1 = initial_for_name("127.0.0.1").await;
    assert_eq!(&v1[1..5], &1u32.to_be_bytes());
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let mut packet = [0; 4096];
    tokio::select! {
        biased;
        _observed = gateway.recv_from(&mut packet) => panic!("v1 on the v2 route opened a user or probe flow: {_observed:?}"),
        _result = socks.send_to_with_timeout(SocksDestination::Ip(target), &v1, Duration::from_millis(400)) => {
            assert_eq!(_result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        }
    }
}

#[tokio::test]
async fn real_quic_v2_retry_advances_the_explicit_http3_route_and_rejects_v1() {
    let known = rfc9369_v2_client_initial();
    assert!(matches!(initial(&known), Some((_, []))));
    let (server, ca) = server_config_with_name("127.0.0.1", |_| {});
    let origin = endpoint(Some(server));
    let client = client(&ca);
    let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let authority = gateway.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy = reservation.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let mut config = config(proxy, &authority.to_string(), &ca);
    config[2]["rules"][0]["anti_dpi_auto"]["quic_version"] = json!("v2");
    replace_config(&path, &config);
    drop(reservation);
    let mut core = Process::start(&path, &["--no-reload"]);
    core.wait_for("Servers ready").await;
    reject_v1(&gateway, proxy, authority).await;

    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let bridge = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let done = CancellationToken::new();
    let response_read = Notify::new();
    let ((), (), (), flows) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            async {
                request(&client, bridge.local_addr().unwrap(), authority).await;
                response_read.notify_one();
                done.cancel();
            },
            async {
                let _probe = serve_retry(&origin, authority, "/probe", b"verified v2").await;
                let _app = serve_retry(&origin, authority, "/app", APPLICATION_BODY).await;
                response_read.notified().await;
            },
            bridge_socks(
                &bridge,
                client.local_addr().unwrap(),
                &socks,
                authority,
                &done
            ),
            relay(&gateway, origin.local_addr().unwrap(), &done),
        )
    })
    .await
    .expect("QUIC v2 HTTP/3 exchange through authenticated Retry stalled");
    assert_eq!(flows.len(), 2);
    for (_, flight) in &flows {
        assert!(!flight.token.is_empty() && !flight.retry_initial.is_empty());
        assert!(
            flight.protected,
            "expected protected 1-RTT traffic after Retry"
        );
    }
    assert!(
        flows[1].1.exact_repeat,
        "the caller recovered only from the exact selected-profile copy"
    );
}
