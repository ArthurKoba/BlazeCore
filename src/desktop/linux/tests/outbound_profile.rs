use std::{
    collections::BTreeMap,
    io::{self, IoSliceMut},
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use parking_lot::Mutex;
use quinn::{
    AsyncUdpSocket, Runtime as _, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Notify,
    time::timeout,
};

use crate::{
    anti_dpi_probe::sample_quic_socket,
    config::{ResolvedConfig, create_server_configs},
    control::probes::{BodySampling, HttpByteRange},
    resolver::NativeResolver,
    resources::test_support::new_scope,
    sniff::{QuicVersion, udp::quic_initial_envelope},
};

use super::{
    Ingress, Session, Spec, assert_no_owned_firewall, configuration, in_peer,
    process_capture_rules, stop_fixture_tasks,
};

const PEER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const NATIVE_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const HOST: &str = "profile.test";
const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npeer";
const DEADLINE: Duration = Duration::from_secs(5);
const H3_HOST: &str = "managed-h3.test";
const H3_PATH: &str = "/managed";
const PROBE_PATH: &str = "/probe";
const H3_BODY: &[u8] = b"managed TUN HTTP/3";
const PROBE_BODY: &[u8] = b"verified local HTTP/3 probe";
const H3_END: u64 = H3_BODY.len() as u64 - 1;

pub(super) fn should_run(redirect: bool, shutdown_signal: libc::c_int) -> bool {
    !redirect
        && shutdown_signal == libc::SIGTERM
        && [
            "BLAZECORE_MANAGED_IPV6_DEFAULT_DISABLED",
            "BLAZECORE_MANAGED_IPV6_LOOPBACK_DISABLED",
            "BLAZECORE_MANAGED_IPV6_LOOPBACK_MISSING",
        ]
        .iter()
        .all(|name| std::env::var(name).as_deref() == Ok("0"))
}

pub(super) struct Fixture {
    tcp: TcpListener,
    udp: UdpSocket,
    configured_h3: H3Peer,
}

impl Fixture {
    pub(super) fn prepare() -> io::Result<Self> {
        let (tcp, udp) = in_peer(|| {
            let tcp = std::net::TcpListener::bind((PEER, 0))?;
            let udp = std::net::UdpSocket::bind(tcp.local_addr()?)?;
            tcp.set_nonblocking(true)?;
            udp.set_nonblocking(true)?;
            Ok((tcp, udp))
        })?;
        Ok(Self {
            tcp: TcpListener::from_std(tcp)?,
            udp: UdpSocket::from_std(udp)?,
            configured_h3: http3_peer(H3_HOST)?,
        })
    }

    pub(super) fn write_config(&self, path: &str, base: &Value, profiled: bool) -> io::Result<()> {
        let mut tun = base.clone();
        let mut route = json!({
            "conditions": {"all": [
                {"protocol": "http"}, {"domain": [HOST]},
                {"destination_port": [self.tcp.local_addr()?.port()]},
            ]},
            "client_chain": "direct",
        });
        let mut rules = Vec::new();
        if profiled {
            route["anti_dpi"] = json!("peer-host");
            rules.push(json!({
                "conditions": {"all": [
                    {"network": "udp"}, {"protocol": "quic"}, {"ip_cidr": [format!("{PEER}/32")]},
                    {"destination_port": [self.configured_h3.endpoint.local_addr()?.port()]},
                ]},
                "client_chain": "direct", "anti_dpi": "peer-quic",
            }));
        }
        rules.extend([route, json!("allow-all-direct")]);
        tun["sniff"] = json!(true);
        tun["rules"] = json!(rules);
        let config = json!([
            {"global_settings": {"anti_dpi_profiles": {
                "peer-host": {"strategy": "http_host_case", "host_spelling": "hOsT"},
                "peer-quic": {"strategy": "quic_initial_repeat", "max_initial_datagrams": 1, "repeat_copies": 1},
            }}},
            tun,
        ]);
        std::fs::write(
            path,
            serde_yaml::to_string(&config).map_err(io::Error::other)?,
        )
    }

    pub(super) async fn exchange(&self, profiled: bool) -> io::Result<()> {
        let before = capture_counters()?;
        timeout(DEADLINE, self.exchange_tcp(profiled)).await??;
        if profiled {
            timeout(DEADLINE, self.exchange_udp()).await??;
        }
        let after = capture_counters()?;
        assert!(after[0] > before[0], "HTTP phase bypassed the managed TUN");
        assert_eq!(after[1], before[1], "Direct egress was captured again");
        if profiled {
            exchange_http3(&self.configured_h3, 2, false).await?;
            eprintln!("managed TUN configured HTTP/3 and one unchanged Initial copy verified");
        } else {
            exchange_http3(&http3_peer(H3_HOST)?, 1, false).await?;
            eprintln!("managed TUN ordinary HTTP/3 range and peer verified");
        }
        Ok(())
    }

    async fn exchange_tcp(&self, profiled: bool) -> io::Result<()> {
        let target = self.tcp.local_addr()?;
        let request = |field| {
            format!("GET /managed HTTP/1.1\r\n{field}: {HOST}\r\nConnection: close\r\n\r\n")
        };
        let expected = request(if profiled { "hOsT" } else { "Host" });
        tokio::try_join!(
            async {
                let mut stream = TcpStream::connect(target).await?;
                stream.write_all(request("Host").as_bytes()).await?;
                let mut bytes = vec![0; REPLY.len()];
                stream.read_exact(&mut bytes).await?;
                assert_eq!(bytes, REPLY);
                Ok::<_, io::Error>(())
            },
            async {
                let (mut stream, source) = self.tcp.accept().await?;
                assert_eq!(source.ip(), NATIVE_ADDRESS);
                let mut bytes = vec![0; expected.len()];
                stream.read_exact(&mut bytes).await?;
                assert_eq!(bytes, expected.as_bytes());
                stream.write_all(REPLY).await
            },
        )?;
        Ok(())
    }

    async fn exchange_udp(&self) -> io::Result<()> {
        let client = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        let target = self.udp.local_addr()?;
        let payload = b"unprofiled udp";
        let mut bytes = [0; 32];
        client.send_to(payload, target).await?;
        let (length, source) = self.udp.recv_from(&mut bytes).await?;
        assert_eq!(source.ip(), NATIVE_ADDRESS);
        assert_eq!(&bytes[..length], payload);
        self.udp.send_to(payload, source).await?;
        let (length, source) = client.recv_from(&mut bytes).await?;
        assert_eq!(source, SocketAddr::new(PEER.into(), target.port()));
        assert_eq!(&bytes[..length], payload);
        Ok(())
    }
}

pub(super) async fn automatic_http3() -> io::Result<()> {
    let peer = http3_peer(&PEER.to_string())?;
    let target = peer.endpoint.local_addr()?;
    let mut tun = serde_json::to_value(configuration(false))?;
    tun["sniff"] = json!(true);
    tun["rules"] = json!([{
        "conditions": {"all": [
            {"network": "udp"}, {"protocol": "quic"}, {"ip_cidr": [format!("{PEER}/32")]},
            {"destination_port": [target.port()]},
        ]},
        "client_chain": "direct",
        "anti_dpi_auto": {
            "target": format!("https://{target}{PROBE_PATH}"),
            "transport": "http3",
            "profiles": ["peer-quic"],
            "ca_pem": "probe-ca",
        },
    }, "block-all"]);
    let validated = create_server_configs(serde_json::from_value(json!([
        {"pem": "probe-ca", "data": peer.ca_pem},
        {"global_settings": {"anti_dpi_profiles": {
            "peer-quic": {"strategy": "quic_initial_repeat"},
        }}},
        tun,
    ]))?)?;
    let spec = Spec::from_resolved_configs(&validated.configs)?.unwrap();
    let [ResolvedConfig::TunServer(config)] = validated.configs.as_slice() else {
        return Err(io::Error::other("expected one managed TUN configuration"));
    };
    let resources = new_scope(Default::default());
    let mut session = Session::prepare(spec, &resources).await?;
    let mut tasks = Vec::new();
    let result = async {
        session.prepare_network().await?;
        let ingress = session.ingress().unwrap();
        ingress
            .start(
                config,
                Arc::new(NativeResolver::new()),
                Ingress::tcp_admission(config),
                &mut tasks,
                &resources,
            )
            .await?;
        session.activate().await?;
        exchange_http3(&peer, 2, true).await
    }
    .await;
    let deactivated = session.deactivate().await;
    stop_fixture_tasks(&mut tasks).await;
    let closed = session.close().await;
    result?;
    deactivated?;
    closed?;
    assert_no_owned_firewall()?;
    eprintln!("managed TUN automatic HTTP/3 probe and application flow verified");
    Ok(())
}

#[derive(Debug)]
struct InitialDatagram {
    bytes: Box<[u8]>,
    observed: usize,
}

type InitialWitness = Arc<Mutex<BTreeMap<SocketAddr, InitialDatagram>>>;

#[derive(Debug)]
struct ObservedPeerSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    initial: InitialWitness,
}

impl ObservedPeerSocket {
    fn observe(&self, source: SocketAddr, packet: &[u8]) {
        let mut initial = self.initial.lock();
        match initial.get_mut(&source) {
            Some(first) if first.bytes.as_ref() == packet => {
                first.observed += 1;
            }
            None if quic_initial_envelope(packet) => {
                initial.insert(
                    source,
                    InitialDatagram {
                        bytes: packet.into(),
                        observed: 1,
                    },
                );
            }
            _ => {}
        }
    }
}

impl AsyncUdpSocket for ObservedPeerSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, buffers, metadata))?;
        for (buffer, meta) in buffers.iter().zip(metadata).take(count) {
            for packet in buffer[..meta.len].chunks(meta.stride.max(1)) {
                self.observe(meta.addr, packet);
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

struct H3Peer {
    endpoint: quinn::Endpoint,
    host: String,
    ca: rustls::pki_types::CertificateDer<'static>,
    ca_pem: String,
    initial: InitialWitness,
}

fn http3_peer(host: &str) -> io::Result<H3Peer> {
    let cert = rcgen::generate_simple_self_signed(vec![host.into()]).map_err(io::Error::other)?;
    let ca = cert.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(vec![ca.clone()], key.into())
    .map_err(io::Error::other)?;
    tls.alpn_protocols.push(b"h3".to_vec());
    let crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
    let socket = in_peer(|| std::net::UdpSocket::bind((PEER, 0)))?;
    let initial = InitialWitness::default();
    let socket = ObservedPeerSocket {
        inner: quinn::TokioRuntime.wrap_udp_socket(socket)?,
        initial: initial.clone(),
    };
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(quinn::ServerConfig::with_crypto(Arc::new(crypto))),
        Arc::new(socket),
        Arc::new(quinn::TokioRuntime),
    )?;
    Ok(H3Peer {
        endpoint,
        host: host.into(),
        ca,
        ca_pem: cert.cert.pem(),
        initial,
    })
}

fn http3_client_tls(peer: &H3Peer) -> io::Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(peer.ca.clone()).map_err(io::Error::other)?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // Both lanes use an ordinary X25519 handshake that fits in one Initial.
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.resumption = rustls::client::Resumption::disabled();
    Ok(tls)
}

type H3Driver = h3::server::Connection<h3_quinn::Connection, bytes::Bytes>;

async fn serve_http3(peer: &H3Peer, probe: bool) -> io::Result<(SocketAddr, H3Driver)> {
    let (source, connection) = accept_http3_peer(peer).await?;
    let mut driver = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .map_err(io::Error::other)?;
    let request = driver
        .accept()
        .await
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("managed HTTP/3 peer did not receive a request"))?;
    let (request, mut stream) = request.resolve_request().await.map_err(io::Error::other)?;
    let (response, body) = http3_response(&peer.host, &request, probe);
    stream
        .send_response(response.body(()).map_err(io::Error::other)?)
        .await
        .map_err(io::Error::other)?;
    stream
        .send_data(bytes::Bytes::from_static(body))
        .await
        .map_err(io::Error::other)?;
    stream.finish().await.map_err(io::Error::other)?;
    Ok((source, driver))
}

fn http3_response(
    host: &str,
    request: &http::Request<()>,
    probe: bool,
) -> (http::response::Builder, &'static [u8]) {
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(request.uri().host(), Some(host));
    if probe {
        assert_eq!(request.uri().path(), PROBE_PATH);
        assert!(!request.headers().contains_key(http::header::RANGE));
        (
            http::Response::builder().status(http::StatusCode::OK),
            PROBE_BODY,
        )
    } else {
        assert_eq!(request.uri().path(), H3_PATH);
        assert_eq!(
            request.headers()[http::header::RANGE],
            format!("bytes=0-{H3_END}").as_str()
        );
        (
            http::Response::builder()
                .status(http::StatusCode::PARTIAL_CONTENT)
                .header(
                    http::header::CONTENT_RANGE,
                    format!("bytes 0-{H3_END}/{}", H3_BODY.len()),
                ),
            H3_BODY,
        )
    }
}

async fn accept_http3_peer(peer: &H3Peer) -> io::Result<(SocketAddr, quinn::Connection)> {
    let connection = peer
        .endpoint
        .accept()
        .await
        .ok_or_else(|| io::Error::other("managed HTTP/3 peer closed before accepting"))?
        .await
        .map_err(io::Error::other)?;
    let source = connection.remote_address();
    assert_eq!(source.ip(), NATIVE_ADDRESS);
    let tls = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .ok_or_else(|| io::Error::other("managed HTTP/3 peer did not negotiate TLS"))?;
    let expected_sni = peer
        .host
        .parse::<Ipv4Addr>()
        .is_err()
        .then_some(peer.host.as_str());
    assert_eq!(tls.server_name.as_deref(), expected_sni);
    assert_eq!(tls.protocol.as_deref(), Some(b"h3".as_slice()));
    Ok((source, connection))
}

async fn serve_http3_flows(
    peer: &H3Peer,
    client_port: u16,
    probe: bool,
    done: &Notify,
) -> io::Result<(Option<SocketAddr>, SocketAddr)> {
    let probe_connection = if probe {
        Some(serve_http3(peer, true).await?)
    } else {
        None
    };
    let (source, _driver) = serve_http3(peer, false).await?;
    assert_ne!(source.port(), client_port, "QUIC bypassed the managed TUN");
    done.notified().await;
    Ok((probe_connection.map(|(source, _)| source), source))
}

async fn exchange_http3(peer: &H3Peer, expected_datagrams: usize, probe: bool) -> io::Result<()> {
    let before = capture_counters()?;
    let endpoint = &peer.endpoint;
    let target = endpoint.local_addr()?;
    let tls = http3_client_tls(peer)?;
    let url = url::Url::parse(&format!("https://{}:{}{H3_PATH}", peer.host, target.port()))
        .map_err(io::Error::other)?;
    let client = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    let client_port = client.local_addr()?.port();
    let socket = quinn::TokioRuntime.wrap_udp_socket(client)?;
    let sampling = BodySampling::Range {
        range: HttpByteRange::new(0, H3_END)?,
        prefix: Some(H3_BODY),
    };
    let done = Notify::new();
    let result = timeout(DEADLINE, async {
        tokio::try_join!(serve_http3_flows(peer, client_port, probe, &done), async {
            let sample = sample_quic_socket(
                socket,
                target,
                &url,
                &tls,
                QuicVersion::V1,
                sampling,
                |_| {},
            )
            .await?;
            done.notify_one();
            assert_eq!(sample.status, 206);
            assert_eq!(sample.body_bytes, Some(H3_BODY.len()));
            Ok::<(), io::Error>(())
        })
    })
    .await;
    endpoint.close(0u32.into(), b"");
    timeout(DEADLINE, endpoint.wait_idle()).await?;
    let ((probe_source, source), ()) = result??;
    let initials = peer.initial.lock();
    assert_eq!(initials.len(), 1 + usize::from(probe));
    if let Some(probe_source) = probe_source {
        assert_ne!(
            probe_source, source,
            "probe and application shared one QUIC flow"
        );
        assert_eq!(
            initials.get(&probe_source).map(|first| first.observed),
            Some(2),
            "HTTP/3 peer did not see the probe Initial and its unchanged copy"
        );
    }
    assert_eq!(
        initials.get(&source).map(|first| first.observed),
        Some(expected_datagrams),
        "HTTP/3 peer did not see the expected number of byte-identical application Initial datagrams"
    );
    drop(initials);
    let after = capture_counters()?;
    assert!(
        after[0] > before[0],
        "HTTP/3 phase bypassed the managed TUN"
    );
    assert_eq!(
        after[1], before[1],
        "HTTP/3 Direct egress was captured again"
    );
    Ok(())
}

fn capture_counters() -> io::Result<[u64; 2]> {
    let rules = process_capture_rules()?;
    let packets = |chain: &str, label: &str| {
        rules
            .iter()
            .find(|rule| {
                rule["chain"] == chain
                    && rule["comment"]
                        .as_str()
                        .is_some_and(|comment| comment.ends_with(label))
            })
            .and_then(|rule| {
                rule["expr"]
                    .as_array()?
                    .iter()
                    .find_map(|expr| expr["counter"]["packets"].as_u64())
            })
            .ok_or_else(|| io::Error::other(format!("missing managed TUN counter {label}")))
    };
    Ok([
        packets("capture", ":mark")?,
        packets("output", ":recursive-egress")?,
    ])
}
