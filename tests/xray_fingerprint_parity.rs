use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use blazecore_test_support::{
    certs::generate_test_cert_files,
    process::ProcessGuard,
    test_servers::start_tcp_stream_echo_server,
    xray::{connect, wait_socks},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const FIXTURE: &str = include_str!("fixtures/xray/v26.11.9-fingerprints.json");
const USER_ID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";
const TIMEOUT: Duration = Duration::from_secs(5);
const ECHO_TIMEOUT: Duration = Duration::from_secs(12);
const EMPTY_PSK: &str = "tls: empty psk detected";
const RANDOMIZED: [&str; 5] = [
    "randomized",
    "randomizednoalpn",
    "hellorandomized",
    "hellorandomizedalpn",
    "hellorandomizednoalpn",
];

#[test]
fn chrome_quic_client_hello_uses_the_reference_shape_and_live_parameters() {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec(), b"h3-29".to_vec()];
    rustls::client::ClientHelloProfile::chrome_quic().apply(&mut config);
    let params = [0x0f, 0x00];
    let mut connection = rustls::quic::ClientConnection::new(
        Arc::new(config),
        rustls::quic::Version::V1,
        "localhost".try_into().unwrap(),
        params.to_vec(),
    )
    .unwrap();
    let mut wire = Vec::new();
    let _ = connection.write_hs(&mut wire);
    let mut hello = HelloShape::parse(&wire).unwrap();
    hello.extensions.sort_unstable();
    assert_eq!(
        hello.extensions,
        [0, 10, 13, 16, 27, 43, 45, 51, 57, 17613, 65037]
    );
    assert_eq!(hello.ciphers, [0x1301, 0x1302, 0x1303]);
    assert_eq!(hello.groups, [0x11ec, 0x1d, 0x17, 0x18]);
    assert_eq!(
        hello.signatures,
        [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201
        ]
    );
    assert_eq!(hello.versions, [0x0304]);
    assert_eq!(hello.key_shares, [(0x11ec, 1216), (0x1d, 32)]);
    assert_eq!(hello.alpn, b"\x02h3\x05h3-29");
    assert_eq!(hello_extension(&wire, 57).unwrap(), params);
    assert_eq!(hello_extension(&wire, 27).unwrap(), [2, 0, 2]);
    assert_eq!(
        hello_extension(&wire, 17613).unwrap(),
        hello_extension(&wire, 16).unwrap()
    );
}

fn hello_extension(mut wire: &[u8], expected: u16) -> io::Result<&[u8]> {
    take(&mut wire, 38)?;
    vector_u8(&mut wire)?;
    vector_u16(&mut wire)?;
    vector_u8(&mut wire)?;
    let mut extensions = vector_u16(&mut wire)?;
    while !extensions.is_empty() {
        let kind = read_u16(&mut extensions)?;
        let body = vector_u16(&mut extensions)?;
        if kind == expected {
            return Ok(body);
        }
    }
    Err(invalid("expected ClientHello extension"))
}

#[derive(Deserialize)]
struct Catalog {
    xray_version: String,
    xray_commit: String,
    utls_commit: String,
    empty_psk_on_cold_connect: Vec<String>,
    fingerprints: Vec<String>,
}

#[derive(Clone, Copy)]
enum Engine<'a> {
    Xray(&'a Path),
    BlazeCore,
}

struct PeerProcess {
    guard: ProcessGuard,
    _config: tempfile::NamedTempFile,
    log: tempfile::NamedTempFile,
}

impl PeerProcess {
    fn start(
        engine: Engine<'_>,
        config: &Value,
        reservation: std::net::TcpListener,
    ) -> io::Result<Self> {
        let mut file = tempfile::Builder::new().suffix(".json").tempfile()?;
        file.write_all(&serde_json::to_vec(config)?)?;
        file.flush()?;
        let log = tempfile::NamedTempFile::new()?;
        let output = log.reopen()?;
        let errors = output.try_clone()?;
        let mut command = engine.command();
        command
            .arg(file.path())
            .stdin(Stdio::null())
            .stdout(output)
            .stderr(errors);
        drop(reservation);
        Ok(Self {
            guard: ProcessGuard::new(command.spawn()?, "TCP TLS fingerprint peer"),
            _config: file,
            log,
        })
    }

    fn diagnostic(&self, error: io::Error) -> io::Error {
        let log = std::fs::read_to_string(self.log.path()).unwrap_or_default();
        let diagnostic = log
            .lines()
            .rfind(|line| line.contains(EMPTY_PSK))
            .or_else(|| log.lines().last())
            .unwrap_or_default();
        io::Error::new(error.kind(), format!("{error}: {diagnostic}"))
    }

    async fn cold_psk_diagnostic(&self, error: io::Error) -> io::Error {
        let resolved = timeout(Duration::from_secs(2), async {
            loop {
                let diagnostic = self.diagnostic(io::Error::new(error.kind(), error.to_string()));
                if diagnostic.to_string().contains(EMPTY_PSK) {
                    return diagnostic;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        resolved.unwrap_or_else(|_| self.diagnostic(error))
    }
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn implemented_profiles_exchange_vless_data_in_both_directions() {
    check_vless_profiles(|_| true).await;
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn legacy_360_exchanges_vless_data_with_xray() {
    check_vless_profiles(|name| matches!(name, "360" | "hello360_auto" | "hello360_7_5")).await;
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn chrome_draft_profiles_match_xray_and_exchange_vless_data() {
    const NAMES: [&str; 2] = ["hellochrome_115_pq", "hellochrome_120_pq"];
    let (_, binary) = reference();
    for name in NAMES {
        compare(name, &binary, false).await.unwrap_or_else(|error| {
            panic!("{name}: {error}");
        });
    }
    check_vless_profiles(|name| NAMES.contains(&name)).await;
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn chrome_draft_group_is_negotiated_by_blazecore_and_xray() {
    let (_, binary) = reference();
    let keys = CertificateFiles::new().unwrap();
    let name = "hellochrome_120_pq";
    let tls = draft_only_server(&keys, name);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for engine in [Engine::Xray(&binary), Engine::BlazeCore] {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socks = reservation.local_addr().unwrap();
        let config =
            pinned_client_config(engine, socks, listener.local_addr().unwrap(), name, &keys);
        let mut peer = PeerProcess::start(engine, &config, reservation).unwrap();
        timeout(ECHO_TIMEOUT, async {
            wait_for_proxy(&mut peer.guard, socks).await?;
            let _client = begin_socks(socks).await?;
            let (socket, _) = listener.accept().await?;
            let stream = tls.accept(socket).await?;
            let group = stream.get_ref().1.negotiated_key_exchange_group().unwrap();
            assert_eq!(group.name(), rustls::NamedGroup::X25519Kyber768Draft00);
            Ok::<_, io::Error>(())
        })
        .await
        .map_err(io::Error::from)
        .and_then(|result| result)
        .map_err(|error| peer.diagnostic(error))
        .unwrap();
    }
}

fn draft_only_server(keys: &CertificateFiles, name: &str) -> tokio_rustls::TlsAcceptor {
    let mut client = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    rustls::client::ClientHelloProfile::for_name(name)
        .unwrap()
        .apply(&mut client);
    let mut provider = client.crypto_provider().as_ref().clone();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519Kyber768Draft00);
    assert_eq!(provider.kx_groups.len(), 1);
    let cert = CertificateDer::from_pem_file(&keys.cert).unwrap();
    let key = PrivateKeyDer::from_pem_file(&keys.key).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(server))
}

#[test]
fn chrome_psk_profiles_require_and_resume_a_tls_ticket() {
    let keys = CertificateFiles::new().unwrap();
    for name in serde_json::from_str::<Catalog>(FIXTURE)
        .unwrap()
        .empty_psk_on_cold_connect
    {
        let (plain, server) = psk_configurations(&keys);
        let mut profiled = plain.clone();
        rustls::client::ClientHelloProfile::for_name(&name)
            .unwrap()
            .apply(&mut profiled);
        let profiled = Arc::new(profiled);
        let connect =
            |config| rustls::ClientConnection::new(config, "test.local".try_into().unwrap());
        if let Err(err) = connect(profiled.clone()) {
            assert!(err.to_string().contains(EMPTY_PSK), "{name}: {err}");
        } else {
            panic!("{name} connected without a ticket");
        }
        let mut warmup = connect(Arc::new(plain.clone())).unwrap();
        let mut warmup_peer = rustls::ServerConnection::new(server.clone()).unwrap();
        finish_ticket_exchange(&mut warmup, &mut warmup_peer);

        let mut client = connect(profiled).unwrap();
        let mut peer = rustls::ServerConnection::new(server.clone()).unwrap();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        assert_eq!(
            HelloShape::parse(&hello[5..]).unwrap().extensions.last(),
            Some(&41),
            "{name}"
        );
        peer.read_tls(&mut hello.as_slice()).unwrap();
        peer.process_new_packets().unwrap();
        finish_ticket_exchange(&mut client, &mut peer);
        assert_eq!(
            client.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed),
            "{name}"
        );
        assert_eq!(
            peer.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed),
            "{name}"
        );
    }
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn chrome_psk_profiles_resume_vless_through_xray() {
    let (catalog, binary) = reference();
    let keys = CertificateFiles::new().unwrap();
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = reservation.local_addr().unwrap();
    let engine = Engine::Xray(&binary);
    let mut config = engine.server_config(endpoint, &keys);
    config["inbounds"][0]["streamSettings"]["tlsSettings"]["enableSessionResumption"] = true.into();
    let mut peer = PeerProcess::start(engine, &config, reservation).unwrap();
    timeout(TIMEOUT, wait_for_listener(&mut peer.guard, endpoint))
        .await
        .unwrap()
        .unwrap();

    for name in catalog.empty_psk_on_cold_connect {
        let (plain, _) = psk_configurations(&keys);
        let mut profiled = plain.clone();
        rustls::client::ClientHelloProfile::for_name(&name)
            .unwrap()
            .apply(&mut profiled);
        let result = timeout(ECHO_TIMEOUT, async {
            let target = echo.local_addr();
            assert_eq!(
                psk_vless_roundtrip(plain, endpoint, target).await?,
                Some(rustls::HandshakeKind::Full),
            );
            psk_vless_roundtrip(profiled, endpoint, target).await
        })
        .await
        .map_err(io::Error::from)
        .and_then(|result| result)
        .unwrap_or_else(|error| panic!("{name}: {}", peer.diagnostic(error)));
        assert_eq!(result, Some(rustls::HandshakeKind::Resumed), "{name}");
    }
}

async fn psk_vless_roundtrip(
    config: rustls::ClientConfig,
    server: SocketAddr,
    target: SocketAddr,
) -> io::Result<Option<rustls::HandshakeKind>> {
    const PAYLOAD: &[u8; 11] = b"resumed tls";
    let std::net::IpAddr::V4(target_ip) = target.ip() else {
        return Err(invalid("PSK fixture expects an IPv4 echo server"));
    };
    let socket = TcpStream::connect(server).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect("test.local".try_into().unwrap(), socket)
        .await?;
    let mut request = vec![0];
    request.extend_from_slice(uuid::Uuid::parse_str(USER_ID).unwrap().as_bytes());
    request.extend_from_slice(&[0, 1]); // empty addons, TCP
    request.extend_from_slice(&target.port().to_be_bytes());
    request.push(1); // IPv4
    request.extend_from_slice(&target_ip.octets());
    request.extend_from_slice(PAYLOAD);
    stream.write_all(&request).await?;
    let mut header = [0; 2];
    let mut response = [0; PAYLOAD.len()];
    stream.read_exact(&mut header).await?;
    stream.read_exact(&mut response).await?;
    if header != [0, 0] || response != *PAYLOAD {
        return Err(invalid("unexpected VLESS response"));
    }
    Ok(stream.get_ref().1.handshake_kind())
}

fn psk_configurations(
    keys: &CertificateFiles,
) -> (rustls::ClientConfig, Arc<rustls::ServerConfig>) {
    let cert = CertificateDer::from_pem_file(&keys.cert).unwrap();
    let key = PrivateKeyDer::from_pem_file(&keys.key).unwrap();
    let tls13 = &[&rustls::version::TLS13];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_protocol_versions(tls13)
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(tls13)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    (client, Arc::new(server))
}

fn finish_ticket_exchange(
    client: &mut rustls::ClientConnection,
    server: &mut rustls::ServerConnection,
) {
    for _ in 0..8 {
        let mut record = Vec::new();
        client.write_tls(&mut record).unwrap();
        if !record.is_empty() {
            server.read_tls(&mut record.as_slice()).unwrap();
            server.process_new_packets().unwrap();
        }
        record.clear();
        server.write_tls(&mut record).unwrap();
        if !record.is_empty() {
            client.read_tls(&mut record.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
        if !client.is_handshaking() && !server.is_handshaking() && !server.wants_write() {
            return;
        }
    }
    panic!("TLS session did not complete");
}

async fn check_vless_profiles(selected: impl Fn(&str) -> bool) {
    let (catalog, binary) = reference();
    let keys = CertificateFiles::new().unwrap();
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let mut failures = Vec::new();
    let engines = [Engine::Xray(&binary), Engine::BlazeCore];
    for (label, server_engine, client_engine) in [
        ("BlazeCore -> Xray", engines[0], engines[1]),
        ("Xray -> BlazeCore", engines[1], engines[0]),
    ] {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = reservation.local_addr().unwrap();
        let config = server_engine.server_config(endpoint, &keys);
        let mut server = PeerProcess::start(server_engine, &config, reservation).unwrap();
        timeout(TIMEOUT, wait_for_listener(&mut server.guard, endpoint))
            .await
            .unwrap()
            .unwrap();
        for name in catalog
            .fingerprints
            .iter()
            .filter(|name| catalog.supports_cold_exchange(name) && selected(name))
        {
            if let Err(error) =
                exchange_echo(client_engine, endpoint, echo.local_addr(), name, &keys).await
            {
                failures.push(format!("{label} {name:?}: {error}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "VLESS data exchange failures:\n{}",
        failures.join("\n")
    );
}

impl Catalog {
    fn supports_cold_exchange(&self, name: &str) -> bool {
        !self
            .empty_psk_on_cold_connect
            .iter()
            .any(|value| value == name)
    }
}

struct CertificateFiles {
    cert: tempfile::TempPath,
    key: tempfile::TempPath,
    sha256: String,
}

impl CertificateFiles {
    fn new() -> io::Result<Self> {
        let (cert, key) = generate_test_cert_files()?;
        let der = CertificateDer::from_pem_slice(&std::fs::read(&cert)?)
            .map_err(|error| invalid(&error.to_string()))?;
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der);
        Ok(Self {
            cert,
            key,
            sha256: digest
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        })
    }
}

async fn exchange_echo(
    engine: Engine<'_>,
    server: SocketAddr,
    target: SocketAddr,
    name: &str,
    keys: &CertificateFiles,
) -> io::Result<()> {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0")?;
    let socks = reservation.local_addr()?;
    let config = pinned_client_config(engine, socks, server, name, keys);
    let mut peer = PeerProcess::start(engine, &config, reservation)?;
    let result = timeout(ECHO_TIMEOUT, async {
        wait_for_proxy(&mut peer.guard, socks).await?;
        let mut stream = connect(socks, target).await?;
        const PAYLOAD: &[u8] = b"xray and blazecore vless tls fixture";
        stream.write_all(PAYLOAD).await?;
        let mut response = [0; PAYLOAD.len()];
        stream.read_exact(&mut response).await?;
        if response != PAYLOAD {
            return Err(invalid("echo mismatch"));
        }
        Ok(())
    })
    .await
    .map_err(io::Error::from)
    .and_then(|result| result);
    result.map_err(|error| peer.diagnostic(error))
}

fn pinned_client_config(
    engine: Engine<'_>,
    socks: SocketAddr,
    server: SocketAddr,
    name: &str,
    keys: &CertificateFiles,
) -> Value {
    let mut config = engine.config(socks, server, name);
    match engine {
        Engine::Xray(_) => {
            let tls = &mut config["outbounds"][0]["streamSettings"]["tlsSettings"];
            tls["serverName"] = "test.local".into();
            tls["pinnedPeerCertSha256"] = keys.sha256.clone().into();
        }
        Engine::BlazeCore => {
            let tls = &mut config[0]["rules"][0]["client_chain"][0]["protocol"];
            tls["sni_hostname"] = "test.local".into();
            tls["verify"] = false.into();
            tls["server_fingerprints"] = json!([keys.sha256]);
        }
    }
    config
}

async fn wait_for_listener(peer: &mut ProcessGuard, endpoint: SocketAddr) -> io::Result<()> {
    loop {
        if let Some(status) = peer.try_wait()? {
            return Err(io::Error::other(format!("server exited: {status}")));
        }
        if TcpStream::connect(endpoint).await.is_ok() {
            return Ok(());
        }
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
#[ignore = "Requires the Xray 26.11.9 release binary in BLAZECORE_TEST_XRAY_REFERENCE_BIN"]
async fn every_xray_fingerprint_has_a_cold_connect_outcome() {
    let (catalog, binary) = reference();
    let mut failures = Vec::new();
    for name in &catalog.fingerprints {
        let expects_empty_psk = catalog.empty_psk_on_cold_connect.contains(name);
        match capture(Engine::Xray(&binary), name).await {
            Ok(shape) if !expects_empty_psk => {
                eprintln!(
                    "{name:?} suites={} extensions={}",
                    shape.ciphers.len(),
                    shape.extensions.len()
                );
            }
            Err(error) if expects_empty_psk && error.to_string().contains(EMPTY_PSK) => {
                eprintln!("{name:?} empty PSK on cold connection");
            }
            Ok(_) => failures.push(format!("{name:?}: expected cold PSK rejection")),
            Err(error) => failures.push(format!("{name:?}: {error}")),
        }
    }
    assert!(
        failures.is_empty(),
        "reference failures:\n{}",
        failures.join("\n")
    );
}

#[tokio::test]
#[ignore = "Strict parity check. Requires the pinned Xray reference binary and reports all current BlazeCore gaps"]
async fn all_tcp_tls_client_hellos_match_xray() {
    let (catalog, binary) = reference();
    let mut gaps = Vec::new();
    for name in &catalog.fingerprints {
        let expects_empty_psk = catalog.empty_psk_on_cold_connect.contains(name);
        if let Err(error) = compare(name, &binary, expects_empty_psk).await {
            gaps.push(format!("{name:?}: {error}"));
        }
    }
    assert!(
        gaps.is_empty(),
        "{}/{} TCP TLS fingerprint cases differ:\n{}",
        gaps.len(),
        catalog.fingerprints.len(),
        gaps.join("\n")
    );
}

fn reference() -> (Catalog, PathBuf) {
    let catalog: Catalog = serde_json::from_str(FIXTURE).unwrap();
    assert_eq!(catalog.fingerprints.len(), 65);
    assert!(catalog.fingerprints.iter().any(String::is_empty));
    assert!(!catalog.utls_commit.is_empty());
    let binary = PathBuf::from(
        std::env::var_os("BLAZECORE_TEST_XRAY_REFERENCE_BIN").expect("set Xray reference binary"),
    );
    let result = Command::new(&binary).arg("version").output().unwrap();
    let version = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success() && version.starts_with(&format!("Xray {} ", catalog.xray_version))
    );
    assert!(
        version
            .split_ascii_whitespace()
            .any(|part| part == catalog.xray_commit)
    );
    (catalog, binary)
}

async fn compare(name: &str, binary: &Path, expects_empty_psk: bool) -> io::Result<()> {
    if expects_empty_psk {
        return compare_cold_psk(name, binary).await;
    }
    if name == "random" {
        return compare_random(binary).await;
    }
    if RANDOMIZED.contains(&name) {
        return compare_randomized(name, binary).await;
    }
    let reference = match capture(Engine::Xray(binary), name).await {
        Ok(shape) => shape,
        Err(error) => return Err(io::Error::other(format!("Xray reference: {error}"))),
    };
    let actual = capture(Engine::BlazeCore, name).await?;
    let repeat = capture(Engine::Xray(binary), name).await?;
    let mut differences = actual.differences(&reference);
    if !reference.differences(&repeat).is_empty() {
        differences.push("variable profile requires a distribution check");
    }
    check_extension_order(name, &reference, &repeat, &actual, &mut differences).await?;
    if differences.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "wire mismatch ({})",
            differences.join(", ")
        )))
    }
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn chrome_psk_cold_connections_match_xray() {
    let (catalog, binary) = reference();
    for name in catalog.empty_psk_on_cold_connect {
        compare_cold_psk(&name, &binary)
            .await
            .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

async fn compare_cold_psk(name: &str, binary: &Path) -> io::Result<()> {
    for (engine, label) in [
        (Engine::Xray(binary), "Xray"),
        (Engine::BlazeCore, "BlazeCore"),
    ] {
        match capture(engine, name).await {
            Err(error) if error.to_string().contains(EMPTY_PSK) => {}
            Err(error) => return Err(io::Error::new(error.kind(), format!("{label}: {error}"))),
            Ok(_) => {
                return Err(invalid(&format!(
                    "{label} sent a ClientHello without a ticket"
                )));
            }
        }
    }
    Ok(())
}

async fn compare_random(binary: &Path) -> io::Result<()> {
    // Xray picks one of ModernFingerprints independently in every process.
    const MODERN: &[&str] = &[
        "hellofirefox_120",
        "hellofirefox_148",
        "hellochrome_120",
        "hellochrome_131",
        "hellochrome_133",
        "hellochrome_155",
        "helloios_13",
        "helloios_14",
        "helloedge_106",
        "hellosafari_26_3",
        "hello360_11_0",
        "helloqq_11_1",
    ];
    let mut allowed = Vec::new();
    for name in MODERN {
        allowed.push(capture(Engine::Xray(binary), name).await?);
    }
    for engine in [Engine::BlazeCore, Engine::Xray(binary)] {
        let hello = capture(engine, "random").await?;
        if allowed
            .iter()
            .all(|shape| !hello.differences(shape).is_empty())
        {
            return Err(invalid(
                "random ClientHello is outside Xray's modern profiles",
            ));
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn randomized_profiles_match_xray_generation_rules() {
    let (_, binary) = reference();
    for name in RANDOMIZED {
        compare_randomized(name, &binary)
            .await
            .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

async fn compare_randomized(name: &str, binary: &Path) -> io::Result<()> {
    for (engine, label) in [
        (Engine::Xray(binary), "Xray"),
        (Engine::BlazeCore, "BlazeCore"),
    ] {
        let samples = capture_many(engine, name, 5).await?;
        for shape in &samples {
            validate_randomized(name, shape)
                .map_err(|error| invalid(&format!("{label}: {error}")))?;
        }
        let first = &samples[0];
        let unchanged = samples[1..].iter().all(|shape| {
            shape.extensions == first.extensions && shape.differences(first).is_empty()
        });
        if unchanged != !name.starts_with("hello") {
            return Err(invalid(&format!(
                "{label}: profile seed has the wrong lifetime"
            )));
        }
    }
    Ok(())
}

fn validate_randomized(name: &str, shape: &HelloShape) -> io::Result<()> {
    let contains = |id| shape.extensions.contains(&id);
    let tls13 = shape.versions.starts_with(&[0x0304, 0x0303]);
    let alpn = match name {
        "randomized" | "hellorandomizedalpn" => contains(16),
        "randomizednoalpn" | "hellorandomizednoalpn" => !contains(16),
        _ => true,
    };
    let valid = [
        (
            [0, 10, 11, 13, 35].into_iter().all(contains),
            "base extensions",
        ),
        (alpn, "ALPN mode"),
        (
            tls13 || name.starts_with("hello"),
            "TLS 1.3 for Xray presets",
        ),
        (
            contains(43) == tls13 && contains(45) == tls13 && contains(51) == tls13,
            "TLS 1.3 extensions",
        ),
        (
            !tls13 || shape.key_shares.contains(&(0x001d, 32)),
            "X25519 share",
        ),
        (
            [0x0017, 0x0018]
                .iter()
                .all(|group| shape.groups.contains(group)),
            "base groups",
        ),
        (
            shape
                .ciphers
                .first()
                .is_some_and(|suite| matches!(suite, 0x1301..=0x1303) == tls13),
            "first cipher family",
        ),
        (
            !contains(0x4469) || (tls13 && contains(16)),
            "ALPS prerequisites",
        ),
    ];
    valid
        .into_iter()
        .find(|(ok, _)| !ok)
        .map_or(Ok(()), |(_, key)| Err(invalid(key)))
}

async fn check_extension_order(
    name: &str,
    reference: &HelloShape,
    repeat: &HelloShape,
    actual: &HelloShape,
    differences: &mut Vec<&str>,
) -> io::Result<()> {
    if reference.extensions == repeat.extensions {
        if actual.extensions != reference.extensions {
            differences.push("extension order");
        }
    } else if differences.is_empty() {
        let repeat_actual = capture(Engine::BlazeCore, name).await?;
        if actual.extensions == repeat_actual.extensions {
            differences.push("extension permutation");
        }
    }
    Ok(())
}

async fn capture(engine: Engine<'_>, fingerprint: &str) -> io::Result<HelloShape> {
    Ok(capture_many(engine, fingerprint, 1).await?.remove(0))
}

async fn capture_many(
    engine: Engine<'_>,
    fingerprint: &str,
    count: usize,
) -> io::Result<Vec<HelloShape>> {
    let remote = TcpListener::bind("127.0.0.1:0").await?;
    let reservation = std::net::TcpListener::bind("127.0.0.1:0")?;
    let socks = reservation.local_addr()?;
    let document = engine.config(socks, remote.local_addr()?, fingerprint);
    let mut peer = PeerProcess::start(engine, &document, reservation)?;
    let cold_psk = fingerprint.ends_with("_psk") || fingerprint.contains("_psk_");
    let capture_timeout = if cold_psk { ECHO_TIMEOUT } else { TIMEOUT };
    let result = timeout(capture_timeout, async {
        wait_for_proxy(&mut peer.guard, socks).await?;
        let mut shapes = Vec::with_capacity(count);
        for _ in 0..count {
            shapes.push(capture_connection(&remote, socks, fingerprint).await?);
        }
        Ok(shapes)
    })
    .await
    .map_err(io::Error::from)
    .and_then(|result| result);
    match result {
        Err(error) if cold_psk => Err(peer.cold_psk_diagnostic(error).await),
        Err(error) => Err(peer.diagnostic(error)),
        Ok(shapes) => Ok(shapes),
    }
}

async fn capture_connection(
    remote: &TcpListener,
    socks: SocketAddr,
    fingerprint: &str,
) -> io::Result<HelloShape> {
    let client = begin_socks(socks).await?;
    let (mut wire, _) = remote.accept().await?;
    let hello = match read_hello(&mut wire).await {
        Ok(hello) => hello,
        Err(error) => {
            // Xray can retry the outbound before logging the reason for rejecting it.
            let _ = client.take(512).read_to_end(&mut Vec::new()).await;
            return Err(error);
        }
    };
    let mut shape = HelloShape::parse(&hello)?;
    if matches!(fingerprint, "hellochrome_120" | "random")
        && shape.ech
        && shape.ciphers.starts_with(&[0x0a0a, 0x1301])
        && shape.key_shares == [(0x0a0a, 1), (0x001d, 32)]
    {
        shape.normalize_boring_padding(hello.len())?;
    }
    Ok(shape)
}

async fn wait_for_proxy(peer: &mut ProcessGuard, address: SocketAddr) -> io::Result<()> {
    loop {
        if let Some(status) = peer.try_wait()? {
            return Err(io::Error::other(format!("proxy exited: {status}")));
        }
        if timeout(Duration::from_millis(80), wait_socks(address))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            return Ok(());
        }
        sleep(Duration::from_millis(10)).await;
    }
}

async fn begin_socks(address: SocketAddr) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting != [5, 0] {
        return Err(invalid("SOCKS greeting rejected"));
    }
    // The SOCKS destination is a placeholder inside the requested VLESS tunnel.
    stream
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 9, b'x'])
        .await?;
    Ok(stream)
}

impl Engine<'_> {
    fn config(self, socks: SocketAddr, remote: SocketAddr, name: &str) -> Value {
        match self {
            Self::Xray(_) => json!({
                "log": {"loglevel": "info"},
                "inbounds": [{
                    "listen": "127.0.0.1", "port": socks.port(), "protocol": "socks",
                    "settings": {"auth": "noauth"}
                }],
                "outbounds": [{
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": remote.port(),
                        "users": [{"id": USER_ID, "encryption": "none"}]}]},
                    "streamSettings": {"network": "raw", "security": "tls",
                        "tlsSettings": {"serverName": "probe.test", "fingerprint": name}}
                }]
            }),
            Self::BlazeCore => {
                let mut outer = json!({
                    "type": "tls", "sni_hostname": "probe.test",
                    "protocol": {"type": "vless", "user_id": USER_ID}
                });
                outer["fingerprint"] = name.into();
                json!([{"address": socks, "protocol": {"type":"socks"},
                    "rules": [{"masks":["0.0.0.0/0"], "action": "allow",
                        "client_chain": [{"address": remote, "protocol": outer}]}]}])
            }
        }
    }

    fn server_config(self, bind: SocketAddr, keys: &CertificateFiles) -> Value {
        match self {
            Self::Xray(_) => json!({
                "log": {"loglevel": "warning"},
                "inbounds": [{
                    "listen": "127.0.0.1", "port": bind.port(), "protocol": "vless",
                    "settings": {"decryption": "none", "clients": [{"id": USER_ID}]},
                    "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {
                        "certificates": [{"certificateFile": keys.cert.to_path_buf(), "keyFile": keys.key.to_path_buf()}]
                    }}
                }],
                "outbounds": [{"protocol": "freedom", "settings": {
                    "finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]
                }}]
            }),
            Self::BlazeCore => json!([{
                "address": bind, "protocol": {"type": "tls", "default_tls_target": {
                    "cert": keys.cert.to_path_buf(), "key": keys.key.to_path_buf(),
                    "allow_legacy_tls12_cbc": true,
                    "protocol": {"type": "vless", "user_id": USER_ID}
                }}
            }]),
        }
    }

    fn command(self) -> Command {
        match self {
            Self::Xray(binary) => {
                let mut cmd = Command::new(binary);
                cmd.args(["run", "-format", "json", "-config"])
                    .env("GOMAXPROCS", "1");
                cmd
            }
            Self::BlazeCore => {
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_blazecore"));
                cmd.args(["--no-reload", "--threads", "1"]);
                cmd
            }
        }
    }
}

async fn read_hello(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut hello = Vec::new();
    loop {
        let mut record = [0; 5];
        stream.read_exact(&mut record).await?;
        let len = u16::from_be_bytes([record[3], record[4]]) as usize;
        if record[0] != 22 || len == 0 || len > 16384 || hello.len() + len > 65535 {
            return Err(invalid("invalid ClientHello TLS record"));
        }
        let start = hello.len();
        hello.resize(start + len, 0);
        stream.read_exact(&mut hello[start..]).await?;
        if let [1, a, b, c, ..] = hello.as_slice() {
            let end = 4 + u32::from_be_bytes([0, *a, *b, *c]) as usize;
            if hello.len() >= end {
                hello.truncate(end);
                return Ok(hello);
            }
        } else if hello.len() >= 4 {
            return Err(invalid("expected a ClientHello handshake"));
        }
    }
}

struct HelloShape {
    ciphers: Vec<u16>,
    extensions: Vec<u16>,
    groups: Vec<u16>,
    signatures: Vec<u16>,
    versions: Vec<u16>,
    key_shares: Vec<(u16, u16)>,
    alpn: Vec<u8>,
    padding: Option<usize>,
    ech: bool,
}

impl HelloShape {
    fn parse(mut wire: &[u8]) -> io::Result<Self> {
        take(&mut wire, 38)?;
        vector_u8(&mut wire)?;
        let ciphers = codes(vector_u16(&mut wire)?)?;
        vector_u8(&mut wire)?;
        let mut extensions = vector_u16(&mut wire)?;
        let mut shape = Self {
            ciphers,
            extensions: Vec::new(),
            groups: Vec::new(),
            signatures: Vec::new(),
            versions: Vec::new(),
            key_shares: Vec::new(),
            alpn: Vec::new(),
            padding: None,
            ech: false,
        };
        while !extensions.is_empty() {
            let kind = grease(read_u16(&mut extensions)?);
            shape.extension(kind, vector_u16(&mut extensions)?)?;
        }
        Ok(shape)
    }

    fn extension(&mut self, kind: u16, mut data: &[u8]) -> io::Result<()> {
        self.extensions.push(kind);
        match kind {
            10 => self.groups = codes(vector_u16(&mut data)?)?,
            13 => self.signatures = codes(vector_u16(&mut data)?)?,
            16 => self.alpn = vector_u16(&mut data)?.to_vec(),
            21 => {
                if data.iter().any(|&byte| byte != 0) {
                    return Err(invalid("nonzero TLS padding"));
                }
                self.padding = Some(data.len());
            }
            43 => self.versions = codes(vector_u8(&mut data)?)?,
            51 => self.key_shares = share_ids(vector_u16(&mut data)?)?,
            65037 => self.ech = true,
            _ => {}
        }
        Ok(())
    }

    fn normalize_boring_padding(&mut self, handshake_len: usize) -> io::Result<()> {
        let unpadded = handshake_len - self.padding.map_or(0, |len| len + 4);
        let expected = (256..512)
            .contains(&unpadded)
            .then(|| (512 - unpadded).saturating_sub(4).max(1));
        if self.padding != expected {
            return Err(invalid(
                "Chrome 120 TLS padding does not match the unpadded length",
            ));
        }
        if self.padding.is_some() && self.extensions.pop() != Some(21) {
            return Err(invalid(
                "Chrome 120 TLS padding must be the final extension",
            ));
        }
        Ok(())
    }

    fn differences(&self, other: &Self) -> Vec<&'static str> {
        let mut ours = self.extensions.clone();
        let mut theirs = other.extensions.clone();
        ours.sort_unstable();
        theirs.sort_unstable();
        [
            ("cipher suites", self.ciphers != other.ciphers),
            ("extension set", ours != theirs),
            ("supported groups", self.groups != other.groups),
            ("signature schemes", self.signatures != other.signatures),
            ("versions", self.versions != other.versions),
            ("key shares", self.key_shares != other.key_shares),
            ("ALPN", self.alpn != other.alpn),
        ]
        .into_iter()
        .filter_map(|(name, differs)| differs.then_some(name))
        .collect()
    }
}

fn share_ids(mut data: &[u8]) -> io::Result<Vec<(u16, u16)>> {
    let mut shares = Vec::new();
    while !data.is_empty() {
        let group = grease(read_u16(&mut data)?);
        let len = read_u16(&mut data)?;
        take(&mut data, len.into())?;
        shares.push((group, len));
    }
    Ok(shares)
}

fn codes(data: &[u8]) -> io::Result<Vec<u16>> {
    if !data.len().is_multiple_of(2) {
        return Err(invalid("odd length of TLS code list"));
    }
    Ok(data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| grease(u16::from_be_bytes([b[0], b[1]])))
        .collect())
}

fn grease(code: u16) -> u16 {
    if code & 0x0f0f == 0x0a0a && code >> 8 == code & 0xff {
        0x0a0a
    } else {
        code
    }
}

fn read_u16(data: &mut &[u8]) -> io::Result<u16> {
    let bytes = take(data, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn vector_u16<'a>(data: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let len = read_u16(data)?;
    take(data, len.into())
}

fn vector_u8<'a>(data: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let len = take(data, 1)?[0];
    take(data, len.into())
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let (bytes, rest) = data
        .split_at_checked(n)
        .ok_or_else(|| invalid("truncated ClientHello"))?;
    *data = rest;
    Ok(bytes)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
