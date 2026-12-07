use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use serde_json::{Value, json};
use tokio::sync::Notify;

use super::{PROTECTED, Process};

#[path = "http3_ipv6.rs"]
mod ipv6;
#[path = "http3_loss.rs"]
mod loss;
#[cfg(windows)]
#[path = "http3_measurement.rs"]
mod measurement;
#[cfg(windows)]
#[path = "../../support/windows_process_usage.rs"]
mod process_usage;
#[path = "http3_reorder.rs"]
mod reorder;
#[path = "http3_retry.rs"]
mod retry;

#[derive(Clone, Copy)]
pub(super) enum Reply {
    Head,
    Get(Option<&'static [u8]>),
}

pub(super) fn origin() -> (quinn::Endpoint, String) {
    origin_on(Ipv4Addr::LOCALHOST.into())
}

fn origin_on(ip: IpAddr) -> (quinn::Endpoint, String) {
    origin_configured(ip, |_| {})
}

fn origin_configured(
    ip: IpAddr,
    configure: impl FnOnce(&mut quinn::ServerConfig),
) -> (quinn::Endpoint, String) {
    origin_with_name(ip, PROTECTED, configure)
}

pub(super) fn origin_with_name(
    ip: IpAddr,
    name: &str,
    configure: impl FnOnce(&mut quinn::ServerConfig),
) -> (quinn::Endpoint, String) {
    assert!(ip.is_loopback());
    let (server, ca) = server_config_with_name(name, configure);
    let endpoint = quinn::Endpoint::server(server, SocketAddr::new(ip, 0)).unwrap();
    (endpoint, ca)
}

pub(super) fn server_config_with_name(
    name: &str,
    configure: impl FnOnce(&mut quinn::ServerConfig),
) -> (quinn::ServerConfig, String) {
    let cert = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic));
    configure(&mut server);
    (server, cert.cert.pem())
}

pub(super) async fn serve_probe(endpoint: &quinn::Endpoint, reply: Reply, probe_done: &Notify) {
    let connection = endpoint.accept().await.unwrap().await.unwrap();
    serve_probe_connection(connection, reply, probe_done).await;
}

async fn serve_probe_connection(connection: quinn::Connection, reply: Reply, probe_done: &Notify) {
    let mut driver = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let resolver = driver.accept().await.unwrap().unwrap();
    let (request, mut response) = resolver.resolve_request().await.unwrap();
    let (method, status) = match reply {
        Reply::Head => (http::Method::HEAD, http::StatusCode::NO_CONTENT),
        Reply::Get(_) => (http::Method::GET, http::StatusCode::OK),
    };
    assert_eq!(request.method(), method);
    assert_eq!(request.uri().host(), Some(PROTECTED));
    assert_eq!(
        request.uri().path_and_query().unwrap().as_str(),
        "/test?phase=http3",
    );
    send_probe_response(&mut response, status, reply).await;
    // Keep the connection open and withhold the GET stream's EOF until the probe exits.
    probe_done.notified().await;
}

async fn send_probe_response(
    response: &mut h3::server::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>,
    status: http::StatusCode,
    reply: Reply,
) {
    for status in [http::StatusCode::EARLY_HINTS, status] {
        response
            .send_response(http::Response::builder().status(status).body(()).unwrap())
            .await
            .unwrap();
    }
    match reply {
        Reply::Head => response.finish().await.unwrap(),
        Reply::Get(Some(data)) => response
            .send_data(bytes::Bytes::from_static(data))
            .await
            .unwrap(),
        Reply::Get(None) => {}
    }
}

pub(super) fn stand(baseline: SocketAddr, routed: SocketAddr, origin: SocketAddr) -> Value {
    let block = json!({"conditions": {"any_destination": true}, "action": "block"});
    json!([
        {"address": baseline, "protocol": {"type": "socks"}, "rules": [block]},
        {
            "address": routed,
            "protocol": {"type": "socks"},
            "rules": [
                {
                    "conditions": {"all": [{"protocol": "quic"}, {"domain": [PROTECTED]}]},
                    "override_address": origin,
                },
                block
            ]
        }
    ])
}

async fn probe_reply(
    origin: &quinn::Endpoint,
    baseline: SocketAddr,
    routed: SocketAddr,
    ca: &Path,
    reply: Reply,
) -> (Option<i32>, Value) {
    let mut probe = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    probe.args(["probe-anti-dpi", "--http3"]);
    if matches!(reply, Reply::Get(_)) {
        probe.arg("--get");
    }
    probe
        .args([
            &format!(
                "https://{PROTECTED}:{}/test?phase=http3",
                origin.local_addr().unwrap().port()
            ),
            &baseline.to_string(),
            &routed.to_string(),
        ])
        .arg(ca)
        .kill_on_drop(true);
    let probe_done = Notify::new();
    let (output, ()) = tokio::time::timeout(Duration::from_secs(13), async {
        tokio::join!(
            async {
                let output = probe.output().await;
                probe_done.notify_one();
                output.unwrap()
            },
            serve_probe(origin, reply, &probe_done)
        )
    })
    .await
    .expect("HTTP/3 probe did not finish");
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("expected a probe report ({error}): {output:?}"));
    (output.status.code(), report)
}

fn assert_probe_reply(reply: Reply, exit: Option<i32>, report: &Value) {
    assert_eq!(report["transport"], "http3");
    assert!(report["baseline"]["status"].is_null(), "{report}");
    assert!(report["baseline"]["error"].is_string(), "{report}");
    let strategy = &report["strategy"];
    match reply {
        Reply::Head => assert_successful_reply(exit, strategy, 204, None),
        Reply::Get(Some(data)) => assert_successful_reply(exit, strategy, 200, Some(data.len())),
        Reply::Get(None) => assert_body_timeout(exit, strategy),
    }
}

fn assert_successful_reply(exit: Option<i32>, strategy: &Value, status: u16, body: Option<usize>) {
    assert_eq!(exit, Some(0), "{strategy}");
    assert_eq!(strategy["status"], status, "{strategy}");
    assert!(strategy["error"].is_null(), "{strategy}");
    assert_eq!(strategy["body_bytes"].as_u64(), body.map(|n| n as u64));
}

fn assert_body_timeout(exit: Option<i32>, strategy: &Value) {
    assert_eq!(exit, Some(1), "{strategy}");
    assert_eq!(strategy["status"], 200, "{strategy}");
    assert_eq!(strategy["failed_phase"], "http_body", "{strategy}");
    let timeout = io::Error::from(io::ErrorKind::TimedOut).to_string();
    assert_eq!(
        strategy["error"].as_str(),
        Some(timeout.as_str()),
        "{strategy}"
    );
    assert!(strategy.get("body_bytes").is_none(), "{strategy}");
}

#[tokio::test]
async fn anti_dpi_probe_http3_confirms_quic_rule_over_socks_udp() {
    let (origin, ca) = origin();
    let origin_addr = origin.local_addr().unwrap();
    let baseline = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let routed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let baseline_addr = baseline.local_addr().unwrap();
    let routed_addr = routed.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("stand.yaml");
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(
        &config,
        stand(baseline_addr, routed_addr, origin_addr).to_string(),
    )
    .unwrap();
    std::fs::write(&ca_path, ca).unwrap();
    drop((baseline, routed));
    let mut proxy = Process::start(&config, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    for reply in [Reply::Head, Reply::Get(Some(b"data")), Reply::Get(None)] {
        let (exit, report) =
            probe_reply(&origin, baseline_addr, routed_addr, &ca_path, reply).await;
        assert_probe_reply(reply, exit, &report);
    }
}
