use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::Process;

#[path = "anti_dpi/cancellation.rs"]
mod cancellation;
#[path = "anti_dpi/coalesced_e2e.rs"]
mod coalesced_e2e;
#[path = "anti_dpi/diagnostics.rs"]
mod diagnostics;
#[path = "anti_dpi/discord.rs"]
mod discord;
#[path = "anti_dpi/dtls_repeat.rs"]
mod dtls_repeat;
#[path = "anti_dpi/failure.rs"]
mod failure;
#[path = "anti_dpi/hostname_split.rs"]
mod hostname_split;
#[path = "anti_dpi/http3.rs"]
mod http3;
#[path = "anti_dpi/http_padding.rs"]
mod http_padding;
#[path = "anti_dpi/ip_family.rs"]
mod ip_family;
#[path = "anti_dpi/lifecycle.rs"]
mod lifecycle;
#[cfg(windows)]
#[path = "anti_dpi/npcap_capture.rs"]
mod npcap_capture;
#[path = "anti_dpi/outbound_auto.rs"]
mod outbound_auto;
#[path = "anti_dpi/paced_repeat.rs"]
mod paced_repeat;
#[path = "anti_dpi/probe_api.rs"]
mod probe_api;
#[path = "anti_dpi/quic_initial.rs"]
mod quic_initial;
#[path = "anti_dpi/quic_relay.rs"]
mod quic_relay;
#[path = "anti_dpi/quic_repeat.rs"]
mod quic_repeat;
#[path = "anti_dpi/sni_split.rs"]
mod sni_split;
#[path = "anti_dpi/stun.rs"]
mod stun;
#[cfg(windows)]
#[path = "anti_dpi/tcp_hop_limit.rs"]
mod tcp_hop_limit;
#[cfg(windows)]
#[path = "anti_dpi/tcp_segment_capture.rs"]
mod tcp_segment_capture;
#[cfg(windows)]
#[path = "anti_dpi/udp_dont_fragment.rs"]
mod udp_dont_fragment;
#[cfg(windows)]
#[path = "anti_dpi/windows_console.rs"]
mod windows_console;
#[cfg(all(any(unix, windows), feature = "wireguard"))]
#[path = "anti_dpi/wireguard_repeat.rs"]
mod wireguard_repeat;

const PROTECTED: &str = "protected.test";
const ORDINARY: &str = "ordinary.test";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";

fn initial_config(proxy: SocketAddr, destination: SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {"video": {"strategy": "tls_record_split"}}}},
        {
            "address": proxy.to_string(),
            "protocol": {"type": "socks"},
            "rules": [
                {
                    "conditions": {"all": [{"protocol": "tls"}, {"domain": [PROTECTED]}]},
                    "anti_dpi": "video",
                    "override_address": destination.to_string(),
                },
                {
                    "conditions": {"domain": [ORDINARY]},
                    "override_address": destination.to_string(),
                }
            ]
        }
    ])
}

fn replace_config(path: &Path, config: &Value) {
    use std::io::Write;

    let mut next = tempfile::NamedTempFile::new_in(path.parent().unwrap()).unwrap();
    next.write_all(config.to_string().as_bytes()).unwrap();
    next.persist(path).unwrap();
}

fn tls_pair() -> (TlsConnector, TlsAcceptor, String) {
    tls_pair_with_options(true, None)
}

fn tls_pair_with_options(
    enable_sni: bool,
    max_record_payload: Option<usize>,
) -> (TlsConnector, TlsAcceptor, String) {
    tls_pair_with_version(enable_sni, max_record_payload, &rustls::version::TLS13)
}

fn tls_pair_with_version(
    enable_sni: bool,
    max_record_payload: Option<usize>,
    version: &'static rustls::SupportedProtocolVersion,
) -> (TlsConnector, TlsAcceptor, String) {
    tls_pair_for_names(
        &[PROTECTED, ORDINARY],
        enable_sni,
        max_record_payload,
        version,
    )
}

fn tls_pair_for_names(
    names: &[&str],
    enable_sni: bool,
    max_record_payload: Option<usize>,
    version: &'static rustls::SupportedProtocolVersion,
) -> (TlsConnector, TlsAcceptor, String) {
    let names = names.iter().copied().map(str::to_owned).collect::<Vec<_>>();
    let cert = rcgen::generate_simple_self_signed(names).unwrap();
    let certificate = cert.cert.der().clone();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.enable_sni = enable_sni;
    client.max_fragment_size = max_record_payload.map(|len| len + 5);
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    (
        Arc::new(client).into(),
        Arc::new(server).into(),
        cert.cert.pem(),
    )
}

async fn socks_connection(proxy: SocketAddr, name: &str) -> TcpStream {
    try_socks_connection_at(proxy, name, 443).await.unwrap()
}

async fn try_socks_connection_at(
    proxy: SocketAddr,
    name: &str,
    port: u16,
) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 0]);
    let mut request = vec![5, 1, 0, 3, name.len() as u8];
    request.extend_from_slice(name.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    assert_eq!((reply[0], reply[2]), (5, 0));
    let address_size = match reply[3] {
        1 => 4,
        4 => 16,
        _ => panic!("unexpected SOCKS reply {reply:?}"),
    };
    stream.read_exact(&mut [0; 18][..address_size + 2]).await?;
    if reply[1] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("SOCKS CONNECT failed: {reply:?}"),
        ));
    }
    Ok(stream)
}

async fn relay_tls_record(gateway: &TcpListener, origin: SocketAddr, filter: bool) -> u16 {
    let (mut inbound, _) = gateway.accept().await.unwrap();
    let mut record_header = [0; 5];
    inbound.read_exact(&mut record_header).await.unwrap();
    assert_eq!(&record_header[..2], &[22, 3]);
    let len = u16::from_be_bytes([record_header[3], record_header[4]]);
    if filter && len > 4 {
        inbound.shutdown().await.unwrap();
        return len;
    }
    let mut outbound = TcpStream::connect(origin).await.unwrap();
    outbound.write_all(&record_header).await.unwrap();
    tokio::io::copy_bidirectional(&mut inbound, &mut outbound)
        .await
        .unwrap();
    len
}

async fn serve_https(origin: &TcpListener, acceptor: &TlsAcceptor) {
    let (stream, _) = origin.accept().await.unwrap();
    let mut tls = acceptor.accept(stream).await.unwrap();
    let expected = b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";
    let mut request = vec![0; expected.len()];
    tls.read_exact(&mut request).await.unwrap();
    assert_eq!(request, expected);
    tls.write_all(RESPONSE).await.unwrap();
    tls.shutdown().await.unwrap();
}

async fn request_https(proxy: SocketAddr, name: &'static str, connector: &TlsConnector) {
    let stream = socks_connection(proxy, name).await;
    let mut tls = connector
        .connect(name.try_into().unwrap(), stream)
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, RESPONSE);
    tls.shutdown().await.unwrap();
}

async fn check_tcp_route(proxy: SocketAddr, server: &TcpListener, payload: &[u8]) {
    check_tcp_exchange(proxy, server, ORDINARY, payload, payload).await;
}

async fn check_tcp_exchange(
    proxy: SocketAddr,
    server: &TcpListener,
    target: &str,
    payload: &[u8],
    expected: &[u8],
) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let send = async {
            let mut client = socks_connection(proxy, target).await;
            client.write_all(payload).await.unwrap();
            let mut reply = [0; 2];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ok");
        };
        let receive = async {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut bytes = vec![0; expected.len()];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, expected);
            stream.write_all(b"ok").await.unwrap();
        };
        tokio::join!(send, receive);
    })
    .await
    .expect("TCP protocol rule did not reach the expected origin");
}

#[tokio::test]
async fn anti_dpi_http_host_case_rewrites_only_the_selected_first_head() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "host-case": {
                "strategy": "http_host_case", "host_spelling": "hOsT", "mix_domain_case": true
            },
            "host-trim": {"strategy": "http_host_case", "trim_host_ows": true},
            "http-pipeline": {
                "strategy": "tcp_pipeline",
                "prepare": {
                    "strategy": "http_host_case", "host_spelling": "hOsT",
                    "mix_domain_case": true, "trim_host_ows": true,
                },
                "tcp_write_split": {"first_write_bytes": 5},
            }
        }}},
        {
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                {
                    "conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                    "anti_dpi": "host-case",
                    "override_address": origin_addr,
                },
                {
                    "conditions": {"all": [{"network": "tcp"}, {"domain": ["trim.test"]}]},
                    "anti_dpi": "host-trim",
                    "override_address": origin_addr,
                },
                {
                    "conditions": {"all": [{"network": "tcp"}, {"domain": ["pipeline.test"]}]},
                    "anti_dpi": "http-pipeline",
                    "override_address": origin_addr,
                },
                {
                    "conditions": {"network": "tcp"},
                    "override_address": origin_addr,
                }
            ]
        }
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    check_invalid_host_case(&path, &config);
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    let rest = "X-Keep:\tvalue \t\r\nContent-Length: 12\r\n\r\nHost: body\r\nGET /later HTTP/1.1\r\nHost:\t protected.test \t\r\n\r\n";
    let request = format!("POST /case HTTP/1.1\r\nHost:\t protected.test.:8080\t \r\n{rest}");
    for (target, host) in [
        (PROTECTED, "hOsT:\t PrOtEcTeD.TeSt.:8080\t "),
        ("trim.test", "Host:protected.test.:8080"),
        ("pipeline.test", "hOsT:PrOtEcTeD.TeSt.:8080"),
    ] {
        let expected = format!("POST /case HTTP/1.1\r\n{host}\r\n{rest}");
        check_tcp_exchange(
            proxy_addr,
            &origin,
            target,
            request.as_bytes(),
            expected.as_bytes(),
        )
        .await;
    }
    check_tcp_exchange(
        proxy_addr,
        &origin,
        ORDINARY,
        request.as_bytes(),
        request.as_bytes(),
    )
    .await;
    let duplicate = b"GET / HTTP/1.1\r\nHost:\t protected.test \t\r\nHOST: ordinary.test\r\n\r\n";
    let malformed = b"GET / HTTP/1.1\r\nHost:\t protected .test \t\r\n\r\n";
    for target in [PROTECTED, "trim.test", "pipeline.test"] {
        check_tcp_exchange(proxy_addr, &origin, target, duplicate, duplicate).await;
        check_tcp_exchange(proxy_addr, &origin, target, malformed, malformed).await;
    }
    let binary = b"not HTTP\0";
    check_tcp_exchange(proxy_addr, &origin, PROTECTED, binary, binary).await;
}

#[tokio::test]
async fn anti_dpi_http_absolute_form_profiles_only_matching_authorities_without_rerouting() {
    use blazecore_test_support::wireguard::connect as connect_socks;

    const REQUEST: &[u8] = b"GET http://absolute.test:8080/a%2Fb?name=x%20y&n=2 HTTP/1.1\r\nHost:\t AbSoLuTe.TeSt:8080 \t\r\nConnection: close\r\n\r\n";
    const PREPARED: &[u8] = b"GET http://absolute.test:8080/a%2Fb?name=x%20y&n=2 HTTP/1.1\r\nhOsT:AbSoLuTe.TeSt:8080\r\nConnection: close\r\n\r\n";
    const MISMATCH: &[u8] = b"GET http://absolute.test:8080/a%2Fb?name=x%20y&n=2 HTTP/1.1\r\nHost:\t AbSoLuTe.TeSt:8081 \t\r\nConnection: close\r\n\r\n";

    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let profiled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain.local_addr().unwrap();
    let profiled_addr = profiled.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "absolute-host-case": {"strategy": "http_host_case", "host_spelling": "hOsT", "trim_host_ows": true},
        }}},
        {"address": proxy_addr, "protocol": {"type": "socks"}, "sniff": true, "rules": [
            {"conditions": {"domain": ["absolute.test"]}, "action": "block"},
            {"conditions": {"all": [{"protocol": "http"}, {"destination_port": [profiled_addr.port()]}]},
             "client_chain": "direct", "anti_dpi": "absolute-host-case", "override_address": profiled_addr},
            {"conditions": {"network": "tcp"}, "client_chain": "direct", "override_address": plain_addr},
        ]},
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(reservation);
    let mut relay = Process::start(&path, &["--no-reload"]);
    relay.wait_for("Servers ready").await;

    for (case, target, origin, request, expected) in [
        ("ordinary", plain_addr, &plain, REQUEST, REQUEST),
        ("profiled", profiled_addr, &profiled, REQUEST, PREPARED),
        (
            "mismatched Host port",
            profiled_addr,
            &plain,
            MISMATCH,
            MISMATCH,
        ),
    ] {
        let client = async {
            let mut socket = connect_socks(proxy_addr.port(), target).await.unwrap();
            socket.write_all(request).await.unwrap();
            socket.shutdown().await.unwrap();
            let mut response = Vec::new();
            socket.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, RESPONSE, "{case}");
        };
        let server = async {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut received = Vec::new();
            socket.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected, "{case}");
            socket.write_all(RESPONSE).await.unwrap();
            socket.shutdown().await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(biased; server, client);
        })
        .await
        .unwrap_or_else(|_| panic!("the {case} absolute-form exchange did not finish"));
    }
}

fn check_invalid_host_case(path: &std::path::Path, config: &Value) {
    for profile in [
        json!({"strategy": "http_host_case"}),
        json!({"strategy": "http_host_case", "host_spelling": "X-Ho", "mix_domain_case": true}),
    ] {
        let mut invalid = config.clone();
        invalid[0]["global_settings"]["anti_dpi_profiles"]["host-case"] = profile;
        check_invalid_config(
            path,
            &invalid,
            "http_host_case requires valid host_spelling",
        );
    }
}

#[tokio::test]
async fn anti_dpi_named_direct_outbound_is_shared_by_rules() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "trim-host": {"strategy": "http_host_case", "trim_host_ows": true},
        }}},
        {"client_group": "protected-direct", "anti_dpi": "trim-host", "client_chain": "direct"},
        {
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                {
                    "conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                    "client_chain": "protected-direct",
                    "override_address": origin_addr,
                },
                {
                    "conditions": {"all": [{"network": "tcp"}, {"domain": ["second.test"]}]},
                    "client_chain": "protected-direct",
                    "override_address": origin_addr,
                },
                {
                    "conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
                    "client_chain": "direct",
                    "override_address": origin_addr,
                },
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    let request = b"GET / HTTP/1.1\r\nHost:\t local.test:8080 \t\r\n\r\n";
    let trimmed = b"GET / HTTP/1.1\r\nHost:local.test:8080\r\n\r\n";
    for (target, expected) in [
        (PROTECTED, trimmed.as_slice()),
        ("second.test", trimmed.as_slice()),
        (ORDINARY, request.as_slice()),
    ] {
        check_tcp_exchange(proxy_addr, &origin, target, request, expected).await;
    }
}

#[tokio::test]
async fn anti_dpi_socks_http_rule_classifies_without_using_the_host_hint() {
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = json!([{
        "address": proxy_addr.to_string(),
        "protocol": {"type": "socks"},
        "sniff": false,
        "rules": [
            {"conditions": {"domain": [PROTECTED]}, "action": "block"},
            {"conditions": {"protocol": "http"}, "override_address": http.local_addr().unwrap().to_string()},
            {"conditions": {"network": "tcp"}, "override_address": fallback.local_addr().unwrap().to_string()},
        ],
    }]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    let request = format!("GET / HTTP/1.1\r\nHost: {PROTECTED}\r\n\r\n");
    check_tcp_route(proxy_addr, &http, request.as_bytes()).await;
    check_tcp_route(
        proxy_addr,
        &http,
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    check_tcp_route(proxy_addr, &fallback, b"not an HTTP request\r\n").await;
}

#[tokio::test]
async fn anti_dpi_socks_restores_https_through_the_record_filter() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let local_proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = local_proxy.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(
        &path,
        initial_config(proxy_addr, gateway.local_addr().unwrap()).to_string(),
    )
    .unwrap();
    drop(local_proxy);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    let (connector, acceptor, _) = tls_pair();
    tokio::time::timeout(Duration::from_secs(8), async {
        let ordinary_tls = async {
            let stream = socks_connection(proxy_addr, ORDINARY).await;
            connector
                .connect(PROTECTED.try_into().unwrap(), stream)
                .await
        };
        let (handshake, len) =
            tokio::join!(ordinary_tls, relay_tls_record(&gateway, origin_addr, true));
        assert!(len > 4, "ordinary route must send its original TLS record");
        assert!(
            handshake.is_err(),
            "filter must reject the original TLS record"
        );
    })
    .await
    .expect("ordinary TLS should fail promptly with the filter active");
    for (name, filter) in [(PROTECTED, true), (ORDINARY, false)] {
        tokio::time::timeout(Duration::from_secs(8), async {
            let ((), len, ()) = tokio::join!(
                request_https(proxy_addr, name, &connector),
                relay_tls_record(&gateway, origin_addr, filter),
                serve_https(&origin, &acceptor)
            );
            if filter {
                assert_eq!(len, 4, "profile must split the first TLS record");
            } else {
                assert!(len > 4, "ordinary route must keep its original TLS record");
            }
        })
        .await
        .unwrap_or_else(|_| panic!("TLS exchange timed out for {name}"));
    }
}

async fn serve_probe(
    origin: &TcpListener,
    acceptor: &TlsAcceptor,
    body: Option<&[u8]>,
    probe_done: &tokio::sync::Notify,
) {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let (socket, _) = origin.accept().await.unwrap();
    let mut tls = BufReader::new(acceptor.accept(socket).await.unwrap());
    let mut line = String::new();
    tls.read_line(&mut line).await.unwrap();
    let method = if body.is_some() { "GET" } else { "HEAD" };
    assert_eq!(line, format!("{method} /test?phase=anti-dpi HTTP/1.1\r\n"));
    loop {
        line.clear();
        assert_ne!(tls.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
    }
    let mut response = match body {
        None => b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec(),
        Some([]) => b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        // The probe must return before the body is complete.
        Some(first) => format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            first.len() + 1
        )
        .into_bytes(),
    };
    response.extend_from_slice(body.unwrap_or_default());
    tls.get_mut().write_all(&response).await.unwrap();
    tls.get_mut().flush().await.unwrap();
    probe_done.notified().await;
}

async fn relay_probe(baseline: &TcpListener, strategy: &TcpListener, origin: &TcpListener) {
    let destination = origin.local_addr().unwrap();
    let (baseline, ()) = tokio::join!(
        relay_tls_record(baseline, destination, true),
        relay_split_probe(strategy, destination),
    );
    assert!(baseline > 4);
}

async fn relay_split_probe(gateway: &TcpListener, origin: SocketAddr) {
    let (mut inbound, _) = gateway.accept().await.unwrap();
    let mut outbound = TcpStream::connect(origin).await.unwrap();
    for expected in [2u16, 2, 10] {
        let mut header = [0; 5];
        inbound.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..2], &[22, 3]);
        assert_eq!(u16::from_be_bytes([header[3], header[4]]), expected);
        let mut prefix = [0; 10];
        let prefix = &mut prefix[..usize::from(expected)];
        inbound.read_exact(prefix).await.unwrap();
        outbound.write_all(&header).await.unwrap();
        outbound.write_all(prefix).await.unwrap();
    }
    if let Err(error) = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await {
        // The probe can close while the origin still holds the GET body open.
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ),
            "TCP probe relay failed ({error})"
        );
    }
}

#[tokio::test]
async fn anti_dpi_probe_compares_the_same_https_target_over_both_socks_routes() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let baseline_gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let baseline = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let strategy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let baseline_addr = baseline.local_addr().unwrap();
    let strategy_addr = strategy.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("config.yaml");
    let ca_path = directory.path().join("ca.pem");
    let mut config = initial_config(strategy_addr, gateway.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = json!({
        "strategy": "tcp_pipeline",
        "prepare": {"strategy": "tls_record_split", "record_split_offsets": [2, 4, 14]},
        "tcp_write_split": {"first_write_bytes": 5, "additional_write_boundaries": [9, 32]},
    });
    check_invalid_pipeline(&config_path, &config);
    let mut ordinary = config[1].clone();
    ordinary["address"] = json!(baseline_addr);
    ordinary["rules"][0]["override_address"] = json!(baseline_gateway.local_addr().unwrap());
    ordinary["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("anti_dpi");
    config.as_array_mut().unwrap().push(ordinary);
    std::fs::write(&config_path, config.to_string()).unwrap();
    let (_, acceptor, ca) = tls_pair();
    std::fs::write(&ca_path, ca).unwrap();
    drop((baseline, strategy));
    let mut proxy = Process::start(&config_path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    for (body, status, exit) in [
        (None, 204, 0),
        (Some(&b"data"[..]), 200, 0),
        (Some(&b""[..]), 200, 1),
    ] {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
        command.arg("probe-anti-dpi");
        if body.is_some() {
            command.arg("--get");
        }
        command
            .args([
                &format!("https://{PROTECTED}/test?phase=anti-dpi"),
                &baseline_addr.to_string(),
                &strategy_addr.to_string(),
            ])
            .arg(&ca_path)
            .kill_on_drop(true);
        let probe_done = tokio::sync::Notify::new();
        let request = async {
            let output = command.output().await;
            probe_done.notify_one();
            output
        };
        let (output, (), ()) = tokio::time::timeout(Duration::from_secs(12), async {
            tokio::join!(
                request,
                relay_probe(&baseline_gateway, &gateway, &origin),
                serve_probe(&origin, &acceptor, body, &probe_done)
            )
        })
        .await
        .expect("proxy comparison timed out");
        let output = output.unwrap();
        assert_eq!(output.status.code(), Some(exit), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(report["baseline"]["status"].is_null(), "{report}");
        assert!(report["baseline"]["error"].is_string(), "{report}");
        assert_eq!(
            report["baseline"]["failed_phase"], "tls_handshake",
            "{report}"
        );
        assert_eq!(report["strategy"]["status"], status, "{report}");
        assert!(report["strategy"]["error"].is_null(), "{report}");
        assert!(report["strategy"].get("failed_phase").is_none(), "{report}");
        assert_eq!(
            report["strategy"]["body_bytes"].as_u64(),
            body.map(|bytes| bytes.len() as u64),
            "{report}",
        );
        if body.is_none() {
            assert!(report["strategy"].get("body_bytes").is_none(), "{report}");
        }
        // The local TCP counters include the SOCKS handshake and encrypted TLS records.
        let handshake_sent = (10 + PROTECTED.len()) as u64;
        for (route, minimum_tcp_received) in [("baseline", 12), ("strategy", 13)] {
            let traffic = &report[route]["socks_traffic"];
            assert!(
                traffic["tcp_sent_bytes"].as_u64().unwrap() > handshake_sent,
                "{report}"
            );
            assert!(
                traffic["tcp_received_bytes"].as_u64().unwrap() >= minimum_tcp_received,
                "{report}"
            );
            assert_eq!(traffic["udp_sent_bytes"], 0, "{report}");
            assert_eq!(traffic["udp_received_bytes"], 0, "{report}");
        }
    }
}

fn check_invalid_pipeline(path: &std::path::Path, config: &Value) {
    let mut delayed = config.clone();
    delayed[1]["rules"][0]["client_chain"] =
        json!({"protocol": {"type": "direct"}, "tcp_settings": {"no_delay": false}});
    check_invalid_config(path, &delayed, "requires TCP_NODELAY");

    let mut invalid = config.clone();
    invalid[0]["global_settings"]["anti_dpi_profiles"]["video"]["prepare"] =
        json!({"strategy": "quic_initial_repeat"});
    check_invalid_config(path, &invalid, "unknown variant");

    for offsets in [
        json!([]),
        json!([2, 2]),
        json!([16_384]),
        json!([1, 2, 3, 4, 5, 6, 7, 8, 9]),
    ] {
        let mut invalid = config.clone();
        invalid[0]["global_settings"]["anti_dpi_profiles"]["video"]["prepare"]["record_split_offsets"] =
            offsets;
        check_invalid_config(path, &invalid, "strictly increasing record_split_offsets");
    }
    let mut invalid = config.clone();
    invalid[0]["global_settings"]["anti_dpi_profiles"]["video"]["prepare"] = json!({
        "strategy": "tls_record_split",
        "record_split_offsets": [1, 2, 3, 4, 5, 6, 7, 8],
        "sni_split": "middle",
    });
    check_invalid_config(path, &invalid, "at most 8 boundaries including sni_split");
}

#[test]
fn anti_dpi_check_rejects_unknown_profile_and_unsupported_chain() {
    let addr = "127.0.0.1:1080".parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let config = initial_config(addr, addr);
    for (field, value, message) in [
        ("anti_dpi", json!("missing"), "unknown anti_dpi profile"),
        ("action", json!("block"), "anti_dpi requires an allow rule"),
        (
            "client_chain",
            json!({"address": "127.0.0.1:1081", "protocol": {"type": "socks"}}),
            "anti_dpi requires one Direct hop",
        ),
    ] {
        let mut invalid = config.clone();
        invalid[1]["rules"][0][field] = value;
        std::fs::write(&path, invalid.to_string()).unwrap();
        let check = std::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .arg("check")
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&check.stderr);
        let stdout = String::from_utf8_lossy(&check.stdout);
        assert!(!check.status.success(), "{field} passed check");
        assert!(
            stderr.contains(message) || stdout.contains(message),
            "{field}: {stderr}\n{stdout}"
        );
    }
}

#[tokio::test]
async fn anti_dpi_tcp_write_split_preserves_https_over_socks() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let mut config = initial_config(proxy_addr, gateway.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = json!({
        "strategy": "tcp_write_split",
        "first_write_bytes": 7,
        "additional_write_boundaries": [16, 32],
    });
    check_invalid_write_split(&path, &config);
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    let (connector, acceptor, _) = tls_pair();
    let ((), first_record, ()) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            request_https(proxy_addr, PROTECTED, &connector),
            relay_tls_record(&gateway, origin.local_addr().unwrap(), false),
            serve_https(&origin, &acceptor),
        )
    })
    .await
    .expect("HTTPS timed out through the TCP write profile");
    assert!(
        first_record > 4,
        "TCP write split must preserve TLS framing"
    );
}

#[tokio::test]
async fn anti_dpi_tcp_write_split_delays_remaining_bytes_over_socks() {
    check_paced_tcp_writes(
        json!({
            "strategy": "tcp_write_split",
            "first_write_bytes": 7,
            "inter_write_delay_ms": 100,
        }),
        &[7],
    )
    .await;
}

#[tokio::test]
async fn anti_dpi_tcp_write_split_applies_a_delay_sequence_over_socks() {
    check_paced_tcp_writes(
        json!({
            "strategy": "tcp_write_split",
            "first_write_bytes": 7,
            "additional_write_boundaries": [16, 24],
            "inter_write_delays_ms": [100, 0, 75],
        }),
        &[7, 24],
    )
    .await;
}

async fn check_paced_tcp_writes(profile: Value, delayed_boundaries: &[usize]) {
    const REQUEST: &[u8] = b"GET /delay HTTP/1.1\r\nHost: local.test\r\n\r\n";

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let mut config = initial_config(proxy_addr, origin.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = profile;
    config[1]["sniff"] = json!(false);
    config[1]["rules"][0]["conditions"] =
        json!({"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]});

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    check_tcp_exchange(proxy_addr, &origin, ORDINARY, REQUEST, REQUEST).await;
    tokio::time::timeout(Duration::from_secs(8), async {
        let (mut client, accepted) =
            tokio::join!(socks_connection(proxy_addr, PROTECTED), origin.accept());
        let (mut server, _) = accepted.unwrap();
        let receive = async {
            let mut request = [0; REQUEST.len()];
            let mut previous = 0;
            for &boundary in delayed_boundaries {
                server
                    .read_exact(&mut request[previous..boundary])
                    .await
                    .unwrap();
                assert_eq!(&request[..boundary], &REQUEST[..boundary]);
                assert!(
                    tokio::time::timeout(
                        Duration::from_millis(25),
                        server.read(&mut request[boundary..=boundary])
                    )
                    .await
                    .is_err(),
                    "origin received bytes beyond the paused boundary {boundary}"
                );
                previous = boundary;
            }
            server.read_exact(&mut request[previous..]).await.unwrap();
            assert_eq!(request.as_slice(), REQUEST);
            server.write_all(RESPONSE).await.unwrap();
        };
        let send = async {
            client.write_all(REQUEST).await.unwrap();
            let mut response = vec![0; RESPONSE.len()];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(response, RESPONSE);
        };
        tokio::join!(biased; receive, send);
    })
    .await
    .expect("HTTP exchange through the delayed TCP write profile timed out");
}

fn check_invalid_write_split(path: &std::path::Path, config: &Value) {
    let mut delayed = config.clone();
    delayed[1]["rules"][0]["client_chain"] =
        json!({"protocol": {"type": "direct"}, "tcp_settings": {"no_delay": false}});
    check_invalid_config(path, &delayed, "requires TCP_NODELAY");

    let mut unused = config.clone();
    unused[1]["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("anti_dpi");
    let profiles = &mut unused[0]["global_settings"]["anti_dpi_profiles"];
    profiles["video"]["first_write_bytes"] = json!(0);
    check_invalid_config(path, &unused, "nonzero");

    let expected = "at most 8 strictly increasing write boundaries";
    for offsets in [
        json!([7, 8]),
        json!([10, 9]),
        json!([8, 9, 10, 11, 12, 13, 14, 15]),
    ] {
        let mut invalid = unused.clone();
        let profile = &mut invalid[0]["global_settings"]["anti_dpi_profiles"]["video"];
        profile["first_write_bytes"] = json!(7);
        profile["additional_write_boundaries"] = offsets;
        check_invalid_config(path, &invalid, expected);
    }
}

fn check_invalid_config(path: &std::path::Path, config: &Value, expected: &str) {
    std::fs::write(path, config.to_string()).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("check")
        .arg(path)
        .output()
        .unwrap();
    assert!(!output.status.success(), "{expected}: {output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(expected), "{stderr}");
}

async fn quinn_initial() -> Vec<u8> {
    quinn_initials(rustls::NamedGroup::X25519, 1)
        .await
        .pop()
        .unwrap()
}

async fn quinn_initials(group: rustls::NamedGroup, packet_count: usize) -> Vec<Vec<u8>> {
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|supported| supported.name() == group);
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let _connecting = client
        .connect(sink.local_addr().unwrap(), "quic.test")
        .unwrap();
    let mut packets = Vec::with_capacity(packet_count);
    for _ in 0..packet_count {
        let mut packet = vec![0; 2048];
        let size = tokio::time::timeout(Duration::from_secs(4), sink.recv(&mut packet))
            .await
            .expect("Quinn did not send an Initial packet")
            .unwrap();
        packet.truncate(size);
        packets.push(packet);
    }
    client.close(0u32.into(), b"");
    packets
}

#[tokio::test]
async fn anti_dpi_quic_initial_routes_an_ip_target_by_visible_hostname() {
    use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
    use blazecore_test_support::test_servers::start_udp_echo_server_with_suffix;

    let named = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/named")
        .await
        .unwrap();
    let fallback = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/fallback")
        .await
        .unwrap();
    let with_sniff = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let without_sniff = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sniff_addr = with_sniff.local_addr().unwrap();
    let plain_addr = without_sniff.local_addr().unwrap();
    let rules = json!([
        {
            "conditions": {"all": [{"protocol": "quic"}, {"domain": ["quic.test"]}]},
            "override_address": named.local_addr(),
        },
        {
            "conditions": {"network": "udp"},
            "override_address": fallback.local_addr(),
        }
    ]);
    let config = json!([
        {"address": sniff_addr, "protocol": {"type": "socks"}, "sniff": true, "rules": rules},
        {"address": plain_addr, "protocol": {"type": "socks"}, "sniff": false, "rules": rules},
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop((with_sniff, without_sniff));
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    let packet = quinn_initial().await;
    let mut broken = packet.clone();
    *broken.last_mut().unwrap() ^= 1;
    let ip = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    let explicit = SocksDestination::Hostname("requested.test".into(), 443);
    for (addr, target, bytes, suffix) in [
        (sniff_addr, ip.clone(), &packet, &b"/named"[..]),
        (plain_addr, ip.clone(), &packet, &b"/fallback"[..]),
        (sniff_addr, ip, &broken, &b"/fallback"[..]),
        (sniff_addr, explicit, &packet, &b"/fallback"[..]),
    ] {
        let udp = Socks5UdpAssociation::connect("127.0.0.1", addr.port())
            .await
            .unwrap();
        let reply = udp
            .send_to_with_timeout(target, bytes, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(reply, [bytes.as_slice(), suffix].concat());
    }
}

fn wireguard_initial() -> Vec<u8> {
    #[cfg(all(any(unix, windows), feature = "wireguard"))]
    {
        wireguard_repeat::tunnel(41, 42)
            .format_handshake_initiation(false)
            .unwrap()
            .into_bytes()
            .as_ref()
            .to_vec()
    }
    #[cfg(not(all(any(unix, windows), feature = "wireguard")))]
    {
        let mut packet = vec![0; 148];
        packet[0] = 1;
        packet
    }
}

#[tokio::test]
async fn anti_dpi_proxy_rules_route_quic_and_wireguard_datagrams_intact() {
    use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
    use blazecore_test_support::test_servers::start_udp_echo_server_with_suffix;

    let quic = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/quic")
        .await
        .unwrap();
    let wireguard = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/wireguard")
        .await
        .unwrap();
    let ordinary = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/other")
        .await
        .unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = json!([{
        "address": proxy_addr.to_string(),
        "protocol": {"type": "socks"},
        "rules": [
            {"conditions": {"protocol": "quic"}, "override_address": quic.local_addr().to_string()},
            {"conditions": {"protocol": "wireguard"}, "override_address": wireguard.local_addr().to_string()},
            {"conditions": {"network": "udp"}, "override_address": ordinary.local_addr().to_string()},
        ]
    }]);
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("config.yaml");
    std::fs::write(&config_path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&config_path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    let initial = quinn_initial().await;
    let mut v2_header = initial.clone();
    // Header-only fixture for the v2 packet type. The payload is opaque to the classifier.
    v2_header[0] = (v2_header[0] & 0x0f) | 0xd0;
    v2_header[1..5].copy_from_slice(&0x6b33_43cf_u32.to_be_bytes());
    let truncated = &initial[..initial.len().min(1199)];
    let wg = wireguard_initial();
    let mut changed_reserved = wg.clone();
    changed_reserved[1] = 1;
    let target = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    tokio::time::timeout(Duration::from_secs(12), async {
        for (packet, suffix) in [
            (&initial[..], &b"/quic"[..]),
            (&v2_header[..], &b"/quic"[..]),
            (truncated, &b"/other"[..]),
            (&wg[..], &b"/wireguard"[..]),
            (&wg[..wg.len() - 1], &b"/other"[..]),
            (&changed_reserved[..], &b"/other"[..]),
            (&b"ordinary UDP"[..], &b"/other"[..]),
        ] {
            let udp = Socks5UdpAssociation::connect("127.0.0.1", proxy_addr.port())
                .await
                .unwrap();
            let reply = udp
                .send_to_with_timeout(target.clone(), packet, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(reply, [packet, suffix].concat());
        }
    })
    .await
    .expect("SOCKS classification test timed out");
}
