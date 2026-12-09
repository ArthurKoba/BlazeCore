use std::{net::SocketAddr, time::Duration};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::Method;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_util::task::AbortOnDropHandle;

use super::discord::{voice_ip_discovery_request, voice_ip_discovery_response};
use super::{
    ORDINARY, PROTECTED, Process, RESPONSE, check_tcp_exchange, quinn_initial, relay_tls_record,
    replace_config, request_https, serve_https, socks_connection, tls_pair_with_options,
    tls_pair_with_version,
};

pub(super) const SECRET: &str = "anti-dpi-notes-test";
const TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: \tprotected.test \t\r\n\r\n";
const PREPARED: &[u8] = b"GET / HTTP/1.1\r\nHost:protected.test\r\n\r\n";

fn config(
    proxy: SocketAddr,
    controller: SocketAddr,
    http_origin: SocketAddr,
    udp_origin: SocketAddr,
    enabled: bool,
) -> Value {
    let mut api = json!({"clash_api_address": controller, "secret": SECRET});
    if enabled {
        api["connection_notes"] = json!(true);
    }
    let [global, listener] = profile_routes(proxy, http_origin, udp_origin);
    json!([global, api, listener])
}

fn profile_routes(
    proxy: SocketAddr,
    http_origin: SocketAddr,
    udp_origin: SocketAddr,
) -> [Value; 2] {
    [
        json!({"global_settings": {"anti_dpi_profiles": {
            "http": {
                "strategy": "tcp_pipeline",
                "prepare": {"strategy": "http_host_case", "trim_host_ows": true},
                "tcp_write_split": {"first_write_bytes": 5},
            },
            "quic": {"strategy": "quic_initial_repeat"},
        }}}),
        json!({
            "address": proxy,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                {"conditions": {"network": "tcp"}, "anti_dpi": "http", "override_address": http_origin},
                {"conditions": {"network": "udp"}, "anti_dpi": "quic", "override_address": udp_origin},
            ],
        }),
    ]
}

async fn keep_tcp_exchange_live(proxy: SocketAddr, origin: &TcpListener) -> (TcpStream, TcpStream) {
    timeout(TIMEOUT, async {
        let client = async {
            let mut stream = socks_connection(proxy, PROTECTED).await;
            stream.write_all(REQUEST).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'!');
            stream
        };
        let server = async {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut data = vec![0; PREPARED.len()];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(data, PREPARED);
            stream.write_all(b"!").await.unwrap();
            stream
        };
        tokio::join!(client, server)
    })
    .await
    .expect("HTTP exchange through the TCP pipeline timed out")
}

async fn keep_udp_exchange_live(
    proxy: SocketAddr,
    origin: &UdpSocket,
    repeats_initial: bool,
) -> (Socks5UdpAssociation, SocketAddr) {
    let association = timeout(
        TIMEOUT,
        Socks5UdpAssociation::connect("127.0.0.1", proxy.port()),
    )
    .await
    .expect("SOCKS UDP association setup timed out")
    .unwrap();
    let packet = quinn_initial().await;
    let send = association.send_to_with_timeout(
        SocksDestination::Ip(origin.local_addr().unwrap()),
        &packet,
        TIMEOUT,
    );
    let receive = async {
        let mut data = vec![0; packet.len() + 1];
        let (first_len, peer) = origin.recv_from(&mut data).await.unwrap();
        assert_eq!(&data[..first_len], packet);
        if repeats_initial {
            let (second_len, repeat_peer) = origin.recv_from(&mut data).await.unwrap();
            assert_eq!(&data[..second_len], packet);
            assert_eq!(repeat_peer, peer);
        }
        origin.send_to(b"accepted", peer).await.unwrap();
        if !repeats_initial {
            assert!(
                timeout(Duration::from_millis(200), origin.recv_from(&mut data))
                    .await
                    .is_err(),
                "the replacement UDP profile still repeated a QUIC Initial"
            );
        }
        peer
    };
    let (reply, peer) = timeout(TIMEOUT, async { tokio::join!(send, receive) })
        .await
        .expect("the expected QUIC Initial exchange did not complete");
    assert_eq!(reply.unwrap(), b"accepted");
    (association, peer)
}

async fn controller_request(
    controller: SocketAddr,
    method: Method,
    path: &str,
    authenticated: bool,
) -> (hyper::StatusCode, Bytes) {
    timeout(TIMEOUT, async {
        let stream = TcpStream::connect(controller).await.unwrap();
        let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "localhost");
        if authenticated {
            request = request.header("Authorization", format!("Bearer {SECRET}"));
        }
        let request = request.body(Empty::<Bytes>::new()).unwrap();
        let response = client.send_request(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, bytes)
    })
    .await
    .expect("the local connection controller did not respond")
}

pub(super) async fn connections_snapshot(controller: SocketAddr) -> Value {
    let (status, bytes) = controller_request(controller, Method::GET, "/connections", true).await;
    assert_eq!(status, hyper::StatusCode::OK);
    serde_json::from_slice(&bytes).unwrap()
}

pub(super) async fn connections_snapshot_after_close(controller: SocketAddr) -> Value {
    wait_for_connections_snapshot(controller, |snapshot| {
        snapshot["connections"].as_array().unwrap().is_empty()
    })
    .await
    .expect("the connection rows were not removed after close")
}

async fn wait_for_connections_snapshot(
    controller: SocketAddr,
    ready: impl Fn(&Value) -> bool,
) -> Result<Value, tokio::time::error::Elapsed> {
    timeout(TIMEOUT, async {
        loop {
            let snapshot = connections_snapshot(controller).await;
            if ready(&snapshot) {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
}

pub(super) async fn anti_dpi_rejection_totals(controller: SocketAddr) -> Option<Value> {
    connections_snapshot(controller)
        .await
        .as_object_mut()
        .unwrap()
        .remove("blazecoreAntiDpiRejects")
}

async fn connections(controller: SocketAddr) -> Vec<Value> {
    let mut snapshot = connections_snapshot(controller).await;
    serde_json::from_value(snapshot["connections"].take()).unwrap()
}

fn check_notes(connections: &[Value], network: &str, enabled: bool, expected: &[&str]) {
    let mut matching = connections
        .iter()
        .filter(|connection| connection["metadata"]["network"] == network);
    let flow = matching.next().expect("expected a live proxied flow");
    assert!(matching.next().is_none(), "unexpected extra {network} flow");
    if !enabled {
        assert!(flow.get("notes").is_none(), "notes were exposed by default");
        return;
    }
    let events: Vec<_> = flow["notes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|note| {
            let text = note["text"].as_str().unwrap();
            if text.starts_with("anti_dpi ") {
                assert_eq!(note["phase"], "setup");
                assert!(note["elapsedUs"].is_u64());
                Some(text)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(events, expected, "unexpected {network} Anti-DPI notes");
}

#[tokio::test]
async fn anti_dpi_connection_notes_are_opt_in_and_describe_execution() {
    for enabled in [false, true] {
        let http_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = proxy_reservation.local_addr().unwrap();
        let controller = controller_reservation.local_addr().unwrap();
        let config = config(
            proxy,
            controller,
            http_origin.local_addr().unwrap(),
            udp_origin.local_addr().unwrap(),
            enabled,
        );
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        std::fs::write(&path, config.to_string()).unwrap();
        drop((proxy_reservation, controller_reservation));
        let mut process = Process::start(&path, &["--no-reload"]);
        process.wait_for("Servers ready").await;

        let _tcp = keep_tcp_exchange_live(proxy, &http_origin).await;
        let _udp = keep_udp_exchange_live(proxy, &udp_origin, true).await;
        let snapshot = connections(controller).await;
        check_notes(
            &snapshot,
            "tcp",
            enabled,
            &[
                "anti_dpi strategy=tcp_pipeline event=selected",
                "anti_dpi strategy=tcp_pipeline event=prepared write_boundaries=1",
                "anti_dpi strategy=tcp_pipeline event=write_boundary reached=1",
            ],
        );
        check_notes(
            &snapshot,
            "udp",
            enabled,
            &[
                "anti_dpi strategy=quic_initial_repeat event=selected",
                "anti_dpi strategy=quic_initial_repeat event=repeat_sent",
            ],
        );
    }
}

async fn keep_discovery_exchange_live(
    proxy: SocketAddr,
    origin: &UdpSocket,
    datagrams: usize,
) -> Socks5UdpAssociation {
    timeout(TIMEOUT, async {
        let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
            .await
            .unwrap();
        let request = voice_ip_discovery_request();
        let send = association.send_to_with_timeout(
            SocksDestination::Ip(origin.local_addr().unwrap()),
            &request,
            TIMEOUT,
        );
        let receive = async {
            let mut buffer = [0; 128];
            let mut peer = None;
            for _ in 0..datagrams {
                let (length, source) = origin.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..length], request.as_slice());
                assert_eq!(*peer.get_or_insert(source), source);
            }
            let peer = peer.unwrap();
            let response = voice_ip_discovery_response(&request, peer);
            origin.send_to(&response, peer).await.unwrap();
            assert!(
                timeout(Duration::from_millis(150), origin.recv_from(&mut buffer))
                    .await
                    .is_err(),
                "the voice origin received an unexpected additional datagram"
            );
            response
        };
        let (reply, expected) = tokio::join!(send, receive);
        assert_eq!(reply.unwrap(), expected);
        association
    })
    .await
    .expect("the expected Discovery exchange did not complete")
}

#[tokio::test]
async fn anti_dpi_connections_report_udp_repeats_before_and_after_flow_close() {
    const FIELD: &str = "blazecoreUdpRepeats";
    let profiled_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ordinary_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let profiled_port = profiled_origin.local_addr().unwrap().port();
    let ordinary_port = ordinary_origin.local_addr().unwrap().port();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "discovery": {"strategy": "discord_discovery_repeat", "repeat_copies": 2},
        }}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "udp"}, {"destination_port": [profiled_port]}]},
                 "client_chain": "direct", "anti_dpi": "discovery"},
                {"conditions": {"all": [{"network": "udp"}, {"destination_port": [ordinary_port]}]},
                 "client_chain": "direct"},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let ordinary = keep_discovery_exchange_live(proxy, &ordinary_origin, 1).await;
    assert!(connections_snapshot(controller).await.get(FIELD).is_none());
    let profiled = keep_discovery_exchange_live(proxy, &profiled_origin, 3).await;
    let live = connections_snapshot(controller).await;
    let repeats = json!({"datagrams": 2, "payloadBytes": 148});
    assert_eq!(live[FIELD], repeats);
    assert_eq!(live["uploadTotal"], 296);
    assert_eq!(live["downloadTotal"], 148);
    let flows = live["connections"].as_array().unwrap();
    assert_eq!(flows.len(), 2);
    for (port, upload, expected) in [
        (ordinary_port, 74, None),
        (profiled_port, 222, Some(&repeats)),
    ] {
        let port = port.to_string();
        let flow = flows
            .iter()
            .find(|flow| flow["metadata"]["destinationPort"] == port)
            .expect("expected a live Discovery flow");
        assert_eq!(flow["metadata"]["network"], "udp");
        assert_eq!(flow["upload"], upload);
        assert_eq!(flow["download"], 74);
        assert_eq!(flow.get(FIELD), expected);
        assert!(flow.get("notes").is_none());
    }

    drop((ordinary, profiled));
    let closed = connections_snapshot_after_close(controller).await;
    assert_eq!(closed[FIELD], repeats);
    assert_eq!(closed["uploadTotal"], live["uploadTotal"]);
    assert_eq!(closed["downloadTotal"], live["downloadTotal"]);
}

#[tokio::test]
async fn anti_dpi_tls_record_headers_are_excluded_from_logical_upload() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let destination = gateway.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "tls-split": {"strategy": "tls_record_split", "record_split_offsets": [4]},
        }}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                 "client_chain": "direct",
                 "anti_dpi": "tls-split", "override_address": destination},
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
                 "client_chain": "direct",
                 "override_address": destination},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let ordinary = measure_tls_upload(proxy, controller, &gateway, &origin, ORDINARY, false).await;
    let profiled = measure_tls_upload(proxy, controller, &gateway, &origin, PROTECTED, true).await;
    assert_eq!(ordinary + 5, profiled);
}

async fn measure_tls_upload(
    proxy: SocketAddr,
    controller: SocketAddr,
    gateway: &TcpListener,
    origin: &TcpListener,
    route: &'static str,
    split: bool,
) -> usize {
    let (connector, acceptor, _) = tls_pair_with_options(false, None);
    let (client, mut tap) = tokio::io::duplex(16 * 1024);
    let request = request_observed_https(client, route, &connector);
    let relay = async {
        let mut socks = socks_connection(proxy, route).await;
        let source_port = socks.local_addr().unwrap().port().to_string();
        let original = read_client_hello(&mut tap).await;
        assert_eq!(original.record_lengths, [original.payload.len()]);
        socks.write_all(&original.wire).await.unwrap();

        let (mut upstream, _) = gateway.accept().await.unwrap();
        let outgoing = read_client_hello(&mut upstream).await;
        assert_eq!(outgoing.payload, original.payload);
        if split {
            assert_eq!(outgoing.record_lengths, [4, original.payload.len() - 4]);
            assert_eq!(outgoing.wire.len(), original.wire.len() + 5);
        } else {
            assert_eq!(outgoing.wire, original.wire);
        }
        assert_live_tls_upload(controller, &source_port, original.wire.len() as u64).await;

        finish_observed_tls_exchange(
            &mut tap,
            &mut socks,
            &mut upstream,
            origin.local_addr().unwrap(),
            &outgoing.wire,
        )
        .await;
        outgoing.wire.len()
    };
    let ((), wire_bytes, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(request, relay, serve_https(origin, &acceptor))
    })
    .await
    .expect("the live TLS upload observation or HTTPS exchange did not complete");
    wire_bytes
}

async fn request_observed_https(
    stream: DuplexStream,
    name: &'static str,
    connector: &TlsConnector,
) {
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

async fn finish_observed_tls_exchange(
    tap: &mut DuplexStream,
    socks: &mut TcpStream,
    upstream: &mut TcpStream,
    origin: SocketAddr,
    outgoing: &[u8],
) {
    let mut server = TcpStream::connect(origin).await.unwrap();
    server.write_all(outgoing).await.unwrap();
    tokio::try_join!(
        tokio::io::copy_bidirectional(tap, socks),
        tokio::io::copy_bidirectional(upstream, &mut server),
    )
    .unwrap();
}

async fn assert_live_tls_upload(controller: SocketAddr, source_port: &str, expected: u64) {
    loop {
        let rows = connections(controller).await;
        if let Some(upload) = rows.iter().find_map(|row| {
            (row["metadata"]["sourcePort"] == source_port)
                .then(|| row["upload"].as_u64().unwrap())
                .filter(|&bytes| bytes >= expected)
        }) {
            assert_eq!(upload, expected, "logical TCP upload before ServerHello");
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[derive(Default)]
struct ClientHelloRecords {
    wire: Vec<u8>,
    payload: Vec<u8>,
    record_lengths: Vec<usize>,
}

async fn read_client_hello(io: &mut (impl tokio::io::AsyncRead + Unpin)) -> ClientHelloRecords {
    let mut hello = ClientHelloRecords::default();
    loop {
        let mut header = [0; 5];
        io.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..2], &[22, 3]);
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let start = hello.payload.len();
        assert!(len != 0 && start + len <= 64 * 1024);
        hello.payload.resize(start + len, 0);
        io.read_exact(&mut hello.payload[start..]).await.unwrap();
        hello.wire.extend_from_slice(&header);
        hello.wire.extend_from_slice(&hello.payload[start..]);
        hello.record_lengths.push(len);
        if let Some(&[kind, hi, mid, lo]) = hello.payload.first_chunk::<4>() {
            assert_eq!(kind, 1);
            let expected = 4 + u32::from_be_bytes([0, hi, mid, lo]) as usize;
            assert!(hello.payload.len() <= expected);
            if hello.payload.len() == expected {
                return hello;
            }
        }
    }
}

#[derive(Clone, Copy)]
struct ClientHelloInput {
    version: &'static rustls::SupportedProtocolVersion,
    fragment_size: usize,
    enable_sni: bool,
}

async fn check_coalesced_https(
    proxy: SocketAddr,
    gateway: &TcpListener,
    origin: &TcpListener,
    route: &str,
    input: ClientHelloInput,
    coalesce: bool,
) {
    let (connector, acceptor, _) =
        tls_pair_with_version(input.enable_sni, Some(input.fragment_size), input.version);
    let (client, mut tap) = tokio::io::duplex(16 * 1024);
    let request = request_observed_https(client, PROTECTED, &connector);
    let relay = async {
        let mut socks = socks_connection(proxy, route).await;
        let original = read_client_hello(&mut tap).await;
        assert!(
            (2..=3).contains(&original.record_lengths.len()),
            "expected genuinely fragmented ClientHello records: {:?}",
            original.record_lengths,
        );
        assert!(
            original.record_lengths.iter().copied().eq(original
                .payload
                .chunks(input.fragment_size)
                .map(<[u8]>::len)),
            "Rustls did not produce the configured original record sizes",
        );
        socks.write_all(&original.wire).await.unwrap();

        let (mut upstream, _) = gateway.accept().await.unwrap();
        let outgoing = read_client_hello(&mut upstream).await;
        assert!(
            outgoing.payload == original.payload,
            "the ClientHello handshake bytes changed"
        );
        if coalesce {
            assert_eq!(outgoing.record_lengths, [original.payload.len()]);
            assert_eq!(outgoing.wire[..3], original.wire[..3]);
            assert_eq!(outgoing.wire.len(), original.payload.len() + 5);
        } else {
            assert!(
                outgoing.wire == original.wire,
                "ordinary Direct altered TLS records"
            );
        }
        finish_observed_tls_exchange(
            &mut tap,
            &mut socks,
            &mut upstream,
            origin.local_addr().unwrap(),
            &outgoing.wire,
        )
        .await;
    };
    timeout(Duration::from_secs(8), async {
        tokio::join!(request, relay, serve_https(origin, &acceptor));
    })
    .await
    .expect("trusted HTTPS did not complete through the observed ClientHello");
}

#[tokio::test]
async fn anti_dpi_coalesces_fragmented_tls_client_hello_and_preserves_trusted_https() {
    const PIPELINE: &str = "pipeline.test";
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let destination = gateway.local_addr().unwrap();
    let tcp_route = |name: &str| json!({"all": [{"network": "tcp"}, {"domain": [name]}]});
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "coalesce": {"strategy": "tls_client_hello_coalesce"},
            "coalescing-pipeline": {
                "strategy": "tcp_pipeline",
                "prepare": {"strategy": "tls_client_hello_coalesce"},
                "tcp_client_hello_chunk": {"chunk_bytes": 64},
            },
        }}},
        {"client_group": "coalesced-direct", "client_chain": "direct", "anti_dpi": "coalesce"},
        {"client_group": "pipeline-direct", "client_chain": "direct", "anti_dpi": "coalescing-pipeline"},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": tcp_route(ORDINARY), "client_chain": "direct", "override_address": destination},
                {"conditions": tcp_route(PROTECTED), "client_chain": "coalesced-direct", "override_address": destination},
                {"conditions": tcp_route(PIPELINE), "client_chain": "pipeline-direct", "override_address": destination},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(proxy_reservation);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let tls13 = ClientHelloInput {
        version: &rustls::version::TLS13,
        fragment_size: 768,
        enable_sni: true,
    };
    for (route, input, coalesce) in [
        (ORDINARY, tls13, false),
        (PROTECTED, tls13, true),
        (
            PIPELINE,
            ClientHelloInput {
                enable_sni: false,
                ..tls13
            },
            true,
        ),
        (
            PROTECTED,
            ClientHelloInput {
                version: &rustls::version::TLS12,
                fragment_size: 96,
                ..tls13
            },
            true,
        ),
    ] {
        check_coalesced_https(proxy, &gateway, &origin, route, input, coalesce).await;
    }
}

#[tokio::test]
async fn anti_dpi_short_tcp_half_close_reports_unreached_write_boundary() {
    const SHORT: &[u8] = b"short";
    const REPLY: &[u8] = b"reply after upload EOF";
    const SKIPPED: &str = "anti_dpi strategy=tcp_write_split event=write_skipped reason=stream_ended remaining_boundaries=1";

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "split": {"strategy": "tcp_write_split", "first_write_bytes": 32}
        }}},
        {"clash_api_address": controller, "secret": SECRET, "connection_notes": true},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [{
            "conditions": {"domain": [PROTECTED]},
            "anti_dpi": "split",
            "override_address": origin.local_addr().unwrap()
        }]},
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    timeout(TIMEOUT, async {
        let mut client = socks_connection(proxy, PROTECTED).await;
        let (mut upstream, _) = origin.accept().await.unwrap();
        client.write_all(SHORT).await.unwrap();
        client.shutdown().await.unwrap();
        let mut upload = Vec::new();
        upstream.read_to_end(&mut upload).await.unwrap();
        assert_eq!(upload, SHORT);

        // The origin keeps its write half open while the controller observes
        // shutdown of the other direction, before the final flow is removed.
        let snapshot = loop {
            let snapshot = connections(controller).await;
            if snapshot.iter().any(|flow| {
                flow["notes"]
                    .as_array()
                    .is_some_and(|notes| notes.iter().any(|note| note["text"] == SKIPPED))
            }) {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        check_notes(
            &snapshot,
            "tcp",
            true,
            &[
                "anti_dpi strategy=tcp_write_split event=selected",
                "anti_dpi strategy=tcp_write_split event=prepared write_boundaries=1",
                SKIPPED,
            ],
        );

        upstream.write_all(REPLY).await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut download = Vec::new();
        client.read_to_end(&mut download).await.unwrap();
        assert_eq!(download, REPLY);
    })
    .await
    .expect("short TCP upload did not report the skipped boundary and complete the reverse path");
}

#[tokio::test]
async fn anti_dpi_connections_report_tcp_write_boundaries_before_and_after_flow_close() {
    const FIELD: &str = "blazecoreTcpWriteBoundaries";
    const SHORT: &[u8] = b"short";
    const REPLY: &[u8] = b"reply after upload EOF";
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "split": {"strategy": "tcp_write_split", "first_write_bytes": 3,
                      "additional_write_boundaries": [32]}
        }}},
        {"clash_api_address": controller, "secret": SECRET},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [{
            "conditions": {"domain": [PROTECTED]},
            "anti_dpi": "split",
            "override_address": origin.local_addr().unwrap()
        }]},
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let assert_live = |snapshot: &Value, expected: Option<&Value>| {
        let [flow] = snapshot["connections"].as_array().unwrap().as_slice() else {
            panic!("expected one live stream: {snapshot}");
        };
        assert_eq!(flow["metadata"]["network"], "tcp");
        assert!(flow.get("notes").is_none());
        assert_eq!(snapshot.get(FIELD), expected);
        assert_eq!(flow.get(FIELD), expected);
    };
    let finished = json!({"reached": 1, "skipped": 1});
    timeout(TIMEOUT, async {
        let mut client = socks_connection(proxy, PROTECTED).await;
        let (mut upstream, _) = origin.accept().await.unwrap();
        assert_live(&connections_snapshot(controller).await, None);

        client.write_all(SHORT).await.unwrap();
        let mut upload = [0; SHORT.len()];
        upstream.read_exact(&mut upload).await.unwrap();
        assert_eq!(upload.as_slice(), SHORT);
        assert_live(
            &connections_snapshot(controller).await,
            Some(&json!({"reached": 1, "skipped": 0})),
        );

        client.shutdown().await.unwrap();
        assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
        let live = wait_for_connections_snapshot(controller, |snapshot| {
            snapshot[FIELD]["skipped"].as_u64().unwrap_or_default() > 0
        })
        .await
        .expect("the live stream did not report the skipped write boundary");
        assert_live(&live, Some(&finished));

        upstream.write_all(REPLY).await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut download = Vec::new();
        client.read_to_end(&mut download).await.unwrap();
        assert_eq!(download, REPLY);
    })
    .await
    .expect("TCP half-close did not preserve the reverse response");

    let closed = connections_snapshot_after_close(controller).await;
    assert_eq!(closed[FIELD], finished);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn anti_dpi_sigterm_closes_active_profiled_tcp_and_udp() {
    assert_profiled_shutdown(|process| process.signal(libc::SIGTERM)).await;
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires a Windows console session and private process job"]
async fn anti_dpi_ctrl_c_closes_active_profiled_tcp_and_udp() {
    super::windows_console::run_worker().await;
}

#[cfg(any(target_os = "linux", windows))]
pub(super) async fn assert_profiled_shutdown(signal: impl FnOnce(&mut Process)) {
    use std::{io::ErrorKind, net::Ipv4Addr};
    #[cfg(target_os = "linux")]
    use tokio::net::TcpSocket;

    async fn assert_eof(stream: &mut TcpStream, connection: &str) {
        let length = stream.read(&mut [0]).await.unwrap();
        assert_eq!(length, 0, "{connection} remained open");
    }

    let http_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let [mut global, listener] = profile_routes(
        proxy,
        http_origin.local_addr().unwrap(),
        udp_origin.local_addr().unwrap(),
    );
    global["global_settings"]["reload_grace_secs"] = json!(60);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &json!([global, listener]));
    drop(reservation);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let ((mut client, mut upstream), (mut udp, peer)) = tokio::join!(
        keep_tcp_exchange_live(proxy, &http_origin),
        keep_udp_exchange_live(proxy, &udp_origin, true),
    );
    let relay = udp.relay_addr();
    // The local origin sees the loopback address of the wildcard-bound egress socket.
    let outbound = SocketAddr::from((Ipv4Addr::UNSPECIFIED, peer.port()));
    for address in [relay, outbound] {
        let error = UdpSocket::bind(address)
            .await
            .expect_err("UDP socket is open");
        assert_eq!(error.kind(), ErrorKind::AddrInUse, "{address}");
    }
    #[cfg(target_os = "linux")]
    let bind_listener = || {
        let socket = TcpSocket::new_v4()?;
        // Use the server's ordinary rebinding semantics even with established
        // connections still in TCP TIME_WAIT.
        socket.set_reuseaddr(true)?;
        socket.bind(proxy)?;
        socket.listen(1)
    };
    #[cfg(target_os = "linux")]
    assert_eq!(
        bind_listener().expect_err("SOCKS listener is open").kind(),
        ErrorKind::AddrInUse
    );

    signal(&mut process);
    assert_eq!(process.exit().await.code(), Some(0));
    timeout(TIMEOUT, async {
        tokio::join!(
            assert_eof(&mut client, "SOCKS TCP connection"),
            assert_eof(&mut upstream, "HTTP origin connection"),
            assert_eof(udp.control_mut(), "SOCKS UDP control connection"),
        );
    })
    .await
    .expect("profiled peers did not close after shutdown");

    let (_relay_socket, _outbound_socket) = tokio::join!(
        super::cancellation::bind_after_release(relay),
        super::cancellation::bind_after_release(outbound),
    );
    #[cfg(target_os = "linux")]
    let _listener = bind_listener().expect("SOCKS listening address was not released");
    #[cfg(windows)]
    {
        // Windows TIME_WAIT can prevent rebinding this TCP address after the
        // listener closes. Verify the stopped listener refuses a new connection.
        let error = timeout(TIMEOUT, TcpStream::connect(proxy))
            .await
            .expect("post-shutdown TCP connection did not return")
            .expect_err("SOCKS listener still accepts connections");
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
    }
}

pub(super) async fn rules_snapshot(controller: SocketAddr) -> Bytes {
    let (status, bytes) = controller_request(controller, Method::GET, "/rules", true).await;
    assert_eq!(status, hyper::StatusCode::OK);
    bytes
}

pub(super) fn configured_anti_dpi_plans(bytes: &[u8]) -> Vec<Option<Value>> {
    configured_rule_metadata(bytes, "anti_dpi")
}

fn configured_rule_metadata(bytes: &[u8], field: &str) -> Vec<Option<Value>> {
    let snapshot: Value = serde_json::from_slice(bytes).unwrap();
    snapshot["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| {
            let metadata = rule["blazecore"].as_object().unwrap();
            metadata.get(field).cloned()
        })
        .collect()
}

pub(super) fn configured_anti_dpi_plans_without_udp_repeats(bytes: &[u8]) -> Vec<Option<Value>> {
    let mut plans = configured_anti_dpi_plans(bytes);
    for plan in plans.iter_mut().flatten() {
        plan.as_object_mut().unwrap().remove("udp_repeats");
    }
    plans
}

#[tokio::test]
async fn anti_dpi_named_direct_selects_tcp_profiles_by_validated_protocol() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "tls-profile": {"strategy": "tls_record_split", "record_split_offsets": [4]},
            "http-profile": {
                "strategy": "http_host_case", "host_spelling": "hOsT", "trim_host_ows": true,
            },
        }}},
        {"client_group": "profiled-direct", "client_chain": "direct",
         "anti_dpi": {"tcp": {"tls": "tls-profile", "http": "http-profile"}}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                 "client_chain": "profiled-direct", "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
                 "client_chain": "direct", "anti_dpi": "http-profile",
                 "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        [
            Some(json!({"tcp_protocols": {"tls": "tls_record_split", "http": "http_host_case"}})),
            Some(json!({"tcp": "http_host_case"})),
            None,
        ]
    );

    let request = b"GET / HTTP/1.1\r\nHost:\t ordinary.test:8080 \t\r\n\r\n";
    let expected = b"GET / HTTP/1.1\r\nhOsT:ordinary.test:8080\r\n\r\n";
    check_tcp_exchange(proxy, &gateway, PROTECTED, request, expected).await;
    let opaque = b"\0opaque TCP\xff";
    check_tcp_exchange(proxy, &gateway, PROTECTED, opaque, opaque).await;

    let (connector, acceptor, _) = tls_pair_with_options(false, Some(48));
    let ((), first_record, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            request_https(proxy, PROTECTED, &connector),
            relay_tls_record(&gateway, tls_origin.local_addr().unwrap(), false),
            serve_https(&tls_origin, &acceptor),
        )
    })
    .await
    .expect("HTTPS without SNI did not complete through the named Direct outbound");
    assert_eq!(
        first_record, 4,
        "the validated TLS branch did not split the first record"
    );
}

async fn assert_tcp_closed_without_bytes(stream: &mut TcpStream, peer: &str) {
    match stream.read(&mut [0]).await {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        result => panic!("{peer} did not close without payload: {result:?}"),
    }
}

#[tokio::test]
async fn anti_dpi_tcp_protocol_reject_stops_unmatched_streams_without_falling_through() {
    const DEFAULT_PASS: &str = "default-pass.test";
    const EXPLICIT_REJECT: &str = "explicit-reject.test";
    const FALLBACK: &str = "fallback.test";
    const ROUTED_BY_PROTOCOL: &str = "route-by-protocol.test";
    const HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: protected.test\r\n\r\n";
    const OPAQUE: &[u8] = b"\0unmatched TCP\xff";

    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "tls-profile": {"strategy": "tls_record_split", "record_split_offsets": [4]},
            "http-profile": {"strategy": "http_host_case", "trim_host_ows": true},
        }}},
        {"client_group": "strict-direct", "client_chain": "direct",
         "anti_dpi": {"tcp": {"tls": "tls-profile", "unmatched": "reject"}}},
        {"client_group": "pass-direct", "client_chain": "direct",
         "anti_dpi": {"tcp": {"tls": "tls-profile"}}},
        {"client_group": "explicit-pass-direct", "client_chain": "direct",
         "anti_dpi": {"tcp": {"tls": "tls-profile", "http": {"action": "pass"}, "unmatched": "reject"}}},
        {"client_group": "explicit-reject-direct", "client_chain": "direct",
         "anti_dpi": {"tcp": {"tls": {"action": "reject"}, "http": "http-profile", "unmatched": "pass"}}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                 "client_chain": "strict-direct", "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"all": [{"domain": [ROUTED_BY_PROTOCOL]}, {"protocol": ["tls", "http"]}]},
                 "client_chain": "strict-direct", "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [DEFAULT_PASS]}]},
                 "client_chain": "pass-direct", "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
                 "client_chain": "explicit-pass-direct", "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [EXPLICIT_REJECT]}]},
                 "client_chain": "explicit-reject-direct", "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"any_destination": true}, "client_chain": "direct",
                 "override_address": fallback.local_addr().unwrap()},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        [
            Some(json!({"tcp_protocols": {"tls": "tls_record_split", "unmatched": "reject"}})),
            Some(json!({"tcp_protocols": {"tls": "tls_record_split", "unmatched": "reject"}})),
            Some(json!({"tcp_protocols": {"tls": "tls_record_split"}})),
            Some(json!({"tcp_protocols": {
                "tls": "tls_record_split", "http": {"action": "pass"}, "unmatched": "reject",
            }})),
            Some(json!({"tcp_protocols": {
                "tls": {"action": "reject"}, "http": "http_host_case",
            }})),
            None,
        ]
    );

    check_tcp_exchange(proxy, &gateway, ORDINARY, HTTP, HTTP).await;
    check_tcp_exchange(proxy, &gateway, EXPLICIT_REJECT, REQUEST, PREPARED).await;
    check_tcp_exchange(proxy, &gateway, EXPLICIT_REJECT, OPAQUE, OPAQUE).await;
    assert!(anti_dpi_rejection_totals(controller).await.is_none());
    for (index, (host, payload)) in [(PROTECTED, HTTP), (PROTECTED, OPAQUE), (ORDINARY, OPAQUE)]
        .into_iter()
        .enumerate()
    {
        timeout(TIMEOUT, async {
            let (mut client, accepted) =
                tokio::join!(socks_connection(proxy, host), gateway.accept());
            let (mut upstream, _) = accepted.unwrap();
            let send = async {
                client.write_all(payload).await.unwrap();
                assert_tcp_closed_without_bytes(&mut client, "SOCKS client").await;
            };
            tokio::join!(
                biased;
                assert_tcp_closed_without_bytes(&mut upstream, "selected origin"),
                send
            );
        })
        .await
        .expect("the strict TCP profile did not close the unmatched flow");
        assert_eq!(
            anti_dpi_rejection_totals(controller).await,
            Some(json!({
                "tcpFlows": index + 1, "udpDestinations": 0,
                "tcpReasons": {"explicitTls": 0, "explicitHttp": 0, "unmatched": index + 1},
            }))
        );
    }
    timeout(TIMEOUT, async {
        let mut client = socks_connection(proxy, ROUTED_BY_PROTOCOL).await;
        client.write_all(HTTP).await.unwrap();
        assert_tcp_closed_without_bytes(&mut client, "protocol-routed SOCKS client").await;
    })
    .await
    .expect("the strict TCP profile did not reject the protocol-routed flow");
    assert_eq!(
        anti_dpi_rejection_totals(controller).await,
        Some(json!({
            "tcpFlows": 4, "udpDestinations": 0,
            "tcpReasons": {"explicitTls": 0, "explicitHttp": 0, "unmatched": 4},
        }))
    );
    let quiet = Duration::from_millis(150);
    let (selected_accept, fallback_accept) = tokio::join!(
        timeout(quiet, gateway.accept()),
        timeout(quiet, fallback.accept()),
    );
    assert!(
        selected_accept.is_err(),
        "protocol-routed rejection dialed the selected origin"
    );
    assert!(
        fallback_accept.is_err(),
        "strict rejection used the later Direct rule"
    );
    check_tcp_exchange(proxy, &fallback, FALLBACK, OPAQUE, OPAQUE).await;
    for payload in [HTTP, OPAQUE] {
        check_tcp_exchange(proxy, &gateway, DEFAULT_PASS, payload, payload).await;
    }

    let (connector, acceptor, _) = tls_pair_with_options(false, Some(48));
    for host in [PROTECTED, ORDINARY] {
        let ((), first_record, ()) = timeout(Duration::from_secs(8), async {
            tokio::join!(
                request_https(proxy, host, &connector),
                relay_tls_record(&gateway, tls_origin.local_addr().unwrap(), false),
                serve_https(&tls_origin, &acceptor),
            )
        })
        .await
        .unwrap_or_else(|_| panic!("HTTPS without SNI did not complete through {host}"));
        assert_eq!(first_record, 4);
    }
    timeout(TIMEOUT, async {
        let (client, accepted) =
            tokio::join!(socks_connection(proxy, EXPLICIT_REJECT), gateway.accept());
        let (mut upstream, _) = accepted.unwrap();
        let (handshake, ()) = tokio::join!(
            connector.connect(PROTECTED.try_into().unwrap(), client),
            assert_tcp_closed_without_bytes(&mut upstream, "explicit TLS reject origin"),
        );
        assert!(
            handshake.is_err(),
            "explicit TLS reject allowed the handshake"
        );
    })
    .await
    .expect("explicit TLS reject did not finish");
    assert!(timeout(quiet, fallback.accept()).await.is_err());
    assert_eq!(
        anti_dpi_rejection_totals(controller).await,
        Some(json!({
            "tcpFlows": 5, "udpDestinations": 0,
            "tcpReasons": {"explicitTls": 1, "explicitHttp": 0, "unmatched": 4},
        }))
    );
}

#[tokio::test]
async fn anti_dpi_named_direct_bounds_tcp_inspection_and_preserves_allowed_payload() {
    const HEAD: &[u8] = b"POST / HTTP/1.1\r\nHost: protected.test\r\nContent-Length: 4\r\n\r\n";
    let payload = [HEAD, b"body"].concat();
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let direct = |group, max_bytes| {
        json!({
            "client_group": group, "client_chain": "direct", "tcp_inspection_max_bytes": max_bytes,
            "anti_dpi": {"tcp": {"tls": "tls-profile", "http": {"action": "pass"}, "unmatched": "reject"}},
        })
    };
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "tls-profile": {"strategy": "tls_record_split", "record_split_offsets": [4]},
        }}},
        direct("short-direct", HEAD.len() - 1),
        direct("exact-direct", HEAD.len()),
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                 "client_chain": "short-direct", "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
                 "client_chain": "exact-direct", "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"any_destination": true}, "client_chain": "direct",
                 "override_address": fallback.local_addr().unwrap()},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let plan = |max_bytes| {
        Some(json!({
            "tcp_protocols": {"tls": "tls_record_split", "http": {"action": "pass"}, "unmatched": "reject"},
            "tcp_inspection_max_bytes": max_bytes,
        }))
    };
    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        [plan(HEAD.len() - 1), plan(HEAD.len()), None]
    );

    check_tcp_exchange(proxy, &gateway, ORDINARY, &payload, &payload).await;
    assert!(anti_dpi_rejection_totals(controller).await.is_none());
    timeout(TIMEOUT, async {
        let (mut client, accepted) =
            tokio::join!(socks_connection(proxy, PROTECTED), gateway.accept());
        let (mut upstream, _) = accepted.unwrap();
        client.write_all(&payload).await.unwrap();
        tokio::join!(
            assert_tcp_closed_without_bytes(&mut upstream, "selected origin"),
            assert_tcp_closed_without_bytes(&mut client, "SOCKS client"),
        );
    })
    .await
    .expect("the strict policy did not close the flow when its HTTP head exceeded the byte limit");
    assert!(
        timeout(Duration::from_millis(150), fallback.accept())
            .await
            .is_err()
    );
    assert_eq!(
        anti_dpi_rejection_totals(controller).await,
        Some(json!({
            "tcpFlows": 1, "udpDestinations": 0,
            "tcpReasons": {"explicitTls": 0, "explicitHttp": 0, "unmatched": 1},
        }))
    );
}

#[tokio::test]
async fn anti_dpi_named_direct_can_reject_tcp_before_dialing() {
    const REFUSED: &str = "before-dial-refused.test";
    const UNKNOWN: &[u8] = b"\x00opaque prefix\xff";
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refused = tokio::net::TcpSocket::new_v4().unwrap();
    refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "http-profile": {"strategy": "http_host_case", "trim_host_ows": true},
        }}},
        {"client_group": "before-dial", "client_chain": "direct",
         "anti_dpi": {"tcp": {"http": "http-profile", "unmatched": "reject"}},
         "tcp_reject_before_dial": true, "tcp_inspection_timeout_ms": 300,
         "tcp_inspection_max_bytes": REQUEST.len()},
        {"clash_api_address": controller, "secret": SECRET},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"domain": [PROTECTED]}, "client_chain": "before-dial",
             "override_address": gateway.local_addr().unwrap()},
            {"conditions": {"domain": [REFUSED]}, "client_chain": "before-dial",
             "override_address": refused.local_addr().unwrap()},
            {"conditions": {"any_destination": true}, "client_chain": "direct",
             "override_address": fallback.local_addr().unwrap()},
        ]},
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let plan = Some(json!({
        "tcp_protocols": {"http": "http_host_case", "unmatched": "reject"},
        "tcp_reject_before_dial": true,
        "tcp_inspection_timeout_ms": 300,
        "tcp_inspection_max_bytes": REQUEST.len(),
    }));
    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        [plan.clone(), plan, None]
    );

    timeout(TIMEOUT, async {
        let mut rejected = socks_connection(proxy, PROTECTED).await;
        rejected.write_all(UNKNOWN).await.unwrap();
        assert_tcp_closed_without_bytes(&mut rejected, "rejected SOCKS client").await;
        assert!(
            timeout(Duration::from_millis(100), gateway.accept())
                .await
                .is_err(),
            "the rejected stream dialed the selected origin"
        );

        let mut allowed = socks_connection(proxy, PROTECTED).await;
        let (prefix, rest) = REQUEST.split_at(REQUEST.len() - 2);
        allowed.write_all(prefix).await.unwrap();
        assert!(
            timeout(Duration::from_millis(25), gateway.accept())
                .await
                .is_err(),
            "the origin was dialed before the HTTP head was complete"
        );
        allowed.write_all(rest).await.unwrap();
        let (mut upstream, _) = gateway.accept().await.unwrap();
        let mut request = vec![0; PREPARED.len()];
        upstream.read_exact(&mut request).await.unwrap();
        assert_eq!(request.as_slice(), PREPARED);
        upstream.write_all(b"ok").await.unwrap();
        let mut response = [0; 2];
        allowed.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ok");

        // Darwin times out on TCP ports bound by a socket that has not started listening.
        #[cfg(target_os = "macos")]
        drop(refused);
        let mut failed = socks_connection(proxy, REFUSED).await;
        failed.write_all(REQUEST).await.unwrap();
        assert_tcp_closed_without_bytes(&mut failed, "SOCKS client after dial failure").await;
        assert!(
            timeout(Duration::from_millis(100), fallback.accept())
                .await
                .is_err(),
            "a rejected or failed stream dialed the later rule"
        );
    })
    .await
    .expect("the before-dial SOCKS exchanges did not complete");
    assert_eq!(
        anti_dpi_rejection_totals(controller).await,
        Some(json!({
            "tcpFlows": 1, "udpDestinations": 0,
            "tcpReasons": {"explicitTls": 0, "explicitHttp": 0, "unmatched": 1},
        }))
    );
}

#[tokio::test]
async fn anti_dpi_named_direct_rejects_unclassified_tcp_after_inspection_timeout() {
    const INSPECTION_MS: u64 = 200;
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "http-profile": {"strategy": "http_host_case", "trim_host_ows": true},
        }}},
        {"client_group": "before-dial", "client_chain": "direct",
         "anti_dpi": {"tcp": {"http": "http-profile", "unmatched": "reject"}},
         "tcp_reject_before_dial": true, "tcp_inspection_timeout_ms": INSPECTION_MS},
        {"clash_api_address": controller, "secret": SECRET},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"domain": [PROTECTED]}, "client_chain": "before-dial",
             "override_address": gateway.local_addr().unwrap()},
            {"conditions": {"any_destination": true}, "client_chain": "direct",
             "override_address": fallback.local_addr().unwrap()},
        ]},
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let partial = &REQUEST[..REQUEST.len() - 2];
    let check_rejection = async {
        for (scenario, prefix) in [
            ("idle SOCKS client", &[][..]),
            ("partial HTTP client", partial),
        ] {
            // Start before ACK so test-client scheduling cannot shorten the observed wait.
            let started = tokio::time::Instant::now();
            let mut client = socks_connection(proxy, PROTECTED).await;
            client.write_all(prefix).await.unwrap();
            assert_tcp_closed_without_bytes(&mut client, scenario).await;
            let elapsed = started.elapsed();
            assert!(
                elapsed >= Duration::from_millis(INSPECTION_MS - 50),
                "{scenario} closed early after {elapsed:?}"
            );
        }

        let mut client = socks_connection(proxy, PROTECTED).await;
        client.write_all(partial).await.unwrap();
        client.shutdown().await.unwrap();
        assert_tcp_closed_without_bytes(&mut client, "partial HTTP client after FIN").await;
        assert_eq!(
            anti_dpi_rejection_totals(controller).await,
            Some(json!({
                "tcpFlows": 3, "udpDestinations": 0,
                "tcpReasons": {"explicitTls": 0, "explicitHttp": 0, "unmatched": 3},
            }))
        );
    };
    timeout(TIMEOUT, async {
        tokio::select! {
            biased;
            _result = gateway.accept() => panic!("rejection reached the selected origin: {_result:?}"),
            _result = fallback.accept() => panic!("rejection reached the fallback origin: {_result:?}"),
            () = check_rejection => {}
        }
    })
    .await
    .expect("the SOCKS clients did not close during inspection");

    check_tcp_exchange(proxy, &gateway, PROTECTED, REQUEST, PREPARED).await;
}

#[tokio::test]
async fn outbound_capabilities_controller_is_authenticated_read_only_and_shared() {
    const ENDPOINT: &str = "/outbound-capabilities";
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = json!([
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy_reservation.local_addr().unwrap(),
            "protocol": {"type": "socks"},
            "rules": [{"conditions": {"any_destination": true}, "action": "block"}],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let (status, body) = controller_request(controller, Method::GET, ENDPOINT, false).await;
    assert_eq!(status, hyper::StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"message": "Unauthorized"})
    );
    let (status, _) = controller_request(controller, Method::PUT, ENDPOINT, true).await;
    assert_eq!(status, hyper::StatusCode::NOT_FOUND);

    let (status, body) = controller_request(controller, Method::GET, ENDPOINT, true).await;
    assert_eq!(status, hyper::StatusCode::OK);
    let snapshot = blazecore::outbound_capabilities::snapshot();
    assert_eq!(body.as_ref(), serde_json::to_vec(&snapshot).unwrap());
}

#[tokio::test]
async fn anti_dpi_get_rules_reports_configured_profiles_before_traffic_and_after_reload() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let direct = if cfg!(any(windows, target_os = "linux")) {
        json!({
            "ip_family": "ipv4_only", "udp_allow_ipv4_fragmentation": true,
            "tcp_hop_limit": 37, "udp_hop_limit": 41, "udp_hop_limit_datagrams": 2,
        })
    } else {
        json!({"ip_family": "ipv4_only"})
    };
    let mut scalar_outbound = direct.clone();
    scalar_outbound["client_group"] = json!("socket-options");
    scalar_outbound["client_chain"] = json!("direct");
    let local_socks = json!({
        "address": origin.local_addr().unwrap(), "protocol": {"type": "socks"},
    });
    let mut config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "tls": {"strategy": "tls_record_split", "sni_split": "middle"},
            "quic": {"strategy": "quic_initial_repeat"},
            "discovery": {"strategy": "discord_discovery_repeat"},
            "split": {"strategy": "tcp_write_split", "first_write_bytes": 4},
        }}},
        {"client_group": "profiled-direct", "client_chain": "direct", "anti_dpi": {"tcp": "tls", "udp": "quic"}},
        {"client_group": "detached-direct", "client_chain": "direct", "anti_dpi": {"tcp": "tls", "udp": "discovery"}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                {"conditions": {"ip_cidr": ["127.0.0.1/32"]}, "client_chain": "profiled-direct"},
                {"conditions": {"domain": ["detached.test"]}, "client_chain": "detached-direct"},
                {"conditions": {"domain": ["options.test"]}, "client_chain": "socket-options"},
                {"conditions": {"domain": [ORDINARY]}, "client_chain": "direct"},
                {"conditions": {"domain": ["multi-hop.test"]},
                 "client_chain": {"chain": ["direct", local_socks]}},
                {"conditions": {"domain": ["alternatives.test"]},
                 "client_chains": [{"chain": ["direct"]}, {"chain": [local_socks]}]},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
        scalar_outbound,
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &[]);
    process.wait_for("Servers ready").await;

    assert_eq!(
        controller_request(controller, Method::GET, "/rules", false)
            .await
            .0,
        hyper::StatusCode::UNAUTHORIZED
    );
    let before = rules_snapshot(controller).await;
    assert_eq!(
        configured_anti_dpi_plans_without_udp_repeats(&before),
        [
            Some(json!({"tcp": "tls_record_split", "udp": "quic_initial_repeat"})),
            Some(json!({"tcp": "tls_record_split", "udp": "discord_discovery_repeat"})),
            None,
            None,
            None,
            None,
            None,
        ]
    );
    assert_eq!(
        configured_rule_metadata(&before, "direct"),
        [None, None, Some(direct), None, None, None, None]
    );

    config[1]["anti_dpi"] = json!({"tcp": "split", "udp": "discovery"});
    config[2]["anti_dpi"]["udp"] = json!("split");
    replace_config(&path, &config);
    process
        .wait_for("anti_dpi.udp requires a UDP profile")
        .await;
    assert_eq!(rules_snapshot(controller).await, before);
    drop(keep_udp_exchange_live(proxy, &origin, true).await);

    config[2]["anti_dpi"]["udp"] = json!("discovery");
    config[4]["rules"][1]["client_chain"] = json!("direct");
    config[4]["rules"][2]["client_chain"] = json!("direct");
    replace_config(&path, &config);
    process.wait_for("Servers ready").await;
    let after = rules_snapshot(controller).await;
    assert_eq!(
        configured_anti_dpi_plans_without_udp_repeats(&after),
        [
            Some(json!({"tcp": "tcp_write_split", "udp": "discord_discovery_repeat"})),
            None,
            None,
            None,
            None,
            None,
            None,
        ]
    );
    assert_eq!(configured_rule_metadata(&after, "direct"), vec![None; 7]);
    drop(keep_udp_exchange_live(proxy, &origin, false).await);
}

#[tokio::test]
async fn anti_dpi_get_rules_reports_effective_udp_repeat_budgets_by_protocol() {
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let fixed = |domain, profile| json!({"conditions": {"domain": [domain]}, "anti_dpi": profile});
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "split": {"strategy": "tcp_write_split", "first_write_bytes": 4},
            "discord-immediate": {"strategy": "discord_discovery_repeat", "max_repeat_payload_bytes": 74},
            "discord-windowed": {"strategy": "discord_discovery_repeat", "repeat_copies": 2,
                                 "repeat_window_ms": 70, "max_repeat_payload_bytes": 148},
            "stun": {"strategy": "stun_binding_repeat", "repeat_delay_ms": 55},
            "wireguard": {"strategy": "wireguard_initiation_repeat", "repeat_copies": 2,
                          "repeat_delay_ms": 15, "repeat_window_ms": 75, "max_repeat_payload_bytes": 296},
            "dtls": {"strategy": "dtls_client_hello_repeat", "repeat_delay_ms": 10,
                     "repeat_window_ms": 80, "max_repeat_payload_bytes": 500, "max_initial_datagrams": 3,
                     "repeat_after_cookie": true},
            "quic": {"strategy": "quic_initial_repeat", "repeat_delay_ms": 25,
                     "repeat_window_ms": 110, "max_initial_datagrams": 1, "max_repeat_payload_bytes": 1200},
            "quic-reorder": {"strategy": "quic_initial_reorder", "hold_ms": 12},
            "quic-reorder-wide": {"strategy": "quic_initial_reorder", "hold_ms": 12,
                                  "max_initial_datagrams": 4, "initial_order": [3, 1, 4, 2],
                                  "inter_send_delay_ms": 19},
            "composite": {"strategy": "udp_initial_repeat", "repeat_copies": 2, "repeat_delay_ms": 35,
                          "repeat_window_ms": 90, "max_initial_datagrams": 3, "max_repeat_payload_bytes": 2400},
        }}},
        {"client_group": "all-repeats", "client_chain": "direct", "anti_dpi": {
            "udp": {"quic": "quic", "discord": "discord-windowed", "stun": "stun", "wireguard": "wireguard", "dtls": "dtls"}
        }},
        {"client_group": "quic-and-actions", "client_chain": "direct", "anti_dpi": {
            "udp": {"quic": "quic", "discord": {"action": "pass"}, "stun": {"action": "reject"}, "unmatched": "reject"}
        }},
        {"client_group": "quic-reorder-and-stun", "client_chain": "direct", "anti_dpi": {
            "udp": {"quic": "quic-reorder-wide", "stun": "stun"}
        }},
        {"clash_api_address": controller, "secret": SECRET},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            fixed("tcp.test", "split"),
            fixed("discord.test", "discord-immediate"),
            fixed("stun.test", "stun"),
            fixed("wireguard.test", "wireguard"),
            fixed("dtls.test", "dtls"),
            fixed("composite.test", "composite"),
            {"conditions": {"domain": ["map.test"]}, "client_chain": "all-repeats"},
            {"conditions": {"domain": ["actions.test"]}, "client_chain": "quic-and-actions"},
            fixed("reorder.test", "quic-reorder"),
            {"conditions": {"domain": ["reorder-and-stun.test"]}, "client_chain": "quic-reorder-and-stun"},
            {"conditions": {"domain": [ORDINARY]}, "client_chain": "direct"},
            {"conditions": {"any_destination": true}, "action": "block"},
        ]}
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let quic = json!({
        "repeat_copies": 1, "repeat_delay_ms": 25, "repeat_window_ms": 110,
        "max_repeat_payload_bytes": 1200, "max_initial_datagrams": 1,
    });
    let stun = json!({
        "repeat_copies": 1, "repeat_delay_ms": 55, "repeat_window_ms": 300,
        "max_repeat_payload_bytes": null,
    });
    let wireguard = json!({
        "repeat_copies": 2, "repeat_delay_ms": 15, "repeat_window_ms": 75,
        "max_repeat_payload_bytes": 296,
    });
    let dtls = json!({
        "repeat_copies": 1, "repeat_delay_ms": 10, "repeat_window_ms": 80,
        "max_repeat_payload_bytes": 500, "max_initial_datagrams": 3,
        "repeat_after_cookie": true,
    });
    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        [
            Some(json!({"tcp": "tcp_write_split"})),
            Some(json!({
                "udp": "discord_discovery_repeat",
                "udp_repeats": {"discord": {
                    "repeat_copies": 1, "repeat_delay_ms": null, "repeat_window_ms": null,
                    "max_repeat_payload_bytes": 74,
                }},
            })),
            Some(json!({"udp": "stun_binding_repeat", "udp_repeats": {"stun": stun}})),
            Some(
                json!({"udp": "wireguard_initiation_repeat", "udp_repeats": {"wireguard": wireguard}})
            ),
            Some(json!({"udp": "dtls_client_hello_repeat", "udp_repeats": {"dtls": dtls}})),
            Some(json!({
                "udp": "udp_initial_repeat", "max_repeat_payload_bytes": 2400,
                "udp_repeats": {
                    "quic": {"repeat_copies": 2, "repeat_delay_ms": 35, "repeat_window_ms": 90,
                             "max_repeat_payload_bytes": 2400, "max_initial_datagrams": 3},
                    "discord": {"repeat_copies": 2, "repeat_delay_ms": 35, "repeat_window_ms": 300,
                                "max_repeat_payload_bytes": null},
                },
            })),
            Some(json!({
                "udp_protocols": {"quic": "quic_initial_repeat", "discord": "discord_discovery_repeat", "stun": "stun_binding_repeat",
                                  "wireguard": "wireguard_initiation_repeat", "dtls": "dtls_client_hello_repeat"},
                "max_repeat_payload_bytes": 1200,
                "udp_repeats": {"quic": quic, "discord": {
                    "repeat_copies": 2, "repeat_delay_ms": null, "repeat_window_ms": 70,
                    "max_repeat_payload_bytes": 148,
                }, "stun": stun, "wireguard": wireguard, "dtls": dtls},
            })),
            Some(json!({
                "udp_protocols": {"quic": "quic_initial_repeat", "discord": {"action": "pass"}, "stun": {"action": "reject"}, "unmatched": "reject"},
                "max_repeat_payload_bytes": 1200,
                "udp_repeats": {"quic": quic},
            })),
            Some(
                json!({"udp": "quic_initial_reorder", "quic_reorder_hold_ms": 12,
                       "quic_reorder_max_initial_datagrams": 2})
            ),
            Some(json!({
                "udp_protocols": {"quic": "quic_initial_reorder", "stun": "stun_binding_repeat"},
                "quic_reorder_hold_ms": 12,
                "quic_reorder_max_initial_datagrams": 4,
                "quic_reorder_initial_order": [3, 1, 4, 2],
                "quic_reorder_inter_send_delay_ms": 19,
                "udp_repeats": {"stun": stun},
            })),
            None,
            None,
        ]
    );
}
