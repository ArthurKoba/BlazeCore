use std::{
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use blazecore::anti_dpi_probe::{
    DiscordDiscoveryPhase, DiscordDiscoveryProbeRequest, FailureReason, HttpProbeOptions, Phase,
    ProbeRequest, Sample, SingleDiscordDiscoveryProbeRequest, SingleProbeReport,
    SingleProbeRequest, SocksTraffic, Transport, compare, compare_discord_discovery,
    compare_discord_discovery_with_timeout, compare_with_options, compare_with_timeout, probe,
    probe_discord_discovery, probe_discord_discovery_with_timeout, probe_with_timeout,
};
use blazecore_test_support::socks5::{SocksDestination, encode_udp_datagram};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Notify, oneshot},
    time::timeout,
};
use tokio_util::task::AbortOnDropHandle;

use super::{
    PROTECTED, Process,
    cancellation::{bind_after_release, observe_initial_repeat},
    discord::{DISCOVERY_SSRC, voice_ip_discovery_request, voice_ip_discovery_response},
    http3, serve_probe, tls_pair,
};

#[cfg(feature = "ffi")]
#[path = "probe_ffi_tests.rs"]
mod ffi;

const QUIET_WINDOW: Duration = Duration::from_millis(100);
const PROBE_DEADLINE_MS: u64 = 300;
const PROBE_DEADLINE: Duration = Duration::from_millis(PROBE_DEADLINE_MS);
const EXPECTED_BODY_PREFIX: &str = "fixture-prefix";
const FIRST_BODY_FRAME: &[u8] = b"fixture-";
const LAST_BODY_FRAME: &[u8] = b"prefix-private-tail";
const UNRELATED_BODY: &[u8] = b"unrelated-private-body";

async fn start_proxy<const N: usize>(
    config: Value,
    reservations: [std::net::TcpListener; N],
) -> (tempfile::TempDir, Process) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stand.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservations);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    (directory, process)
}

async fn notify_probe_done<T>(future: impl Future<Output = T>, done: &Notify) -> T {
    let result = future.await;
    done.notify_one();
    result
}

fn assert_single_http_body(report: SingleProbeReport, transport: Transport) {
    assert_eq!(report.transport, transport);
    assert!(report.sample.reachable());
    assert_eq!(report.sample.status, Some(200));
    assert_eq!(report.sample.body_bytes, Some(4));
    assert!(report.sample.failed_phase.is_none());
    assert!(report.sample.error.is_none());
    assert!(report.sample.failure_reason.is_none());
    assert!(json!(&report.sample).get("failure_reason").is_none());
    let traffic = report.sample.socks_traffic;
    assert!(traffic.tcp_sent_bytes > 0 && traffic.tcp_received_bytes > 0);
    let udp = transport == Transport::Http3;
    assert_eq!(traffic.udp_sent_bytes > 0, udp);
    assert_eq!(traffic.udp_received_bytes > 0, udp);
}

#[tokio::test]
async fn anti_dpi_single_probe_api_reaches_https_and_http3() {
    let https_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = https_origin.local_addr().unwrap();
    let (_, tls, https_ca) = tls_pair();
    let (http3_origin, http3_ca) = http3::origin();
    let http3_addr = http3_origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = reservation.local_addr().unwrap();
    let config = json!([{
        "address": socks, "protocol": {"type": "socks"}, "sniff": false,
        "rules": [
            {"conditions": {"network": "tcp"}, "override_address": https_addr},
            {"conditions": {"network": "udp"}, "override_address": http3_addr},
        ],
    }]);
    let (_directory, _process) = start_proxy(config, [reservation]).await;

    let url = format!(
        "https://{PROTECTED}:{}/test?phase=anti-dpi",
        https_addr.port()
    );
    let request = SingleProbeRequest {
        target: &url,
        socks,
        transport: Transport::Https,
        get_body: true,
        ca_pem: Some(https_ca.as_bytes()),
    };
    let done = Notify::new();
    let (report, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            notify_probe_done(probe(request), &done),
            serve_probe(&https_origin, &tls, Some(b"data"), &done)
        )
    })
    .await
    .expect("single HTTPS GET did not finish");
    assert_single_http_body(report.unwrap(), Transport::Https);

    let url = format!("https://{PROTECTED}:{}/test?phase=http3", http3_addr.port());
    let request = SingleProbeRequest {
        target: &url,
        socks,
        transport: Transport::Http3,
        get_body: true,
        ca_pem: Some(http3_ca.as_bytes()),
    };
    let done = Notify::new();
    let (report, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            notify_probe_done(probe_with_timeout(request, Duration::from_secs(3)), &done),
            http3::serve_probe(&http3_origin, http3::Reply::Get(Some(b"data")), &done)
        )
    })
    .await
    .expect("single HTTP/3 GET did not finish");
    assert_single_http_body(report.unwrap(), Transport::Http3);

    let (https, http3) = tokio::join!(
        timeout(QUIET_WINDOW, https_origin.accept()),
        timeout(QUIET_WINDOW, http3_origin.accept())
    );
    assert!(
        https.is_err() && http3.is_err(),
        "single probe used another origin connection"
    );
}

#[tokio::test]
async fn anti_dpi_https_probe_reports_close_during_headers_and_body() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let (_, tls, ca) = tls_pair();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = reservation.local_addr().unwrap();
    let config = json!([{
        "address": socks, "protocol": {"type": "socks"}, "sniff": false,
        "rules": [{"conditions": {"network": "tcp"}, "override_address": origin_addr}],
    }]);
    let (_directory, _process) = start_proxy(config, [reservation]).await;
    let target = format!("https://{PROTECTED}:{}/test", origin_addr.port());

    for (response, status, phase) in [
        (b"HTTP/1.1 200".as_slice(), None, Phase::HttpHeaders),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n".as_slice(),
            Some(200),
            Phase::HttpBody,
        ),
    ] {
        let request = SingleProbeRequest {
            target: &target,
            socks,
            transport: Transport::Https,
            get_body: true,
            ca_pem: Some(ca.as_bytes()),
        };
        let (report, ()) = timeout(Duration::from_secs(8), async {
            tokio::join!(probe(request), async {
                let (socket, _) = origin.accept().await.unwrap();
                let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
                let mut headers = Vec::new();
                loop {
                    let start = headers.len();
                    assert_ne!(stream.read_until(b'\n', &mut headers).await.unwrap(), 0);
                    if &headers[start..] == b"\r\n" {
                        break;
                    }
                }
                assert!(headers.starts_with(b"GET /test HTTP/1.1\r\n"));
                stream.get_mut().write_all(response).await.unwrap();
                stream.get_mut().shutdown().await.unwrap();
            })
        })
        .await
        .expect("incomplete HTTPS response did not finish");
        let sample = report.unwrap().sample;
        assert_eq!(sample.failure_reason, Some(FailureReason::ConnectionClosed));
        assert_eq!(sample.failed_phase, Some(phase));
        assert_eq!(sample.status, status);
    }
}

#[tokio::test]
async fn anti_dpi_probe_api_returns_owned_typed_http3_report() {
    let (origin, ca) = http3::origin();
    let origin_addr = origin.local_addr().unwrap();
    let reservations = [
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let [baseline, strategy] = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let config = http3::stand(baseline, strategy, origin_addr);
    let (_directory, _process) = start_proxy(config, reservations).await;

    let target = format!(
        "https://{PROTECTED}:{}/test?phase=http3",
        origin_addr.port()
    );
    let done = Notify::new();
    let (report, ()) = timeout(Duration::from_secs(12), async {
        tokio::join!(
            async {
                let result = compare(ProbeRequest {
                    target: &target,
                    baseline,
                    strategy,
                    transport: Transport::Http3,
                    get_body: true,
                    ca_pem: Some(ca.as_bytes()),
                })
                .await;
                done.notify_one();
                result
            },
            http3::serve_probe(&origin, http3::Reply::Get(Some(b"data")), &done),
        )
    })
    .await
    .expect("public HTTP/3 comparison did not finish");
    let report = report.unwrap();
    drop((target, ca));

    assert!(matches!(report.transport, Transport::Http3));
    assert!(matches!(
        report.baseline.failed_phase,
        Some(Phase::QuicHandshake)
    ));
    assert_eq!(report.baseline.status, None);
    assert!(report.baseline.error.is_some());
    assert!(!report.baseline.reachable());
    assert_eq!(report.strategy.status, Some(200));
    assert_eq!(report.strategy.body_bytes, Some(4));
    assert!(report.strategy.failed_phase.is_none());
    assert!(report.strategy.error.is_none());
    assert!(report.strategy.failure_reason.is_none());
    assert!(report.strategy.reachable());
    for sample in [&report.baseline, &report.strategy] {
        assert_eq!(sample.socks_traffic.tcp_sent_bytes, 13);
        assert_eq!(sample.socks_traffic.tcp_received_bytes, 12);
        assert!(
            sample.socks_traffic.udp_sent_bytes >= 10 + 1200,
            "{sample:?}"
        );
    }
    assert_eq!(report.baseline.socks_traffic.udp_received_bytes, 0);
    assert!(report.strategy.socks_traffic.udp_received_bytes > 10);
}

#[tokio::test]
async fn anti_dpi_probe_matches_get_body_prefix_over_https_and_http3() {
    let https = [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    let (_, tls, https_ca) = tls_pair();
    let (h3_baseline, h3_baseline_ca) = http3::origin();
    let (h3_strategy, h3_strategy_ca) = http3::origin();
    let reservations = [
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let socks = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let https_addrs = https.each_ref().map(|socket| socket.local_addr().unwrap());
    let h3_addrs = [
        h3_baseline.local_addr().unwrap(),
        h3_strategy.local_addr().unwrap(),
    ];
    let config = (0..2)
        .map(|i| {
            json!({
                "address": socks[i], "protocol": {"type": "socks"}, "sniff": false,
                "rules": [
                    {"conditions": {"network": "tcp"}, "override_address": https_addrs[i]},
                    {"conditions": {"network": "udp"}, "override_address": h3_addrs[i]},
                ],
            })
        })
        .collect();
    let (directory, _process) = start_proxy(Value::Array(config), reservations).await;

    let ca_path = directory.path().join("trusted-https.pem");
    std::fs::write(&ca_path, https_ca).unwrap();
    let https_report = compare_https_body_prefix(socks, &https, &tls, &ca_path).await;
    assert_body_prefix_report(&https_report, "https");

    let h3_ca = format!("{h3_baseline_ca}\n{h3_strategy_ca}");
    let h3_target = format!("https://{PROTECTED}:{}/prefix", h3_addrs[0].port());
    let [baseline, strategy] = socks;
    let comparison = compare_with_options(
        ProbeRequest {
            target: &h3_target,
            baseline,
            strategy,
            transport: Transport::Http3,
            get_body: true,
            ca_pem: Some(h3_ca.as_bytes()),
        },
        HttpProbeOptions {
            timeout: Duration::from_secs(5),
            expected_body_prefix: Some(EXPECTED_BODY_PREFIX.as_bytes()),
        },
    );
    let [baseline_done, strategy_done] = [Notify::new(), Notify::new()];
    let (report, (), ()) = timeout(Duration::from_secs(12), async {
        tokio::join!(
            notify_probe_done(
                notify_probe_done(comparison, &baseline_done),
                &strategy_done
            ),
            serve_http3_body_prefix(&h3_baseline, true, &baseline_done),
            serve_http3_body_prefix(&h3_strategy, false, &strategy_done),
        )
    })
    .await
    .expect("HTTP/3 prefix comparison did not finish");
    let report = report.unwrap();
    assert_eq!(
        report.baseline.failure_reason,
        Some(FailureReason::BodyPrefixMismatch)
    );
    assert_eq!(report.baseline.failed_phase, Some(Phase::HttpBody));
    assert!(!report.baseline.reachable());
    assert!(report.strategy.reachable());
    assert_body_prefix_report(&json!(report), "http3");

    let (https_baseline, https_strategy, h3_baseline, h3_strategy) = tokio::join!(
        timeout(QUIET_WINDOW, https[0].accept()),
        timeout(QUIET_WINDOW, https[1].accept()),
        timeout(QUIET_WINDOW, h3_baseline.accept()),
        timeout(QUIET_WINDOW, h3_strategy.accept()),
    );
    assert!(https_baseline.is_err() && https_strategy.is_err());
    assert!(h3_baseline.is_err() && h3_strategy.is_err());
}

#[tokio::test]
async fn anti_dpi_probe_http2_cli_requires_h2_and_matches_body_prefix() {
    let no_alpn_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let targets = [
        no_alpn_origin.local_addr().unwrap(),
        h2_origin.local_addr().unwrap(),
    ];
    let (_, tls, ca) = tls_pair();
    let h2_tls = http2_acceptor(&tls);

    let reservations = [
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let socks = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let config = socks
        .into_iter()
        .zip(targets)
        .map(|(address, target)| {
            json!({
                "address": address, "protocol": {"type": "socks"}, "sniff": false,
                "rules": [{"conditions": {"network": "tcp"}, "override_address": target}],
            })
        })
        .collect();
    let (directory, _process) = start_proxy(Value::Array(config), reservations).await;
    let ca_path = directory.path().join("trusted-http2.pem");
    std::fs::write(&ca_path, ca).unwrap();

    let authority = format!("{PROTECTED}:{}", targets[0].port());
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args([
            "probe-anti-dpi",
            "--http2",
            "--get",
            "--expect-body-prefix",
            EXPECTED_BODY_PREFIX,
        ])
        .arg(format!("https://{authority}/probe?transport=h2"))
        .args(socks.map(|address| address.to_string()))
        .arg(&ca_path)
        .kill_on_drop(true);
    let (output, (), ()) = timeout(Duration::from_secs(12), async {
        tokio::join!(
            command.output(),
            expect_tls_close_without_alpn(&no_alpn_origin, &tls),
            serve_http2_probe(&h2_origin, &h2_tls, authority),
        )
    })
    .await
    .expect("HTTP/2 comparison did not finish");
    let report = read_probe_cli_report(output.unwrap(), 0);
    assert_eq!(report["transport"], "http2");
    let rejected = &report["baseline"];
    assert_eq!(rejected["status"], Value::Null);
    assert_eq!(rejected["failed_phase"], "tls_handshake");
    assert_eq!(rejected["failure_reason"], "failed");
    assert!(rejected["error"].is_string());
    assert!(rejected.get("body_bytes").is_none());
    let accepted = &report["strategy"];
    assert_eq!(accepted["status"], 200);
    assert_eq!(accepted["body_bytes"], EXPECTED_BODY_PREFIX.len());
    assert_eq!(accepted["error"], Value::Null);
    assert!(accepted.get("failed_phase").is_none());
    assert!(accepted.get("failure_reason").is_none());

    let (baseline, strategy) = tokio::join!(
        timeout(QUIET_WINDOW, no_alpn_origin.accept()),
        timeout(QUIET_WINDOW, h2_origin.accept()),
    );
    assert!(
        baseline.is_err() && strategy.is_err(),
        "probe opened another origin connection"
    );
}

#[tokio::test]
async fn anti_dpi_discord_gateway_cli_requires_hello_without_sending_app_frames() {
    const INTERVAL_MS: u64 = 41_250;
    const PATH: &str = "/gateway?v=10&encoding=json";
    let origins = [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    let targets = origins
        .each_ref()
        .map(|listener| listener.local_addr().unwrap());
    let (_, tls, ca) = tls_pair();
    let reservations = [
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let socks = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let config = socks
        .into_iter()
        .zip(targets)
        .map(|(address, target)| {
            json!({
                "address": address, "protocol": {"type": "socks"}, "sniff": false,
                "rules": [{"conditions": {"network": "tcp"}, "override_address": target}],
            })
        })
        .collect();
    let (directory, _process) = start_proxy(Value::Array(config), reservations).await;
    let ca_path = directory.path().join("trusted-gateway.pem");
    std::fs::write(&ca_path, ca).unwrap();

    let authority = format!("{PROTECTED}:{}", targets[0].port());
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args(["probe-anti-dpi", "--discord-gateway"])
        .arg(format!("wss://{authority}{PATH}"))
        .args(socks.map(|address| address.to_string()))
        .arg(&ca_path)
        .kill_on_drop(true);
    let wrong = json!({"op": 11, "d": {"heartbeat_interval": INTERVAL_MS, "detail": "fixture-private-gateway-payload"}});
    let hello = json!({"op": 10, "d": {"heartbeat_interval": INTERVAL_MS}});
    let (output, (), ()) = timeout(Duration::from_secs(12), async {
        tokio::join!(
            command.output(),
            serve_gateway_event(
                &origins[0],
                &tls,
                &authority,
                PATH,
                wrong.to_string(),
                false
            ),
            serve_gateway_event(&origins[1], &tls, &authority, PATH, hello.to_string(), true),
        )
    })
    .await
    .expect("Discord Gateway comparison did not finish");
    let output = output.unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains("fixture-private-gateway-payload"));
    let report = read_probe_cli_report(output, 0);
    assert_eq!(report["transport"], "discord_gateway");
    let rejected = &report["baseline"];
    assert_eq!(rejected["status"], 101);
    assert_eq!(rejected["reachable"], false);
    assert_eq!(rejected["failed_phase"], "gateway_hello");
    assert_eq!(rejected["failure_reason"], "failed");
    assert!(rejected["error"].is_string());
    assert!(rejected.get("heartbeat_interval_ms").is_none());
    let accepted = &report["strategy"];
    assert_eq!(accepted["status"], 101);
    assert_eq!(accepted["reachable"], true);
    assert_eq!(accepted["heartbeat_interval_ms"], INTERVAL_MS);
    assert_eq!(accepted["error"], Value::Null);
    assert!(accepted.get("failed_phase").is_none());
    assert!(accepted.get("failure_reason").is_none());

    let (baseline, strategy) = tokio::join!(
        timeout(QUIET_WINDOW, origins[0].accept()),
        timeout(QUIET_WINDOW, origins[1].accept()),
    );
    assert!(
        baseline.is_err() && strategy.is_err(),
        "Gateway probe opened an extra origin connection"
    );
}

async fn serve_gateway_event(
    origin: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
    authority: &str,
    path: &str,
    event: String,
    ping_first: bool,
) {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::{
        accept_hdr_async,
        tungstenite::{
            Error, Message,
            error::ProtocolError,
            handshake::server::{Callback, ErrorResponse, Request, Response},
        },
    };

    struct GatewayRequestCheck<'a> {
        authority: &'a str,
        path: &'a str,
    }

    impl Callback for GatewayRequestCheck<'_> {
        fn on_request(
            self,
            request: &Request,
            response: Response,
        ) -> Result<Response, ErrorResponse> {
            assert_eq!(request.version(), http::Version::HTTP_11);
            assert_eq!(request.method(), http::Method::GET);
            assert_eq!(
                request.headers()[http::header::HOST].to_str().unwrap(),
                self.authority
            );
            assert_eq!(request.uri().path_and_query().unwrap().as_str(), self.path);
            Ok(response)
        }
    }

    const PING_PAYLOAD: &[u8] = b"gateway fixture";

    let (tcp, _) = origin.accept().await.unwrap();
    let tls = acceptor.accept(tcp).await.unwrap();
    let mut websocket = accept_hdr_async(tls, GatewayRequestCheck { authority, path })
        .await
        .unwrap();
    if ping_first {
        websocket
            .send(Message::Ping(bytes::Bytes::from_static(PING_PAYLOAD)))
            .await
            .unwrap();
    }
    websocket.send(Message::Text(event.into())).await.unwrap();
    loop {
        match websocket.next().await {
            Some(Ok(Message::Pong(data))) if ping_first => assert_eq!(data.as_ref(), PING_PAYLOAD),
            Some(Ok(Message::Close(_))) | None => break,
            Some(Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake))) => break,
            Some(Err(Error::Io(error)))
                if matches!(
                    error.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                ) =>
            {
                break;
            }
            result => {
                panic!("expected the Gateway probe to close without application frames: {result:?}")
            }
        }
    }
}

#[tokio::test]
async fn anti_dpi_probe_http2_api_drop_closes_an_active_request() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let unused_route = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = reservation.local_addr().unwrap();
    let (_directory, _process) = start_proxy(
        json!([{
            "address": socks,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [{"conditions": {"network": "tcp"}, "override_address": origin_addr}],
        }]),
        [reservation],
    )
    .await;
    let (_, tls, ca) = tls_pair();
    let acceptor = http2_acceptor(&tls);
    let authority = format!("{PROTECTED}:{}", origin_addr.port());
    let path = "/cancel?transport=h2";
    let target = format!("https://{authority}{path}");
    let (observed, request_seen) = oneshot::channel();
    let server = hold_http2_response_until_cancel(&origin, &acceptor, &authority, path, observed);
    tokio::pin!(server);
    let mut probe = Box::pin(compare_with_options(
        ProbeRequest {
            target: &target,
            baseline: socks,
            strategy: unused_route.local_addr().unwrap(),
            transport: Transport::Http2,
            get_body: true,
            ca_pem: Some(ca.as_bytes()),
        },
        HttpProbeOptions {
            timeout: Duration::from_secs(30),
            expected_body_prefix: Some(EXPECTED_BODY_PREFIX.as_bytes()),
        },
    ));

    timeout(Duration::from_secs(5), async {
        tokio::select! {
            _ = &mut server => panic!("origin closed before the probe was cancelled"),
            _ = probe.as_mut() => panic!("HTTP/2 probe completed before cancellation"),
            _ = unused_route.accept() => panic!("comparison opened the second route early"),
            _seen = request_seen => _seen.unwrap(),
        }
    })
    .await
    .expect("origin did not receive the HTTP/2 request");

    assert!(futures::poll!(&mut server).is_pending());
    drop(probe);
    timeout(Duration::from_secs(5), async {
        tokio::select! {
            biased;
            _ = unused_route.accept() => panic!("cancelled comparison opened the second route"),
            _ = origin.accept() => panic!("HTTP/2 probe opened a second origin connection"),
            _ = &mut server => {},
        }
    })
    .await
    .expect("origin connection stayed open after dropping the HTTP/2 probe");
}

fn http2_acceptor(tls: &tokio_rustls::TlsAcceptor) -> tokio_rustls::TlsAcceptor {
    let mut config = tls.config().as_ref().clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config))
}

async fn hold_http2_response_until_cancel(
    origin: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
    authority: &str,
    path: &str,
    observed: oneshot::Sender<()>,
) {
    let (tcp, _) = origin.accept().await.unwrap();
    let tls = acceptor.accept(tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let mut connection = h2::server::handshake::<_>(tls).await.unwrap();
    let (request, response) = connection.accept().await.unwrap().unwrap();
    assert_eq!(request.version(), http::Version::HTTP_2);
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(request.uri().authority().unwrap().as_str(), authority);
    assert_eq!(request.uri().path_and_query().unwrap().as_str(), path);
    observed.send(()).unwrap();

    // Keep ownership of the response while polling the connection for peer closure.
    match connection.accept().await {
        None => {}
        Some(Ok(_)) => panic!("origin received more than one HTTP/2 request"),
        Some(Err(error)) => assert!(
            error.get_io().is_some_and(|error| matches!(
                error.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
            )),
            "expected the peer to close the HTTP/2 connection: {error}",
        ),
    }
    drop(response);
}

async fn expect_tls_close_without_alpn(origin: &TcpListener, acceptor: &tokio_rustls::TlsAcceptor) {
    let (tcp, _) = origin.accept().await.unwrap();
    let mut tls = acceptor.accept(tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), None);
    let received = tls.read(&mut [0]).await;
    match received {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) => {}
        result => panic!("the HTTP/2 probe did not close without application data: {result:?}"),
    }
}

async fn serve_http2_probe(
    origin: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
    authority: String,
) {
    use futures::{StreamExt, stream};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::{
        convert::Infallible,
        future::ready,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    let (tcp, _) = origin.accept().await.unwrap();
    let tls = acceptor.accept(tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let requests = Arc::new(AtomicUsize::new(0));
    let service = hyper::service::service_fn({
        let requests = Arc::clone(&requests);
        move |request: hyper::Request<hyper::body::Incoming>| {
            assert_eq!(requests.fetch_add(1, Ordering::Relaxed), 0);
            assert_eq!(request.version(), http::Version::HTTP_2);
            assert_eq!(request.method(), http::Method::GET);
            assert_eq!(
                request.uri().authority().unwrap().as_str(),
                authority.as_str()
            );
            assert_eq!(
                request.uri().path_and_query().unwrap().as_str(),
                "/probe?transport=h2"
            );
            let body =
                hyper::body::Frame::data(bytes::Bytes::from_static(b"fixture-prefix-private-tail"));
            // Leave EOS pending so the probe has to stop once its prefix matches.
            let frames = stream::iter([Ok::<_, Infallible>(body)]).chain(stream::pending());
            ready(Ok::<_, Infallible>(http::Response::new(
                http_body_util::StreamBody::new(frames),
            )))
        }
    });
    let result = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(tls), service)
        .await;
    assert_eq!(
        requests.load(Ordering::Relaxed),
        1,
        "HTTP/2 server result: {result:?}"
    );
}

async fn compare_https_body_prefix(
    [baseline, strategy]: [SocketAddr; 2],
    origins: &[TcpListener; 2],
    tls: &tokio_rustls::TlsAcceptor,
    ca: &std::path::Path,
) -> Value {
    let port = origins[0].local_addr().unwrap().port();
    let target = format!("https://{PROTECTED}:{port}/test?phase=anti-dpi");
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args([
            "probe-anti-dpi",
            "--get",
            "--expect-body-prefix",
            EXPECTED_BODY_PREFIX,
        ])
        .arg(target)
        .arg(baseline.to_string())
        .arg(strategy.to_string())
        .arg(ca)
        .kill_on_drop(true);
    let [baseline_done, strategy_done] = [Notify::new(), Notify::new()];
    let (output, (), ()) = timeout(Duration::from_secs(12), async {
        tokio::join!(
            notify_probe_done(
                notify_probe_done(command.output(), &baseline_done),
                &strategy_done
            ),
            serve_probe(&origins[0], tls, Some(UNRELATED_BODY), &baseline_done),
            serve_https_body_prefix(&origins[1], tls, &strategy_done),
        )
    })
    .await
    .expect("HTTPS prefix comparison did not finish");
    read_probe_cli_report(output.unwrap(), 0)
}

async fn serve_https_body_prefix(
    listener: &TcpListener,
    tls: &tokio_rustls::TlsAcceptor,
    done: &Notify,
) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    assert_eq!(line, "GET /test?phase=anti-dpi HTTP/1.1\r\n");
    loop {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
    }
    let mut response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for frame in [FIRST_BODY_FRAME, LAST_BODY_FRAME] {
        response.extend_from_slice(format!("{:x}\r\n", frame.len()).as_bytes());
        response.extend_from_slice(frame);
        response.extend_from_slice(b"\r\n");
    }
    stream.get_mut().write_all(&response).await.unwrap();
    stream.get_mut().flush().await.unwrap();
    done.notified().await;
}

async fn serve_http3_body_prefix(origin: &quinn::Endpoint, short: bool, done: &Notify) {
    let connection = origin.accept().await.unwrap().await.unwrap();
    let mut driver = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let request = driver.accept().await.unwrap().unwrap();
    let (request, mut response) = request.resolve_request().await.unwrap();
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(request.uri().host(), Some(PROTECTED));
    assert_eq!(request.uri().path(), "/prefix");
    response
        .send_response(http::Response::builder().status(200).body(()).unwrap())
        .await
        .unwrap();
    response
        .send_data(bytes::Bytes::from_static(FIRST_BODY_FRAME))
        .await
        .unwrap();
    if short {
        response.finish().await.unwrap();
    } else {
        response
            .send_data(bytes::Bytes::from_static(LAST_BODY_FRAME))
            .await
            .unwrap();
    }
    done.notified().await;
}

fn assert_body_prefix_report(report: &Value, transport: &str) {
    assert_eq!(report["transport"], transport);
    let baseline = &report["baseline"];
    assert_eq!(baseline["status"], 200);
    assert_eq!(baseline["failed_phase"], "http_body");
    assert_eq!(baseline["failure_reason"], "body_prefix_mismatch");
    assert_eq!(
        baseline["error"],
        "HTTP response body did not match the expected prefix"
    );
    assert!(baseline.get("body_bytes").is_none());
    let strategy = &report["strategy"];
    assert_eq!(strategy["status"], 200);
    assert_eq!(strategy["body_bytes"], EXPECTED_BODY_PREFIX.len());
    assert_eq!(strategy["error"], Value::Null);
    assert!(strategy.get("failure_reason").is_none());
    let serialized = report.to_string();
    for private in [
        EXPECTED_BODY_PREFIX,
        "fixture-",
        "prefix-private-tail",
        "unrelated-private-body",
    ] {
        assert!(
            !serialized.contains(private),
            "body data leaked into {transport} report"
        );
    }
}

#[derive(Clone, Copy)]
struct RangeReply {
    status: u16,
    content_range: Option<&'static str>,
    tail: &'static [u8],
}

impl RangeReply {
    fn response(self) -> http::response::Builder {
        let response = http::Response::builder().status(self.status);
        if let Some(content_range) = self.content_range {
            response.header(http::header::CONTENT_RANGE, content_range)
        } else {
            response
        }
    }
}

#[tokio::test]
async fn anti_dpi_probe_checks_get_ranges_over_https_http2_and_http3() {
    const EXACT: RangeReply = RangeReply {
        status: 206,
        content_range: Some("bytes 19-26/64"),
        tail: b"ge-ok",
    };
    let tcp = [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    let (_, tls, tcp_ca) = tls_pair();
    let h2_tls = http2_acceptor(&tls);
    let (h3_baseline, h3_baseline_ca) = http3::origin();
    let (h3_strategy, h3_strategy_ca) = http3::origin();
    let reservations = [
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let socks = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let tcp_targets = tcp.each_ref().map(|socket| socket.local_addr().unwrap());
    let h3_targets = [
        h3_baseline.local_addr().unwrap(),
        h3_strategy.local_addr().unwrap(),
    ];
    let config = (0..2)
        .map(|i| {
            json!({
                "address": socks[i], "protocol": {"type": "socks"}, "sniff": false,
                "rules": [
                    {"conditions": {"network": "tcp"}, "override_address": tcp_targets[i]},
                    {"conditions": {"network": "udp"}, "override_address": h3_targets[i]},
                ],
            })
        })
        .collect();
    let (directory, _process) = start_proxy(Value::Array(config), reservations).await;
    let tcp_ca_path = directory.path().join("trusted-tcp.pem");
    std::fs::write(&tcp_ca_path, tcp_ca).unwrap();
    let h3_ca_path = directory.path().join("trusted-http3.pem");
    std::fs::write(&h3_ca_path, format!("{h3_baseline_ca}\n{h3_strategy_ca}")).unwrap();
    let target = format!(
        "https://{PROTECTED}:{}/range?mode=probe",
        tcp_targets[0].port()
    );

    for (transport, flags, wrong, phase) in [
        (
            "https",
            &[][..],
            RangeReply {
                status: 200,
                content_range: None,
                ..EXACT
            },
            "http_headers",
        ),
        (
            "http2",
            &["--http2"][..],
            RangeReply {
                content_range: Some("bytes 20-27/64"),
                ..EXACT
            },
            "http_headers",
        ),
        (
            "http3",
            &["--http3"][..],
            RangeReply {
                tail: b"ge-o",
                ..EXACT
            },
            "http_body",
        ),
    ] {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
        command
            .args([
                "probe-anti-dpi",
                "--get",
                "--range",
                "19-26",
                "--expect-body-prefix",
                "range-",
            ])
            .args(flags)
            .arg(&target)
            .args(socks.map(|address| address.to_string()))
            .arg(if transport == "http3" {
                &h3_ca_path
            } else {
                &tcp_ca_path
            })
            .kill_on_drop(true);
        let [baseline_done, strategy_done] = [Notify::new(), Notify::new()];
        let serve = async {
            if transport == "http3" {
                tokio::join!(
                    serve_http3_range(&h3_baseline, wrong, &baseline_done),
                    serve_http3_range(&h3_strategy, EXACT, &strategy_done),
                );
            } else {
                let h2 = transport == "http2";
                let acceptor = if h2 { &h2_tls } else { &tls };
                tokio::join!(
                    serve_tcp_range(&tcp[0], acceptor, h2, wrong, &baseline_done),
                    serve_tcp_range(&tcp[1], acceptor, h2, EXACT, &strategy_done),
                );
            }
        };
        let (output, ()) = timeout(Duration::from_secs(12), async {
            tokio::join!(
                notify_probe_done(
                    notify_probe_done(command.output(), &baseline_done),
                    &strategy_done
                ),
                serve,
            )
        })
        .await
        .unwrap_or_else(|_| panic!("{transport} range comparison did not finish"));
        let report = read_probe_cli_report(output.unwrap(), 0);
        assert_eq!(report["transport"], transport);
        let rejected = &report["baseline"];
        assert_eq!(rejected["status"], wrong.status);
        assert_eq!(rejected["failed_phase"], phase);
        assert_eq!(rejected["failure_reason"], "range_mismatch");
        assert!(rejected.get("body_bytes").is_none());
        let accepted = &report["strategy"];
        assert_eq!(accepted["status"], 206);
        assert_eq!(accepted["body_bytes"], 8);
        assert_eq!(accepted["error"], Value::Null);
        assert!(accepted.get("failed_phase").is_none());
        assert!(accepted.get("failure_reason").is_none());
    }

    let (tcp_baseline, tcp_strategy, udp_baseline, udp_strategy) = tokio::join!(
        timeout(QUIET_WINDOW, tcp[0].accept()),
        timeout(QUIET_WINDOW, tcp[1].accept()),
        timeout(QUIET_WINDOW, h3_baseline.accept()),
        timeout(QUIET_WINDOW, h3_strategy.accept()),
    );
    assert!(tcp_baseline.is_err() && tcp_strategy.is_err());
    assert!(udp_baseline.is_err() && udp_strategy.is_err());
}

fn assert_range_request<B>(request: &http::Request<B>) {
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(
        request.uri().path_and_query().unwrap().as_str(),
        "/range?mode=probe"
    );
    let header = request.headers().get_all(http::header::RANGE);
    assert_eq!(header.iter().count(), 1);
    assert_eq!(header.iter().next().unwrap(), "bytes=19-26");
}

async fn serve_tcp_range(
    origin: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
    h2: bool,
    reply: RangeReply,
    done: &Notify,
) {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::{
        convert::Infallible,
        future::ready,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    let (tcp, _) = origin.accept().await.unwrap();
    let mut tls = acceptor.accept(tcp).await.unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let requests = Arc::clone(&count);
    let service = hyper::service::service_fn(move |request| {
        assert_eq!(requests.fetch_add(1, Ordering::Relaxed), 0);
        assert_range_request(&request);
        let chunks = [b"ran".as_slice(), reply.tail].map(|bytes| {
            Ok::<_, Infallible>(hyper::body::Frame::data(bytes::Bytes::from_static(bytes)))
        });
        let body = http_body_util::StreamBody::new(futures::stream::iter(chunks));
        ready(Ok::<_, Infallible>(reply.response().body(body).unwrap()))
    });
    let exchange = async {
        let io = TokioIo::new(&mut tls);
        if h2 {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
        } else {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await
        }
    };
    let outcome = tokio::select! {
        () = done.notified() => None,
        _outcome = exchange => { done.notified().await; Some(_outcome) }
    };
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "range origin result: {outcome:?}"
    );
}

async fn serve_http3_range(origin: &quinn::Endpoint, reply: RangeReply, done: &Notify) {
    let connection = origin.accept().await.unwrap().await.unwrap();
    let mut driver = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let request = driver.accept().await.unwrap().unwrap();
    let (request, mut response) = request.resolve_request().await.unwrap();
    assert_range_request(&request);
    response
        .send_response(reply.response().body(()).unwrap())
        .await
        .unwrap();
    for bytes in [b"ran".as_slice(), reply.tail] {
        response
            .send_data(bytes::Bytes::from_static(bytes))
            .await
            .unwrap();
    }
    response.finish().await.unwrap();
    done.notified().await;
}

async fn forward_control(listener: TcpListener, upstream: SocketAddr, eof: oneshot::Sender<()>) {
    let (socket, _) = listener.accept().await.unwrap();
    let upstream = TcpStream::connect(upstream).await.unwrap();
    let (mut client_read, mut client_write) = socket.into_split();
    let (mut server_read, mut server_write) = upstream.into_split();
    tokio::join!(
        async {
            tokio::io::copy(&mut client_read, &mut server_write)
                .await
                .unwrap();
            let _ = eof.send(());
            server_write.shutdown().await.unwrap();
        },
        async {
            tokio::io::copy(&mut server_read, &mut client_write)
                .await
                .unwrap();
            client_write.shutdown().await.unwrap();
        },
    );
}

#[tokio::test]
async fn anti_dpi_probe_api_drop_closes_control_and_releases_native_outbound() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": {"strategy": "quic_initial_repeat"}}}},
        {
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "rules": [{
                "conditions": {"network": "udp"},
                "anti_dpi": "repeat",
                "override_address": silent.local_addr().unwrap(),
            }],
        },
    ]);
    let (_directory, _process) = start_proxy(config, [reservation]).await;
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let baseline = control.local_addr().unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (closed, observed_eof) = oneshot::channel();
    let relay = AbortOnDropHandle::new(tokio::spawn(forward_control(control, proxy_addr, closed)));
    let target = format!(
        "https://{PROTECTED}:{}/cancel",
        silent.local_addr().unwrap().port()
    );
    let mut probe = Box::pin(compare(ProbeRequest {
        target: &target,
        baseline,
        strategy: second.local_addr().unwrap(),
        transport: Transport::Http3,
        get_body: true,
        ca_pem: None,
    }));
    let peer = timeout(Duration::from_secs(3), async {
        tokio::select! {
            _peer = observe_initial_repeat(&silent) => _peer,
            _ = probe.as_mut() => panic!("the in-flight comparison completed before cancellation"),
        }
    })
    .await
    .expect("the public comparison did not start a QUIC handshake");
    let native_bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, peer.port()));
    let error = UdpSocket::bind(native_bind).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AddrInUse);

    drop(probe);
    timeout(Duration::from_secs(1), observed_eof)
        .await
        .expect("SOCKS control still open after dropping comparison future")
        .unwrap();
    let _released = bind_after_release(native_bind).await;
    assert!(
        timeout(QUIET_WINDOW, second.accept()).await.is_err(),
        "cancelled comparison opened the second route"
    );
    timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap();
}

async fn accept_probe_udp_associate(listener: &TcpListener) -> TcpStream {
    let mut control = accept_probe_greeting(listener).await;
    control.write_all(&[5, 0]).await.unwrap();

    let (address_type, hint_len) = if listener.local_addr().unwrap().is_ipv4() {
        (1, 6)
    } else {
        (4, 18)
    };
    let mut request = [0; 4];
    control.read_exact(&mut request).await.unwrap();
    assert_eq!(request, [5, 3, 0, address_type]);
    let mut hint = [0; 18];
    control.read_exact(&mut hint[..hint_len]).await.unwrap();
    assert_eq!(
        hint, [0; 18],
        "UDP ASSOCIATE source hint must be unspecified"
    );
    control
}

async fn reply_to_probe_udp_associate(control: &mut TcpStream, relay_addr: SocketAddr) {
    let mut reply = vec![5, 0, 0];
    match relay_addr {
        SocketAddr::V4(address) => {
            reply.push(1);
            reply.extend_from_slice(&address.ip().octets());
        }
        SocketAddr::V6(address) => {
            reply.push(4);
            reply.extend_from_slice(&address.ip().octets());
        }
    }
    reply.extend_from_slice(&relay_addr.port().to_be_bytes());
    control.write_all(&reply).await.unwrap();
}

const DISCOVERY_TRAFFIC: SocksTraffic = SocksTraffic {
    tcp_sent_bytes: 13,
    tcp_received_bytes: 12,
    udp_sent_bytes: 84,
    udp_received_bytes: 84,
};

async fn serve_single_discovery(listener: &TcpListener, relay: &UdpSocket, target: SocketAddr) {
    let mut control = accept_probe_udp_associate(listener).await;
    reply_to_probe_udp_associate(&mut control, relay.local_addr().unwrap()).await;
    let mut buffer = [0; 128];
    let (length, peer) = relay.recv_from(&mut buffer).await.unwrap();
    let destination = SocksDestination::Ip(target);
    let request = voice_ip_discovery_request();
    assert_eq!(
        &buffer[..length],
        encode_udp_datagram(&destination, &request).unwrap()
    );
    let response = voice_ip_discovery_response(&request, peer);
    let response = encode_udp_datagram(&destination, &response).unwrap();
    relay.send_to(&response, peer).await.unwrap();
    assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
}

async fn assert_single_discovery_quiet(listener: &TcpListener, relay: &UdpSocket) {
    let mut buffer = [0; 128];
    let (control, udp) = tokio::join!(
        timeout(QUIET_WINDOW, listener.accept()),
        timeout(QUIET_WINDOW, relay.recv_from(&mut buffer))
    );
    assert!(
        control.is_err(),
        "single probe opened another SOCKS connection"
    );
    assert!(udp.is_err(), "single probe sent another Discovery datagram");
}

#[tokio::test]
async fn anti_dpi_single_probe_api_reaches_discord_discovery_once() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = relay.local_addr().unwrap();
    let request = SingleDiscordDiscoveryProbeRequest {
        target,
        ssrc: DISCOVERY_SSRC,
        socks: listener.local_addr().unwrap(),
    };
    let (report, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            probe_discord_discovery_with_timeout(request, Duration::from_secs(3)),
            serve_single_discovery(&listener, &relay, target)
        )
    })
    .await
    .expect("single Discord Discovery probe did not finish");
    let report = report.unwrap();
    assert_eq!(report.transport, "discord_discovery");
    assert!(report.sample.reachable);
    assert!(report.sample.error.is_none());
    assert!(report.sample.failed_phase.is_none());
    assert!(report.sample.failure_reason.is_none());
    assert!(json!(&report.sample).get("failure_reason").is_none());
    assert_eq!(report.sample.socks_traffic, DISCOVERY_TRAFFIC);
    assert_single_discovery_quiet(&listener, &relay).await;
}

#[tokio::test]
async fn anti_dpi_probe_api_drop_closes_discord_discovery_control() {
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = relay.local_addr().unwrap();
    let mut probe = Box::pin(compare_discord_discovery(DiscordDiscoveryProbeRequest {
        target,
        ssrc: DISCOVERY_SSRC,
        baseline: first.local_addr().unwrap(),
        strategy: second.local_addr().unwrap(),
    }));
    let receive = async {
        let mut control = accept_probe_udp_associate(&first).await;
        reply_to_probe_udp_associate(&mut control, target).await;
        let expected =
            encode_udp_datagram(&SocksDestination::Ip(target), &voice_ip_discovery_request())
                .unwrap();
        let mut buffer = [0; 128];
        let (length, peer) = relay.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer.ip(), target.ip());
        assert_eq!(&buffer[..length], expected.as_slice());
        control
    };
    let mut control = timeout(Duration::from_secs(3), async {
        tokio::select! {
            _control = receive => _control,
            _ = probe.as_mut() => panic!("the Discovery comparison completed before cancellation"),
        }
    })
    .await
    .expect("the public comparison did not send a Discovery request");

    drop(probe);
    let mut buffer = [0; 1];
    let length = timeout(Duration::from_secs(2), control.read(&mut buffer))
        .await
        .expect("SOCKS control still open after dropping the Discovery comparison")
        .unwrap();
    assert_eq!(length, 0);
    assert!(
        timeout(QUIET_WINDOW, second.accept()).await.is_err(),
        "cancelled Discovery comparison opened the second route"
    );
}

async fn close_probe_control_after_initial(listener: &TcpListener, relay: &UdpSocket) -> u64 {
    let mut control = accept_probe_udp_associate(listener).await;
    let relay_addr = relay.local_addr().unwrap();
    reply_to_probe_udp_associate(&mut control, relay_addr).await;

    let mut datagram = [0; 2048];
    let (length, peer) = relay.recv_from(&mut datagram).await.unwrap();
    assert_eq!(peer.ip(), relay_addr.ip());
    assert_ne!(peer.port(), 0);
    assert!(length >= 10 + 1200, "QUIC Initial was too short: {length}");
    let target_port = 4433_u16.to_be_bytes();
    assert_eq!(
        &datagram[..10],
        &[0, 0, 0, 1, 127, 0, 0, 1, target_port[0], target_port[1]]
    );
    assert_eq!(datagram[10] & 0xf0, 0xc0);
    assert_eq!(&datagram[11..15], &[0, 0, 0, 1]);
    control.shutdown().await.unwrap();
    length as u64
}

fn assert_probe_control_eof(sample: &Sample, tcp_sent: u64, tcp_received: u64, udp_sent: u64) {
    assert_eq!(sample.failed_phase, Some(Phase::QuicHandshake));
    assert_eq!(sample.failure_reason, Some(FailureReason::ConnectionClosed));
    assert_eq!(json!(sample)["failure_reason"], "connection_closed");
    assert_eq!(sample.status, None);
    assert_eq!(sample.body_bytes, None);
    assert_eq!(
        sample.error.as_deref(),
        Some("SOCKS UDP association control connection closed")
    );
    assert!(sample.elapsed_ms < 5000, "{sample:?}");
    assert_eq!(sample.socks_traffic.tcp_sent_bytes, tcp_sent);
    assert_eq!(sample.socks_traffic.tcp_received_bytes, tcp_received);
    assert!(
        sample.socks_traffic.udp_sent_bytes >= udp_sent,
        "{sample:?}"
    );
    assert_eq!(sample.socks_traffic.udp_received_bytes, 0);
}

#[tokio::test]
async fn anti_dpi_probe_api_reports_http3_control_eof_after_initial() {
    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    // Keep the UDP relay bound until both samples complete. Only the TCP
    // control connection closes, so a UDP ICMP error cannot explain the result.
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reject_strategy = async {
        let mut control = accept_probe_udp_associate(&strategy).await;
        control
            .write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
    };
    let request = ProbeRequest {
        target: "https://127.0.0.1:4433/",
        baseline: baseline.local_addr().unwrap(),
        strategy: strategy.local_addr().unwrap(),
        transport: Transport::Http3,
        get_body: true,
        ca_pem: None,
    };
    let (report, first_datagram, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            compare(request),
            close_probe_control_after_initial(&baseline, &relay),
            reject_strategy
        )
    })
    .await
    .expect("HTTP/3 comparison with a closing SOCKS relay did not finish");
    let report = report.unwrap();

    assert_eq!(report.transport, Transport::Http3);
    assert_probe_control_eof(&report.baseline, 13, 12, first_datagram);
    assert_eq!(report.strategy.failed_phase, Some(Phase::SocksHandshake));
    assert_eq!(
        report.strategy.failure_reason,
        Some(FailureReason::SocksRejected)
    );
    assert_eq!(
        report.strategy.error.as_deref(),
        Some("SOCKS UDP ASSOCIATE failed ([05, 02, 00])")
    );
    assert_eq!(
        report.strategy.socks_traffic,
        SocksTraffic {
            tcp_sent_bytes: 13,
            tcp_received_bytes: 5,
            ..Default::default()
        }
    );

    let malformed = async {
        let mut control = accept_probe_greeting(&strategy).await;
        control.write_all(&[4, 0xff]).await.unwrap();
        assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
    };
    let request = SingleProbeRequest {
        target: "https://127.0.0.1:4433/",
        socks: strategy.local_addr().unwrap(),
        transport: Transport::Http3,
        get_body: true,
        ca_pem: None,
    };
    let (report, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(probe(request), malformed)
    })
    .await
    .expect("HTTP/3 probe did not report its malformed SOCKS greeting");
    let sample = report.unwrap().sample;
    assert_eq!(sample.failed_phase, Some(Phase::SocksHandshake));
    assert_eq!(sample.failure_reason, Some(FailureReason::Failed));
}

#[tokio::test]
async fn anti_dpi_probe_api_uses_http3_relay_family_for_udp() {
    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("[::1]:0").await.unwrap();
    let v6_relay = UdpSocket::bind("[::1]:0").await.unwrap();
    let v4_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let request = ProbeRequest {
        target: "https://127.0.0.1:4433/",
        baseline: baseline.local_addr().unwrap(),
        strategy: strategy.local_addr().unwrap(),
        transport: Transport::Http3,
        get_body: true,
        ca_pem: None,
    };
    let (report, baseline_datagram, strategy_datagram) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            compare(request),
            close_probe_control_after_initial(&baseline, &v6_relay),
            close_probe_control_after_initial(&strategy, &v4_relay)
        )
    })
    .await
    .expect("HTTP/3 comparison with cross-family SOCKS relays did not finish");
    let report = report.unwrap();

    assert_eq!(report.transport, Transport::Http3);
    assert_probe_control_eof(&report.baseline, 13, 24, baseline_datagram);
    assert_probe_control_eof(&report.strategy, 25, 12, strategy_datagram);
}

#[tokio::test]
async fn anti_dpi_probe_api_rejects_bad_requests_before_connecting() {
    let [baseline, strategy] = [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    let baseline_addr = baseline.local_addr().unwrap();
    let strategy_addr = strategy.local_addr().unwrap();
    let target = "https://protected.test/";
    let request = |target, strategy| ProbeRequest {
        target,
        baseline: baseline_addr,
        strategy,
        transport: Transport::Https,
        get_body: false,
        ca_pem: None,
    };
    for (target, candidate) in [
        ("http://protected.test/", strategy_addr),
        ("https://test@protected.test/", strategy_addr),
        ("https://protected.test:0/", strategy_addr),
        ("https://-protected.test/", strategy_addr),
        (target, baseline_addr),
        (target, SocketAddr::new(strategy_addr.ip(), 0)),
        (
            target,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, strategy_addr.port())),
        ),
    ] {
        let error = timeout(Duration::from_secs(2), compare(request(target, candidate)))
            .await
            .expect("invalid request did not fail in preflight")
            .expect_err("invalid request was accepted");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
    for duration in [Duration::ZERO, Duration::from_millis(30_001)] {
        let error = timeout(
            Duration::from_secs(2),
            compare_with_timeout(request(target, strategy_addr), duration),
        )
        .await
        .expect("invalid timeout did not fail in preflight")
        .expect_err("invalid timeout was accepted");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let error = timeout(
            Duration::from_secs(2),
            compare_discord_discovery_with_timeout(
                DiscordDiscoveryProbeRequest {
                    target: baseline_addr,
                    ssrc: DISCOVERY_SSRC,
                    baseline: baseline_addr,
                    strategy: strategy_addr,
                },
                duration,
            ),
        )
        .await
        .expect("invalid Discord timeout did not fail in preflight")
        .expect_err("invalid Discord timeout was accepted");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
    let single = |target, socks, transport| SingleProbeRequest {
        target,
        socks,
        transport,
        get_body: false,
        ca_pem: None,
    };
    let unspecified = SocketAddr::from((Ipv4Addr::UNSPECIFIED, baseline_addr.port()));
    let zero_port = SocketAddr::new(baseline_addr.ip(), 0);
    for (target, socks, transport) in [
        ("http://protected.test/", baseline_addr, Transport::Https),
        ("https://protected.test:0/", baseline_addr, Transport::Http2),
        ("https://-protected.test/", baseline_addr, Transport::Http3),
        (target, zero_port, Transport::Https),
        (target, unspecified, Transport::Http3),
    ] {
        let error = timeout(
            Duration::from_secs(2),
            probe(single(target, socks, transport)),
        )
        .await
        .expect("invalid single probe did not fail in preflight")
        .expect_err("invalid single probe was accepted");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
    let error = probe_with_timeout(
        single(target, baseline_addr, Transport::Http3),
        Duration::ZERO,
    )
    .await
    .expect_err("invalid single probe timeout was accepted");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let error = timeout(
        Duration::from_secs(2),
        probe_discord_discovery(SingleDiscordDiscoveryProbeRequest {
            target: baseline_addr,
            ssrc: DISCOVERY_SSRC,
            socks: unspecified,
        }),
    )
    .await
    .expect("invalid Discord single probe did not fail in preflight")
    .expect_err("invalid Discord single probe was accepted");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let connected = timeout(QUIET_WINDOW, async {
        tokio::select! {
            _ = baseline.accept() => "baseline",
            _ = strategy.accept() => "strategy",
        }
    })
    .await;
    assert!(
        connected.is_err(),
        "invalid request opened a route: {connected:?}"
    );
}

async fn accept_probe_greeting(listener: &TcpListener) -> TcpStream {
    let (mut control, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 3];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    control
}

fn read_probe_cli_report(output: std::process::Output, expected_exit: i32) -> Value {
    assert_eq!(output.status.code(), Some(expected_exit), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    serde_json::from_str(stdout).unwrap()
}

#[tokio::test]
async fn anti_dpi_single_probe_cli_reports_one_sample_and_uses_documented_exit_codes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = listener.local_addr().unwrap().to_string();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = relay.local_addr().unwrap();
    let target_arg = target.to_string();
    let ssrc = DISCOVERY_SSRC.to_string();
    let command = |args: &[&str]| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
        command
            .args(["probe-anti-dpi", "--single"])
            .args(args)
            .kill_on_drop(true);
        command
    };
    let mut discovery = command(&["--discord-discovery", &target_arg, &ssrc, &socks]);
    let (output, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            discovery.output(),
            serve_single_discovery(&listener, &relay, target)
        )
    })
    .await
    .expect("single Discovery command did not finish");
    let report = read_probe_cli_report(output.unwrap(), 0);
    let elapsed = report["sample"]["elapsed_ms"].as_u64().unwrap();
    assert_eq!(
        report,
        json!({
            "transport": "discord_discovery", "sample": {
                "reachable": true, "elapsed_ms": elapsed, "error": null,
                "socks_traffic": DISCOVERY_TRAFFIC,
            },
        })
    );
    assert_single_discovery_quiet(&listener, &relay).await;

    let mut https = command(&["https://127.0.0.1:4433/", &socks]);
    let (output, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(https.output(), async {
            let mut control = accept_probe_greeting(&listener).await;
            control.write_all(&[5, 0xff]).await.unwrap();
            assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
        })
    })
    .await
    .expect("single HTTPS command did not report its SOCKS rejection");
    let report = read_probe_cli_report(output.unwrap(), 1);
    let elapsed = report["sample"]["elapsed_ms"].as_u64().unwrap();
    assert_eq!(
        report,
        json!({
            "transport": "https", "sample": {
                "status": null, "elapsed_ms": elapsed, "error": "SOCKS server rejected auth method",
                "failed_phase": "socks_handshake", "failure_reason": "socks_rejected", "socks_traffic": {
                    "tcp_sent_bytes": 3, "tcp_received_bytes": 2,
                    "udp_sent_bytes": 0, "udp_received_bytes": 0,
                },
            },
        })
    );

    let output = timeout(
        Duration::from_secs(5),
        command(&["--discord-discovery", &target_arg, &ssrc, &socks, &socks]).output(),
    )
    .await
    .expect("invalid single command did not exit")
    .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(output.stderr, b"Anti-DPI probe: expected --single [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <socks>\n");
    assert!(
        timeout(QUIET_WINDOW, listener.accept()).await.is_err(),
        "single probe used another SOCKS connection"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn anti_dpi_probe_cli_ctrl_c_closes_live_control_without_a_report() {
    assert_probe_cli_interrupted(|pid| {
        let pid = libc::pid_t::try_from(pid).unwrap();
        assert!(pid > 0);
        // The fixture owns this live child, and a positive PID targets only that process.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
    })
    .await;
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires a Windows console session and private process job"]
async fn anti_dpi_probe_cli_ctrl_c_closes_live_control_without_a_report() {
    super::windows_console::run_probe_worker().await;
}

#[cfg(any(unix, windows))]
pub(super) async fn assert_probe_cli_interrupted(signal: impl FnOnce(u32)) {
    use std::process::Stdio;

    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([
            "probe-anti-dpi",
            "--timeout-ms",
            "20000",
            "https://127.0.0.1:4433/",
            &baseline.local_addr().unwrap().to_string(),
            &strategy.local_addr().unwrap().to_string(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut control = timeout(Duration::from_secs(3), accept_probe_greeting(&baseline))
        .await
        .expect("probe did not start its baseline SOCKS handshake");
    // Keep the baseline handshake pending until the owned process receives Ctrl+C.
    assert!(child.try_wait().unwrap().is_none());
    signal(child.id().unwrap());
    let received = timeout(Duration::from_secs(3), control.read(&mut [0]))
        .await
        .expect("baseline SOCKS control stayed open after Ctrl+C")
        .unwrap();
    assert_eq!(received, 0);

    let output = timeout(Duration::from_secs(3), child.wait_with_output())
        .await
        .expect("interrupted probe did not exit")
        .unwrap();
    assert_eq!(output.status.code(), Some(130), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(output.stderr, b"Anti-DPI probe: interrupted\n");
    assert!(
        timeout(QUIET_WINDOW, strategy.accept()).await.is_err(),
        "interrupted probe opened its strategy route"
    );
}

async fn observe_stalled_probe_routes(baseline: &TcpListener, strategy: &TcpListener) {
    let mut control = accept_probe_greeting(baseline).await;
    let mut buffer = [0];
    timeout(Duration::from_secs(3), async {
        // The baseline sends a partial reply and the strategy stays silent.
        // Both must close on their own deadline.
        control.write_all(&[5]).await.unwrap();
        assert_eq!(control.read(&mut buffer).await.unwrap(), 0);
        let mut control = accept_probe_greeting(strategy).await;
        assert_eq!(control.read(&mut buffer).await.unwrap(), 0);
    })
    .await
    .expect("stalled SOCKS attempts did not close on their configured deadlines");
}

fn assert_probe_deadline(elapsed_ms: u64) {
    assert!(
        elapsed_ms >= PROBE_DEADLINE_MS - 2,
        "attempt stopped early at {elapsed_ms} ms"
    );
}

fn stalled_socks_traffic(tcp_received_bytes: u64) -> SocksTraffic {
    SocksTraffic {
        tcp_sent_bytes: 3,
        tcp_received_bytes,
        ..Default::default()
    }
}

#[tokio::test]
async fn anti_dpi_probe_api_uses_an_independent_timeout_for_each_route() {
    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let baseline_addr = baseline.local_addr().unwrap();
    let strategy_addr = strategy.local_addr().unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    timeout(Duration::from_secs(4), async {
        for transport in [Transport::Https, Transport::Http3] {
            let request = ProbeRequest {
                target: "https://127.0.0.1/",
                baseline: baseline_addr,
                strategy: strategy_addr,
                transport,
                get_body: false,
                ca_pem: None,
            };
            let (report, ()) = tokio::join!(
                compare_with_timeout(request, PROBE_DEADLINE),
                observe_stalled_probe_routes(&baseline, &strategy),
            );
            let report = report.unwrap();
            assert_eq!(report.transport, transport);
            for (sample, received) in [(report.baseline, 1), (report.strategy, 0)] {
                assert_eq!(sample.failed_phase, Some(Phase::SocksHandshake));
                assert_eq!(sample.failure_reason, Some(FailureReason::Deadline));
                assert!(sample.error.is_some());
                assert_eq!(sample.status, None);
                assert_probe_deadline(sample.elapsed_ms);
                assert_eq!(sample.socks_traffic, stalled_socks_traffic(received));
            }
        }

        let request = DiscordDiscoveryProbeRequest {
            target: target.local_addr().unwrap(),
            ssrc: DISCOVERY_SSRC,
            baseline: baseline_addr,
            strategy: strategy_addr,
        };
        let (report, ()) = tokio::join!(
            compare_discord_discovery_with_timeout(request, PROBE_DEADLINE),
            observe_stalled_probe_routes(&baseline, &strategy),
        );
        let report = report.unwrap();
        for (sample, received) in [(report.baseline, 1), (report.strategy, 0)] {
            assert_eq!(
                sample.failed_phase,
                Some(DiscordDiscoveryPhase::SocksHandshake)
            );
            assert_eq!(sample.failure_reason, Some(FailureReason::Deadline));
            assert!(sample.error.is_some());
            assert!(!sample.reachable);
            assert_probe_deadline(sample.elapsed_ms);
            assert_eq!(sample.socks_traffic, stalled_socks_traffic(received));
        }
    })
    .await
    .expect("manual comparison did not finish within the configured budgets");
}

#[tokio::test]
async fn anti_dpi_probe_cli_applies_timeout_to_both_discord_attempts() {
    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args([
            "probe-anti-dpi",
            "--timeout-ms",
            &PROBE_DEADLINE_MS.to_string(),
            "--discord-discovery",
            &target.local_addr().unwrap().to_string(),
            &DISCOVERY_SSRC.to_string(),
            &baseline.local_addr().unwrap().to_string(),
            &strategy.local_addr().unwrap().to_string(),
        ])
        .kill_on_drop(true);
    let (output, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            command.output(),
            observe_stalled_probe_routes(&baseline, &strategy),
        )
    })
    .await
    .expect("manual probe CLI did not finish");
    let output = output.unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["transport"], "discord_discovery");
    for (name, received) in [("baseline", 1), ("strategy", 0)] {
        let sample = &report[name];
        assert_eq!(sample["reachable"], false);
        assert_eq!(sample["failed_phase"], "socks_handshake");
        assert_eq!(sample["failure_reason"], "deadline");
        assert!(sample["error"].is_string());
        assert_probe_deadline(sample["elapsed_ms"].as_u64().unwrap());
        assert_eq!(
            sample["socks_traffic"],
            json!(stalled_socks_traffic(received))
        );
    }
}
