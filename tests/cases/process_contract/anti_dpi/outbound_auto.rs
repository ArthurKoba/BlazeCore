use std::{io, net::SocketAddr, time::Duration};

use futures::FutureExt;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::{
    Process, RESPONSE,
    diagnostics::{SECRET, connections_snapshot},
    relay_tls_record, replace_config, tls_pair_for_names, try_socks_connection_at,
};

#[path = "outbound_auto/http3.rs"]
mod http3;
#[path = "outbound_auto/quic_v2.rs"]
mod quic_v2;

const HOST: &str = "localhost";
const USER_REQUEST: &[u8] = b"GET /app HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
const HAS_NETWORK_OBSERVER: bool = cfg!(any(target_os = "linux", windows));

fn config(proxy: SocketAddr, gateway: SocketAddr, dns: SocketAddr, ca: &str) -> Value {
    json!([
        {"pem": "probe-ca", "data": ca},
        {"global_settings": {"anti_dpi_profiles": {
            "rejected": {"strategy": "tls_record_split", "record_split_offsets": [8]},
            "working": {"strategy": "tls_record_split", "record_split_offsets": [4]},
        }}},
        {
            "address": proxy,
            "protocol": {"type": "socks"},
            "dns": {"servers": format!("udp://{dns}"), "hosts": {(HOST): "127.0.0.1"}},
            "rules": [
                {
                    "conditions": {"all": [{"network": "tcp"}, {"destination_port": [gateway.port()]}]},
                    "anti_dpi_auto": {
                        "target": format!("https://{HOST}:{}/probe", gateway.port()),
                        "profiles": ["rejected", "working"],
                        "ca_pem": "probe-ca",
                    },
                },
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [HOST]}]}},
                "block-all",
            ],
        },
    ])
}

async fn request(proxy: SocketAddr, port: u16, connector: &TlsConnector) -> io::Result<Vec<u8>> {
    let stream = try_socks_connection_at(proxy, HOST, port).await?;
    let mut tls = connector.connect(HOST.try_into().unwrap(), stream).await?;
    tls.write_all(USER_REQUEST).await?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await?;
    tls.shutdown().await?;
    Ok(response)
}

async fn serve_request(origin: &TcpListener, acceptor: &TlsAcceptor, path: &str) {
    serve_response(origin, acceptor, path, RESPONSE).await;
}

async fn serve_response(origin: &TcpListener, acceptor: &TlsAcceptor, path: &str, response: &[u8]) {
    let mut tls = accept_request(origin, acceptor, path).await;
    tls.write_all(response).await.unwrap();
    tls.shutdown().await.unwrap();
}

async fn accept_request(
    origin: &TcpListener,
    acceptor: &TlsAcceptor,
    path: &str,
) -> tokio_rustls::server::TlsStream<TcpStream> {
    let (stream, _) = origin.accept().await.unwrap();
    let mut tls = BufReader::new(acceptor.accept(stream).await.unwrap());
    assert_eq!(tls.get_ref().get_ref().1.server_name(), Some(HOST));
    let mut line = String::new();
    tls.read_line(&mut line).await.unwrap();
    assert_eq!(line, format!("GET {path} HTTP/1.1\r\n"));
    loop {
        line.clear();
        assert_ne!(tls.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            return tls.into_inner();
        }
    }
}

fn reserve_controller(config: &mut Value) -> std::net::TcpListener {
    let controller = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    config.as_array_mut().unwrap().push(json!({
        "clash_api_address": controller.local_addr().unwrap(), "secret": SECRET,
    }));
    controller
}

struct SelectionView {
    controller: SocketAddr,
    profile: &'static str,
    outcome: &'static str,
}

impl SelectionView {
    async fn assert_active(self, destination: SocketAddr) {
        let snapshot = connections_snapshot(self.controller).await;
        let destination_port = destination.port().to_string();
        let connection = snapshot["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["metadata"]["destinationPort"] == destination_port)
            .unwrap_or_else(|| panic!("expected a live application flow: {snapshot}"));
        assert_eq!(
            connection["blazecoreAutoSelection"],
            json!({"profile": self.profile, "outcome": self.outcome}),
        );
    }
}

#[tokio::test]
async fn explicit_fallback_follows_authenticated_candidate_exhaustion() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let selected = gateway.local_addr().unwrap();
    let (connector, acceptor, ca) =
        tls_pair_for_names(&[HOST], true, None, &rustls::version::TLS13);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let mut config = config(proxy, selected, dns.local_addr().unwrap(), &ca);
    config[1]["global_settings"]["anti_dpi_profiles"]["rescue"] =
        config[1]["global_settings"]["anti_dpi_profiles"]["working"].clone();
    let auto = &mut config[2]["rules"][0]["anti_dpi_auto"];
    auto["profiles"] = json!(["rejected"]);
    auto["fallback_profile"] = json!("rescue");
    let controller = reserve_controller(&mut config);
    let view = SelectionView {
        controller: controller.local_addr().unwrap(),
        profile: "rescue",
        outcome: "fallback",
    };
    replace_config(&path, &config);
    drop((reservation, controller));
    let mut core = Process::start(&path, &["--no-reload"]);
    core.wait_for("Servers ready").await;

    timeout(Duration::from_secs(8), async {
        let (response, ()) = tokio::join!(request(proxy, selected.port(), &connector), async {
            serve_rejected_probe(&gateway, &origin, &acceptor).await;
            serve_selected_flow(&gateway, &origin, &acceptor, Some(view)).await;
        });
        assert_eq!(response.unwrap(), RESPONSE);

        let (response, ()) = tokio::join!(request(proxy, selected.port(), &connector), async {
            if !HAS_NETWORK_OBSERVER {
                serve_rejected_probe(&gateway, &origin, &acceptor).await;
            }
            serve_selected_flow(&gateway, &origin, &acceptor, None).await;
        });
        assert_eq!(response.unwrap(), RESPONSE);
    })
    .await
    .expect("explicit fallback after candidate exhaustion did not finish");
}

async fn serve_rejected_probe(gateway: &TcpListener, origin: &TcpListener, acceptor: &TlsAcceptor) {
    let (record, ()) = tokio::join!(
        relay_tls_record(gateway, origin.local_addr().unwrap(), false),
        serve_response(
            origin,
            acceptor,
            "/probe",
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\nConnection: close\r\n\r\nNO",
        ),
    );
    assert_eq!(record, 8, "the probe must use the configured candidate");
}

async fn serve_candidate_round(
    gateway: &TcpListener,
    origin: &TcpListener,
    acceptor: &TlsAcceptor,
) {
    let origin_addr = origin.local_addr().unwrap();
    assert_eq!(relay_tls_record(gateway, origin_addr, true).await, 8);
    let (record, ()) = tokio::join!(
        relay_tls_record(gateway, origin_addr, true),
        serve_request(origin, acceptor, "/probe"),
    );
    assert_eq!(record, 4, "the second candidate must reach the HTTPS probe");
}

async fn serve_selected_flow(
    gateway: &TcpListener,
    origin: &TcpListener,
    acceptor: &TlsAcceptor,
    selection: Option<SelectionView>,
) {
    let (record, ()) = tokio::join!(
        relay_tls_record(gateway, origin.local_addr().unwrap(), true),
        async {
            let mut tls = accept_request(origin, acceptor, "/app").await;
            if let Some(selection) = selection {
                selection.assert_active(gateway.local_addr().unwrap()).await;
            }
            tls.write_all(RESPONSE).await.unwrap();
            tls.shutdown().await.unwrap();
        },
    );
    assert_eq!(
        record, 4,
        "application flow must use the four-byte TLS record"
    );
}

async fn check_reloaded_route(
    proxy: SocketAddr,
    gateway: &TcpListener,
    origin: SocketAddr,
    connector: &TlsConnector,
) {
    let port = gateway.local_addr().unwrap().port();
    let (result, record) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            request(proxy, port, connector),
            relay_tls_record(gateway, origin, true)
        )
    })
    .await
    .expect("the reloaded route did not fail promptly after its only probe was rejected");
    assert_eq!(
        record, 8,
        "the reloaded rule must try its current candidate"
    );
    let error = result.expect_err("an unconfirmed profile must not relay the user request");
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::BrokenPipe
        ),
        "expected the route to close, got {error:?}"
    );
    assert!(
        gateway.accept().now_or_never().is_none(),
        "the failed probe must not open another upstream connection"
    );
}

#[tokio::test]
async fn real_https_selects_applied_profile_only_for_the_configured_authority() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ordinary_gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let selected = gateway.local_addr().unwrap();
    let ordinary = ordinary_gateway.local_addr().unwrap();
    let (connector, acceptor, ca) =
        tls_pair_for_names(&[HOST], true, None, &rustls::version::TLS13);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let mut config = config(proxy, selected, dns.local_addr().unwrap(), &ca);
    let controller = reserve_controller(&mut config);
    let view = SelectionView {
        controller: controller.local_addr().unwrap(),
        profile: "working",
        outcome: "verified",
    };
    replace_config(&path, &config);
    drop((reservation, controller));
    let mut core = Process::start(&path, &[]);
    core.wait_for("Servers ready").await;

    timeout(Duration::from_secs(8), async {
        let (response, ()) = tokio::join!(request(proxy, selected.port(), &connector), async {
            serve_candidate_round(&gateway, &origin, &acceptor).await;
            serve_selected_flow(&gateway, &origin, &acceptor, Some(view)).await;
        });
        assert_eq!(response.unwrap(), RESPONSE);

        let (response, ()) = tokio::join!(request(proxy, selected.port(), &connector), async {
            if !HAS_NETWORK_OBSERVER {
                serve_candidate_round(&gateway, &origin, &acceptor).await;
            }
            serve_selected_flow(&gateway, &origin, &acceptor, None).await;
        });
        assert_eq!(response.unwrap(), RESPONSE);

        let (response, record, ()) = tokio::join!(
            request(proxy, ordinary.port(), &connector),
            relay_tls_record(&ordinary_gateway, origin.local_addr().unwrap(), false),
            serve_request(&origin, &acceptor, "/app"),
        );
        assert_eq!(response.unwrap(), RESPONSE);
        assert!(
            record > 8,
            "the other port must get an ordinary TLS connection"
        );
    })
    .await
    .expect("automatic profile selection over local SOCKS did not finish");

    config[2]["rules"][0]["anti_dpi_auto"]["profiles"] = json!(["rejected"]);
    replace_config(&path, &config);
    core.wait_for("Servers ready").await;
    check_reloaded_route(proxy, &gateway, origin.local_addr().unwrap(), &connector).await;
}
