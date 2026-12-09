use std::{io::ErrorKind, net::SocketAddr, path::Path, process::Output, time::Duration};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::time::timeout;

use super::{ORDINARY, PROTECTED, Process, replace_config, socks_connection};

async fn run_config(mode: &str, path: &Path) -> Output {
    timeout(
        Duration::from_secs(8),
        Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .arg(mode)
            .arg(path)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap_or_else(|_| panic!("the {mode} command did not exit"))
    .unwrap()
}

#[tokio::test]
async fn anti_dpi_startup_rejects_explicitly_incompatible_rule_transports() {
    // Holding the configured port makes an attempt to bind distinguishable
    // from a transport validation error in the normal startup command.
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let mut config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "split": {"strategy": "tls_record_split"},
            "http": {"strategy": "http_host_case", "trim_host_ows": true},
            "repeat": {"strategy": "quic_initial_repeat"},
        }}},
        {"client_group": "tcp-direct", "client_chain": "direct", "anti_dpi": "split"},
        {"client_group": "dual-direct", "client_chain": "direct", "anti_dpi": {"tcp": "split", "udp": "repeat"}},
        {"client_group": "strict-http", "client_chain": "direct",
         "anti_dpi": {"tcp": {"http": "http", "unmatched": "reject"}}},
        {"client_group": "strict-quic", "client_chain": "direct",
         "anti_dpi": {"udp": {"quic": "repeat", "unmatched": "reject"}}},
        {"address": address, "protocol": {"type": "socks"}, "sniff": false, "rules": []},
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let mismatches = [
        (
            json!({"conditions": {"network": "udp"}, "anti_dpi": "split", "client_chain": "direct"}),
            "anti_dpi TCP profile is incompatible with a UDP-only rule",
        ),
        (
            json!({"conditions": {"protocol": "quic"}, "client_chain": "tcp-direct"}),
            "anti_dpi TCP profile is incompatible with a UDP-only rule",
        ),
        (
            json!({"conditions": {"network": "tcp"}, "anti_dpi": "repeat", "client_chain": "direct"}),
            "anti_dpi UDP profile is incompatible with a TCP-only rule",
        ),
        (
            json!({"conditions": {"protocol": "tls"}, "client_chain": "strict-http"}),
            "anti_dpi strict TCP protocol map rejects every possible match for this rule",
        ),
        (
            json!({"conditions": {"protocol": "discord"}, "client_chain": "strict-quic"}),
            "anti_dpi strict UDP protocol map rejects every possible match for this rule",
        ),
    ];
    for (rule, expected) in mismatches {
        config[5]["rules"] = json!([rule]);
        replace_config(&path, &config);
        for mode in ["check", "--no-reload"] {
            let output = run_config(mode, &path).await;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{mode}: {stdout}\n{stderr}");
            assert!(
                stdout.contains(expected) || stderr.contains(expected),
                "{mode}: {stdout}\n{stderr}"
            );
            assert!(!stdout.contains("Servers ready"), "{mode}: {stdout}");
        }
    }

    config[5]["rules"] = json!([
        {"conditions": {"domain": ["mixed.test"]}, "anti_dpi": "split", "client_chain": "direct"},
        {"conditions": {"protocol": "http"}, "client_chain": "strict-http"},
        {"conditions": {"protocol": "quic"}, "client_chain": "strict-quic"},
        {"conditions": {"network": "tcp"}, "client_chain": "dual-direct"},
        {"conditions": {"network": "udp"}, "client_chain": "dual-direct"},
    ]);
    replace_config(&path, &config);
    let valid = run_config("check", &path).await;
    assert!(valid.status.success(), "{valid:?}");
    drop(reservation);
}

#[tokio::test]
async fn anti_dpi_rejects_udp_with_a_tcp_profile_without_falling_through() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let protected = SocketAddr::from(([127, 0, 0, 1], 443));
    let ordinary = SocketAddr::from(([127, 0, 0, 1], 444));
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {"split": {"strategy": "tls_record_split"}}}},
        {
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                {
                    "conditions": {"destination_port": [protected.port()]},
                    "anti_dpi": "split",
                    "override_address": origin_addr,
                },
                {
                    "conditions": {"network": "udp"},
                    "override_address": origin_addr,
                },
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    let setup_timeout = Duration::from_secs(3);
    let association = timeout(
        setup_timeout,
        Socks5UdpAssociation::connect("127.0.0.1", proxy_addr.port()),
    )
    .await
    .expect("SOCKS UDP association setup timed out")
    .unwrap();
    let observation_window = Duration::from_secs(1);
    let mut buffer = [0; 64];
    let (reply, delivery) = tokio::join!(
        association.send_to_with_timeout(
            SocksDestination::Ip(protected),
            b"protected",
            observation_window,
        ),
        timeout(observation_window, origin.recv_from(&mut buffer)),
    );
    assert!(
        delivery.is_err(),
        "the protected packet reached the Direct origin: {delivery:?}"
    );
    assert_eq!(reply.unwrap_err().kind(), ErrorKind::TimedOut);

    let ordinary_exchange = async {
        let (size, peer) = origin.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..size], b"ordinary");
        origin.send_to(b"accepted", peer).await.unwrap();
    };
    let (reply, ()) = timeout(setup_timeout, async {
        tokio::join!(
            association.send_to_with_timeout(
                SocksDestination::Ip(ordinary),
                b"ordinary",
                setup_timeout,
            ),
            ordinary_exchange,
        )
    })
    .await
    .expect("the ordinary UDP packet did not traverse the Direct rule");
    assert_eq!(reply.unwrap(), b"accepted");
}

#[tokio::test]
async fn anti_dpi_tcp_reports_refused_direct_dial_without_falling_through() {
    // Keep ownership of the refused port throughout the test without listening.
    let refused = TcpSocket::new_v4().unwrap();
    refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let ordinary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "split": {"strategy": "tcp_hostname_split", "points": ["middle"]}
        }}},
        {"address": proxy_addr, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"all": [{"domain": [ORDINARY]}, {"protocol": "tls"}]},
             "action": "block"},
            {"conditions": {"domain": [PROTECTED]}, "anti_dpi": "split",
             "override_address": refused.local_addr().unwrap()},
            {"conditions": {"protocol": "tls"}, "action": "block"},
            {"conditions": {"any_destination": true},
             "override_address": ordinary.local_addr().unwrap()}
        ]},
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(reservation);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    timeout(Duration::from_secs(5), async {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut request = vec![5, 1, 0, 3, PROTECTED.len() as u8];
        request.extend_from_slice(PROTECTED.as_bytes());
        request.extend_from_slice(&443_u16.to_be_bytes());
        // Darwin needs an unbound port for a deterministic localhost refusal.
        #[cfg(target_os = "macos")]
        drop(refused);
        client.write_all(&request).await.unwrap();
        // The earlier TLS rule targets another host, and the later one cannot change this match.
        // The refused dial must report failure before any prefix bytes are sent.
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);

        assert!(
            timeout(Duration::from_millis(100), ordinary.accept())
                .await
                .is_err(),
            "the failed profiled CONNECT dialed the later ordinary route"
        );
        let mut client = socks_connection(proxy_addr, ORDINARY).await;
        client.write_all(b"ordinary").await.unwrap();
        let (mut upstream, _) = ordinary.accept().await.unwrap();
        let mut upload = [0; 8];
        upstream.read_exact(&mut upload).await.unwrap();
        assert_eq!(&upload, b"ordinary");
        upstream.write_all(b"+").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'+');
    })
    .await
    .expect("refused profiled CONNECT or ordinary control did not finish");
}
