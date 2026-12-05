use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
use blazecore_test_support::test_servers::start_udp_echo_server_with_suffix;
use serde_json::{Value, json};
use tokio::{net::UdpSocket, time::timeout};

use super::Process;
use super::diagnostics::{SECRET, connections_snapshot_after_close};

pub(super) const DISCOVERY_SSRC: u32 = 0x1234_5678;

pub(super) fn voice_ip_discovery_request() -> [u8; 74] {
    let mut packet = [0; 74];
    packet[..2].copy_from_slice(&1u16.to_be_bytes());
    packet[2..4].copy_from_slice(&70u16.to_be_bytes());
    packet[4..8].copy_from_slice(&DISCOVERY_SSRC.to_be_bytes());
    packet
}

async fn assert_echo(association: &Socks5UdpAssociation, packet: &[u8], suffix: &[u8]) {
    let target = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    let response = association
        .send_to_with_timeout(target, packet, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(response, [packet, suffix].concat());
}

async fn assert_discord_route(proxy: SocketAddr) {
    let discovery = voice_ip_discovery_request();
    let selected = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    assert_echo(&selected, &discovery, b"/discord").await;
    assert_echo(&selected, b"unrelated UDP", b"/discord").await;

    let unmatched = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    assert_echo(&unmatched, &discovery[..discovery.len() - 1], b"/fallback").await;
}

#[tokio::test]
async fn anti_dpi_discord_discovery_selects_and_retains_socks_udp_route() {
    let discord = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/discord")
        .await
        .unwrap();
    let fallback = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/fallback")
        .await
        .unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listener = reservation.local_addr().unwrap();
    let config = json!([{
        "address": listener,
        "protocol": {"type": "socks"},
        "sniff": false,
        "rules": [
            {"conditions": {"protocol": "discord"}, "override_address": discord.local_addr()},
            {"conditions": {"network": "udp"}, "override_address": fallback.local_addr()},
        ],
    }]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stand.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    tokio::time::timeout(Duration::from_secs(9), assert_discord_route(listener))
        .await
        .expect("the Discord SOCKS UDP routing check timed out");
}

pub(super) fn voice_ip_discovery_response(request: &[u8; 74], peer: SocketAddr) -> [u8; 74] {
    let mut packet = *request;
    packet[..2].copy_from_slice(&2u16.to_be_bytes());
    let address = peer.ip().to_string();
    packet[8..8 + address.len()].copy_from_slice(address.as_bytes());
    packet[72..].copy_from_slice(&peer.port().to_be_bytes());
    packet
}

async fn receive_voice_datagram(origin: &UdpSocket, expected: &[u8]) -> SocketAddr {
    receive_voice_datagram_with_timeout(origin, expected, Duration::from_secs(3)).await
}

async fn receive_voice_datagram_with_timeout(
    origin: &UdpSocket,
    expected: &[u8],
    wait: Duration,
) -> SocketAddr {
    let mut buffer = [0; 128];
    let (length, peer) = timeout(wait, origin.recv_from(&mut buffer))
        .await
        .expect("the expected datagram did not reach the local voice origin")
        .unwrap();
    assert_eq!(&buffer[..length], expected);
    peer
}

async fn assert_no_extra_voice_datagrams(origin: &UdpSocket) {
    let mut buffer = [0; 128];
    assert!(
        timeout(Duration::from_millis(200), origin.recv_from(&mut buffer))
            .await
            .is_err(),
        "unexpected additional datagram at the local voice origin"
    );
}

async fn assert_discovery_recovers_first_loss(
    baseline: SocketAddr,
    profiled: SocketAddr,
    origin: &UdpSocket,
) {
    let request = voice_ip_discovery_request();
    let origin_addr = origin.local_addr().unwrap();
    let target = SocksDestination::Ip(origin_addr);
    let ordinary = Socks5UdpAssociation::connect(&baseline.ip().to_string(), baseline.port())
        .await
        .unwrap();
    assert_eq!(ordinary.relay_addr().ip(), baseline.ip());
    let (ordinary_result, ()) = tokio::join!(
        ordinary.send_to_with_timeout(target.clone(), &request, Duration::from_secs(1)),
        async {
            let peer = receive_voice_datagram(origin, &request).await;
            assert_eq!(peer.ip(), origin_addr.ip());
            assert_no_extra_voice_datagrams(origin).await;
        }
    );
    assert_eq!(ordinary_result.unwrap_err().kind(), ErrorKind::TimedOut);
    drop(ordinary);

    let selected = Socks5UdpAssociation::connect(&profiled.ip().to_string(), profiled.port())
        .await
        .unwrap();
    assert_eq!(selected.relay_addr().ip(), profiled.ip());
    let (first_result, (peer, discovery_response)) = tokio::join!(
        selected.send_to_with_timeout(target.clone(), &request, Duration::from_secs(4)),
        async {
            // Drop the first request. The client sends exactly once, so only
            // the profile's second, byte-identical datagram can get a reply.
            let first_peer = receive_voice_datagram(origin, &request).await;
            assert_eq!(first_peer.ip(), origin_addr.ip());
            let repeat_peer = receive_voice_datagram(origin, &request).await;
            assert_eq!(repeat_peer, first_peer);
            let response = voice_ip_discovery_response(&request, repeat_peer);
            origin.send_to(&response, repeat_peer).await.unwrap();
            (repeat_peer, response)
        }
    );
    assert_eq!(first_result.unwrap(), discovery_response);

    let mut rtp = [0xa5; 74];
    rtp[..12].copy_from_slice(&[0x80, 0x78, 0, 1, 0, 0, 0, 1, 0x12, 0x34, 0x56, 0x78]);
    for (outgoing, expected_reply) in [(&rtp, &rtp), (&request, &discovery_response)] {
        let (reply, ()) = tokio::join!(
            selected.send_to_with_timeout(target.clone(), outgoing, Duration::from_secs(4)),
            async {
                assert_eq!(receive_voice_datagram(origin, outgoing).await, peer);
                origin.send_to(expected_reply, peer).await.unwrap();
                assert_no_extra_voice_datagrams(origin).await;
            }
        );
        assert_eq!(reply.unwrap(), expected_reply.as_slice());
    }
}

#[tokio::test]
async fn anti_dpi_discord_discovery_repeat_recovers_one_dropped_request() {
    check_discovery_loss_on(Ipv4Addr::LOCALHOST.into()).await;
}

#[tokio::test]
async fn anti_dpi_discord_discovery_repeat_recovers_one_dropped_ipv6_request() {
    check_discovery_loss_on(Ipv6Addr::LOCALHOST.into()).await;
}

fn discovery_loss_config(baseline: SocketAddr, profiled: SocketAddr, origin: SocketAddr) -> Value {
    let listener = |address| {
        json!({
            "address": address,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                {"conditions": {"network": "udp"}, "override_address": origin},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        })
    };
    let mut treatment = listener(profiled);
    treatment["rules"][0]["anti_dpi"] = json!("repeat");
    json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": {"strategy": "discord_discovery_repeat"}}}},
        listener(baseline), treatment,
    ])
}

async fn check_discovery_loss_on(loopback: IpAddr) {
    let origin = UdpSocket::bind((loopback, 0)).await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let ordinary = std::net::TcpListener::bind((loopback, 0)).unwrap();
    let selected = std::net::TcpListener::bind((loopback, 0)).unwrap();
    let baseline = ordinary.local_addr().unwrap();
    let profiled = selected.local_addr().unwrap();
    let config = discovery_loss_config(baseline, profiled, origin_addr);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stand.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop((ordinary, selected));
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    timeout(
        Duration::from_secs(12),
        assert_discovery_recovers_first_loss(baseline, profiled, &origin),
    )
    .await
    .expect("the Discord Discovery loss recovery test timed out");
}

#[tokio::test]
async fn anti_dpi_probe_discord_discovery_compares_loss_over_socks() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let ordinary = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let selected = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let baseline = ordinary.local_addr().unwrap();
    let profiled = selected.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let mut config = discovery_loss_config(baseline, profiled, target);
    config
        .as_array_mut()
        .unwrap()
        .push(json!({"clash_api_address": controller, "secret": SECRET}));
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stand.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop((ordinary, selected, controller_reservation));
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args([
            "probe-anti-dpi",
            "--discord-discovery",
            &target.to_string(),
            &DISCOVERY_SSRC.to_string(),
            &baseline.to_string(),
            &profiled.to_string(),
        ])
        .kill_on_drop(true);
    let serve = async {
        let request = voice_ip_discovery_request();
        let baseline_peer = receive_voice_datagram(&origin, &request).await;
        assert_eq!(baseline_peer.ip(), target.ip());
        // The baseline gets only an unrelated, well-formed reply for another SSRC.
        let mut stale = voice_ip_discovery_response(&request, baseline_peer);
        stale[7] ^= 1;
        origin.send_to(&stale, baseline_peer).await.unwrap();
        assert_no_extra_voice_datagrams(&origin).await;

        // The second attempt starts after the baseline's Discovery deadline.
        let first =
            receive_voice_datagram_with_timeout(&origin, &request, Duration::from_secs(8)).await;
        assert_eq!(first.ip(), target.ip());
        let repeat = receive_voice_datagram(&origin, &request).await;
        assert_eq!(repeat, first);
        let response = voice_ip_discovery_response(&request, repeat);
        origin.send_to(&response, repeat).await.unwrap();
        assert_no_extra_voice_datagrams(&origin).await;
    };
    let (output, ()) = timeout(Duration::from_secs(15), async {
        tokio::join!(command.output(), serve)
    })
    .await
    .expect("Discord IP Discovery comparison did not finish");
    let output = output.unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let baseline_error = report["baseline"]["error"].as_str().unwrap();
    assert!(!baseline_error.is_empty(), "{report}");
    let baseline_elapsed = report["baseline"]["elapsed_ms"].as_u64().unwrap();
    assert!(
        baseline_elapsed >= 4_900,
        "baseline stopped early: {report}"
    );
    let strategy_elapsed = report["strategy"]["elapsed_ms"].as_u64().unwrap();
    // Both routes receive one framed reply. The baseline's reply is rejected by SSRC,
    // and the strategy's extra outbound copy is beyond the local SOCKS socket.
    let socks_traffic = json!({
        "tcp_sent_bytes": 13,
        "tcp_received_bytes": 12,
        "udp_sent_bytes": 84,
        "udp_received_bytes": 84,
    });
    assert_eq!(
        report,
        json!({
            "transport": "discord_discovery",
            "baseline": {
                "reachable": false, "elapsed_ms": baseline_elapsed,
                "failed_phase": "discord_discovery", "error": baseline_error,
                "failure_reason": "deadline",
                "socks_traffic": socks_traffic,
            },
            "strategy": {
                "reachable": true, "elapsed_ms": strategy_elapsed, "error": null,
                "socks_traffic": socks_traffic,
            },
        })
    );

    let outbound = connections_snapshot_after_close(controller).await;
    assert_eq!(outbound["uploadTotal"], 222);
    assert_eq!(outbound["downloadTotal"], 148);
    assert_eq!(
        outbound["blazecoreUdpRepeats"],
        json!({"datagrams": 1, "payloadBytes": 74})
    );
}
