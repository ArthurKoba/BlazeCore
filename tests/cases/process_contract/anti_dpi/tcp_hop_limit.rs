use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use super::npcap_capture::{Capture, CapturedSyn};
use super::{ORDINARY, PROTECTED, Process, replace_config, socks_connection};

const WAIT: Duration = Duration::from_secs(3);
const REQUEST: &[u8] = b"owned TCP hop-limit request";
const REPLY: &[u8] = b"owned TCP hop-limit reply";

async fn observe_route(
    proxy: SocketAddr,
    origin: &TcpListener,
    capture: &mut Capture,
    target: &str,
) -> (CapturedSyn, [TcpStream; 2]) {
    let (mut client, accepted) = tokio::join!(socks_connection(proxy, target), origin.accept());
    let (mut origin_stream, peer) = accepted.unwrap();
    assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
    let captured = capture
        .receive_syn(peer.port(), WAIT)
        .await
        .expect("observe the outbound TCP SYN on the Npcap loopback device");
    assert_eq!(captured.source_port, peer.port());

    client.write_all(REQUEST).await.unwrap();
    let mut request = [0; REQUEST.len()];
    origin_stream.read_exact(&mut request).await.unwrap();
    assert_eq!(request.as_slice(), REQUEST);
    origin_stream.write_all(REPLY).await.unwrap();
    let mut reply = [0; REPLY.len()];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply.as_slice(), REPLY);
    (captured, [client, origin_stream])
}

#[tokio::test]
#[ignore = "requires installed Npcap and an explicit absolute BLAZECORE_TEST_WPCAP"]
async fn named_direct_tcp_hop_limit_sets_ipv4_syn_ttl_in_loopback_capture() {
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let SocketAddr::V4(origin_addr) = origin.local_addr().unwrap() else {
        unreachable!("the fixture owns an IPv4 origin");
    };
    let default_ttl = origin.ttl().unwrap();
    let configured_ttl = if default_ttl == 37 { 41u8 } else { 37u8 };
    let mut capture =
        Capture::open_tcp_syn(origin_addr).expect("open a filtered local Npcap capture");
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy = reservation.local_addr().unwrap();
    let config = json!([
        {"client_group": "hop-direct", "client_chain": "direct", "tcp_hop_limit": configured_ttl},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
             "client_chain": "direct", "override_address": origin_addr},
            {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
             "client_chain": "hop-direct", "override_address": origin_addr},
            {"conditions": {"any_destination": true}, "action": "block"},
        ]}
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(reservation);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    timeout(Duration::from_secs(9), async {
        // Keep the first tuple live so its source port cannot be reused by the next lane.
        let (ordinary, _ordinary_flow) =
            observe_route(proxy, &origin, &mut capture, ORDINARY).await;
        let (configured, _configured_flow) =
            observe_route(proxy, &origin, &mut capture, PROTECTED).await;
        assert_ne!(ordinary.source_port, configured.source_port);
        println!(
            "IPv4 SYN TTL observed: ordinary={}, configured={}",
            ordinary.ttl, configured.ttl,
        );
        assert_eq!(u32::from(ordinary.ttl), default_ttl);
        assert_eq!(configured.ttl, configured_ttl);
    })
    .await
    .expect("the owned SOCKS TCP SYN capture exchange timed out");
}
