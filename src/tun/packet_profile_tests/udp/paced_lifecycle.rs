use std::{io::ErrorKind, net::SocketAddr, sync::mpsc, time::Duration};

use serde_json::json;
use tokio::{net::UdpSocket, task::spawn_blocking, time::advance};

use super::{PacketRelay, QUIET_WINDOW, STEP_TIMEOUT, build_udp_packet, expect_datagram, reply};
use crate::sniff::udp::tests::stun_packet;

const REPEAT_DELAY_MS: u64 = 100;
const REPEAT_WINDOW_MS: u64 = 300;
const PAST_NEXT_COPY: Duration = Duration::from_millis(REPEAT_DELAY_MS + 1);

async fn expect_no_copy(origin: &UdpSocket, phase: &str) {
    let mut buffer = [0; 2048];
    // Keep virtual time before the repeat deadline while observing native I/O.
    let quiet = spawn_blocking(|| std::thread::sleep(QUIET_WINDOW));
    tokio::select! {
        biased;
        _result = origin.recv_from(&mut buffer) => panic!("unexpected UDP datagram {phase}: {_result:?}"),
        _result = quiet => _result.unwrap(),
    }
}

async fn receive_first_paced_copy(
    relay: &PacketRelay,
    origin: &UdpSocket,
    source: SocketAddr,
    destination: SocketAddr,
    request: &[u8],
) -> SocketAddr {
    relay.send(&build_udp_packet(request, source, destination).unwrap());
    let peer = expect_datagram(origin, request).await;
    expect_no_copy(origin, "before the first copy was due").await;
    advance(PAST_NEXT_COPY).await;
    assert_eq!(expect_datagram(origin, request).await, peer);
    peer
}

async fn exercise_paced_cancellation() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = origin.local_addr().unwrap();
    let profiles = json!({
        "pace-stun": {
            "strategy": "stun_binding_repeat",
            "repeat_copies": 2,
            "repeat_delay_ms": REPEAT_DELAY_MS,
            "repeat_window_ms": REPEAT_WINDOW_MS,
        },
    });
    let rules = json!([
        {"conditions": {"network": "udp"}, "client_chain": "paced-stun"},
        "block-all",
    ]);
    let map = json!({
        "client_group": "paced-stun", "client_chain": "direct",
        "anti_dpi": {"udp": {"stun": "pace-stun", "unmatched": "reject"}},
    });
    let mut relay = PacketRelay::start_with_entries(profiles, rules, false, [map]).await;
    let request = stun_packet();
    let source = "192.0.2.2:41001".parse().unwrap();
    let peer = receive_first_paced_copy(&relay, &origin, source, destination, &request).await;
    reply(&origin, &mut relay, peer, source, destination).await;

    advance(PAST_NEXT_COPY).await;
    expect_no_copy(&origin, "after the early reply").await;
    let follow_up = b"ordinary UDP after the early reply";
    relay.send(&build_udp_packet(follow_up, source, destination).unwrap());
    assert_eq!(expect_datagram(&origin, follow_up).await, peer);
    reply(&origin, &mut relay, peer, source, destination).await;

    let source = "192.0.2.2:41002".parse().unwrap();
    let peer = receive_first_paced_copy(&relay, &origin, source, destination, &request).await;
    let binding = SocketAddr::from(([0, 0, 0, 0], peer.port()));
    assert_eq!(
        std::net::UdpSocket::bind(binding).unwrap_err().kind(),
        ErrorKind::AddrInUse
    );
    relay.stop().await;
    let _rebound = std::net::UdpSocket::bind(binding).expect("UDP destination outlived relay stop");
    advance(PAST_NEXT_COPY).await;
    expect_no_copy(&origin, "after relay stop").await;
}

#[tokio::test(start_paused = true)]
async fn packet_flow_cancels_paced_udp_repeats_on_reply_and_stop() {
    // Pending blocking work prevents Tokio from auto-advancing during native reads.
    let (finished, pending) = mpsc::channel::<()>();
    let mut watchdog = spawn_blocking(move || pending.recv_timeout(STEP_TIMEOUT));
    tokio::select! {
        biased;
        _ = &mut watchdog => panic!("paced UDP lifecycle did not finish in real time"),
        () = exercise_paced_cancellation() => {}
    }
    drop(finished);
    assert_eq!(
        watchdog.await.unwrap(),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
}
