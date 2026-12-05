use std::{net::SocketAddr, time::Duration};

use serde_json::json;
use tokio::{net::UdpSocket, sync::mpsc::error::TryRecvError, time::Instant};

use super::{PacketRelay, assert_no_extra_copy, build_udp_packet, expect_datagram, reply};
use crate::sniff::udp::tests::stun_packet;

const REPEAT_DELAY_MS: u64 = 100;
const MIN_OBSERVED_GAP: Duration = Duration::from_millis(35);

async fn paced_exchange(
    relay: &mut PacketRelay,
    origin: &UdpSocket,
    source: SocketAddr,
    destination: SocketAddr,
    first: &[u8],
) {
    relay.send(&build_udp_packet(first, source, destination).unwrap());
    let peer = expect_datagram(origin, first).await;
    let original_arrived = Instant::now();
    assert_eq!(expect_datagram(origin, first).await, peer);
    // Detect an immediately sent copy while allowing scheduling and receive latency.
    let gap = original_arrived.elapsed();
    assert!(gap >= MIN_OBSERVED_GAP, "observed UDP copy after {gap:?}");
    assert_no_extra_copy(origin).await;
    assert!(matches!(relay.output.try_recv(), Err(TryRecvError::Empty)));
    reply(origin, relay, peer, source, destination).await;

    let ordinary = b"later ordinary UDP";
    relay.send(&build_udp_packet(ordinary, source, destination).unwrap());
    assert_eq!(expect_datagram(origin, ordinary).await, peer);
    assert_no_extra_copy(origin).await;
    reply(origin, relay, peer, source, destination).await;
}

#[tokio::test]
async fn packet_flow_paces_fixed_discord_and_named_stun_copies_on_the_selected_socket() {
    let discord_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let discord_destination: SocketAddr = "192.0.2.99:5000".parse().unwrap();
    let stun_destination: SocketAddr = "192.0.2.99:3478".parse().unwrap();
    let source = "192.0.2.2:41001".parse().unwrap();
    let profiles = json!({
        "pace-discord": {"strategy": "discord_discovery_repeat", "repeat_delay_ms": REPEAT_DELAY_MS},
        "pace-stun": {"strategy": "stun_binding_repeat", "repeat_delay_ms": REPEAT_DELAY_MS},
    });
    let rules = json!([
        {"conditions": {"all": [{"network": "udp"}, {"destination_port": [discord_destination.port()]}]},
            "anti_dpi": "pace-discord", "override_address": discord_origin.local_addr().unwrap()},
        {"conditions": {"all": [{"network": "udp"}, {"destination_port": [stun_destination.port()]}]},
            "client_chain": "stun-map", "override_address": stun_origin.local_addr().unwrap()},
        {"conditions": {"any_destination": true}, "action": "block"},
    ]);
    let stun_map = json!({
        "client_group": "stun-map", "client_chain": "direct",
        "anti_dpi": {"udp": {"stun": "pace-stun", "unmatched": "reject"}},
    });
    let mut relay = PacketRelay::start_with_entries(profiles, rules, false, [stun_map]).await;

    let mut discord = [0; 74];
    discord[..8].copy_from_slice(&[0, 1, 0, 70, 0x12, 0x34, 0x56, 0x78]);
    paced_exchange(
        &mut relay,
        &discord_origin,
        source,
        discord_destination,
        &discord,
    )
    .await;
    paced_exchange(
        &mut relay,
        &stun_origin,
        source,
        stun_destination,
        &stun_packet(),
    )
    .await;
    relay.stop().await;
}
