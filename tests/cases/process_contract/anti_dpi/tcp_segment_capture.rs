use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

use super::npcap_capture::{Capture, CapturedTcpSegment};
use super::{ORDINARY, PROTECTED, Process, RESPONSE, replace_config, socks_connection};

const REQUEST: &[u8] = b"GET /segments HTTP/1.1\r\nHost: local.test\r\nConnection: close\r\n\r\n";
const AFTER_METHOD: usize = b"GET ".len();
const AFTER_REQUEST_LINE: usize = b"GET /segments HTTP/1.1\r\n".len();
const FIRST_DELAY_MS: u64 = 100;
const SECOND_DELAY_MS: u64 = 75;
const PROFILE_BOUNDARIES: &[(usize, u64)] = &[
    (AFTER_METHOD, FIRST_DELAY_MS),
    (AFTER_REQUEST_LINE, SECOND_DELAY_MS),
];
const CAPTURE_TOLERANCE: Duration = Duration::from_millis(30);
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(3);

fn ipv4_origin(origin: &TcpListener) -> SocketAddrV4 {
    let SocketAddr::V4(address) = origin.local_addr().unwrap() else {
        unreachable!("the fixture owns an IPv4 loopback origin");
    };
    address
}

fn minimum_pause(configured_ms: u64) -> Duration {
    Duration::from_millis(configured_ms) - CAPTURE_TOLERANCE
}

async fn observe_route(
    proxy: SocketAddr,
    origin: &TcpListener,
    capture: &mut Capture,
    socks_target: &str,
    boundaries: &[(usize, u64)],
) -> Vec<CapturedTcpSegment> {
    let (mut client, accepted) =
        tokio::join!(socks_connection(proxy, socks_target), origin.accept());
    let (mut server, peer) = accepted.unwrap();
    assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
    assert_eq!(server.local_addr().unwrap(), origin.local_addr().unwrap());
    let observe = capture.receive_tcp_data(peer.port(), REQUEST, CAPTURE_TIMEOUT);
    let serve = async {
        let mut request = [0; REQUEST.len()];
        let mut previous = 0;
        for &(boundary, configured_ms) in boundaries {
            server
                .read_exact(&mut request[previous..boundary])
                .await
                .unwrap();
            assert_eq!(&request[..boundary], &REQUEST[..boundary]);
            assert!(
                timeout(minimum_pause(configured_ms), server.read(&mut [0]))
                    .await
                    .is_err(),
                "the origin received bytes during the pause at byte {boundary}"
            );
            previous = boundary;
        }
        server.read_exact(&mut request[previous..]).await.unwrap();
        assert_eq!(request.as_slice(), REQUEST);
        server.write_all(RESPONSE).await.unwrap();
    };
    let send = async {
        assert_eq!(client.write(REQUEST).await.unwrap(), REQUEST.len());
        let mut response = [0; RESPONSE.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response.as_slice(), RESPONSE);
    };
    let (segments, (), ()) = tokio::join!(biased; observe, serve, send);
    segments.expect("observe the complete request from the accepted outbound peer")
}

fn first_arrivals(
    segments: &[CapturedTcpSegment],
    route: &str,
    boundaries: &[(usize, u64)],
) -> Vec<Duration> {
    let mut arrivals = vec![None; REQUEST.len()];
    let mut ranges = Vec::new();
    let mut segments: Vec<_> = segments.iter().collect();
    segments.sort_by_key(|segment| segment.elapsed);
    for segment in segments {
        assert!(segment.len > 0);
        let end = segment.offset + segment.len;
        let bytes = arrivals
            .get_mut(segment.offset..end)
            .expect("captured data extends beyond the expected request");
        if bytes.iter().any(Option::is_none) {
            assert!(
                boundaries
                    .iter()
                    .all(|&(boundary, _)| !(segment.offset < boundary && boundary < end)),
                "a segment with newly observed data crosses a profile boundary"
            );
        }
        for arrival in bytes {
            arrival.get_or_insert(segment.elapsed);
        }
        ranges.push(format!(
            "{}..{} at {:.3}ms",
            segment.offset,
            end,
            segment.elapsed.as_secs_f64() * 1_000.0
        ));
    }
    println!("Npcap {route} TCP data [{}]", ranges.join(", "));
    arrivals
        .into_iter()
        .map(|arrival| arrival.expect("missing byte in the captured request"))
        .collect()
}

fn check_profile_pause(arrivals: &[Duration], boundary: usize, configured_ms: u64) {
    let before = *arrivals[..boundary].iter().max().unwrap();
    let after = *arrivals[boundary..].iter().min().unwrap();
    let gap = after.saturating_sub(before);
    println!(
        "Npcap profiled boundary {boundary} observed {:.3}ms with {configured_ms}ms configured",
        gap.as_secs_f64() * 1_000.0,
    );
    assert!(
        gap >= minimum_pause(configured_ms),
        "observed no pause of the expected duration at byte {boundary}"
    );
}

#[tokio::test]
#[ignore = "requires installed Npcap and an explicit absolute BLAZECORE_TEST_WPCAP"]
async fn anti_dpi_tcp_write_split_shows_data_segment_pauses_in_loopback_capture() {
    let plain = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let profiled = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let plain_addr = ipv4_origin(&plain);
    let profiled_addr = ipv4_origin(&profiled);
    let mut plain_capture =
        Capture::open_tcp_data(plain_addr).expect("open plain TCP data capture");
    let mut profiled_capture =
        Capture::open_tcp_data(profiled_addr).expect("open profiled TCP data capture");

    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "paced-start": {
                "strategy": "tcp_write_split",
                "first_write_bytes": AFTER_METHOD,
                "additional_write_boundaries": [AFTER_REQUEST_LINE],
                "inter_write_delays_ms": [FIRST_DELAY_MS, SECOND_DELAY_MS],
            }
        }}},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
             "client_chain": "direct", "override_address": plain_addr},
            {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
             "client_chain": "direct", "anti_dpi": "paced-start", "override_address": profiled_addr},
            {"conditions": {"any_destination": true}, "action": "block"},
        ]},
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(reservation);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    timeout(Duration::from_secs(9), async {
        let plain_segments = observe_route(proxy, &plain, &mut plain_capture, ORDINARY, &[]).await;
        drop(first_arrivals(&plain_segments, "plain", &[]));

        let profiled_segments = observe_route(
            proxy,
            &profiled,
            &mut profiled_capture,
            PROTECTED,
            PROFILE_BOUNDARIES,
        )
        .await;
        let arrivals = first_arrivals(&profiled_segments, "profiled", PROFILE_BOUNDARIES);
        for &(boundary, configured_ms) in PROFILE_BOUNDARIES {
            check_profile_pause(&arrivals, boundary, configured_ms);
        }
    })
    .await
    .expect("owned SOCKS TCP data capture did not complete");
}
