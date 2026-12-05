use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use blazecore_test_support::wireguard::connect as connect_socks;
use serde_json::{Value, json};
use socket2::SockRef;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use super::Process;

const MAX_SEGMENT_SIZE: u32 = 536;
#[cfg(any(target_env = "gnu", target_env = "musl"))]
const RECEIVE_WINDOW_CLAMP: u32 = 8192;

fn effective_mss(stream: &TcpStream) -> u32 {
    SockRef::from(stream).tcp_mss().unwrap()
}

#[cfg(any(target_env = "gnu", target_env = "musl"))]
fn peer_receive_window(stream: &TcpStream) -> u32 {
    use std::mem::{MaybeUninit, offset_of, size_of};
    use std::os::fd::AsRawFd;

    let mut info = MaybeUninit::<libc::tcp_info>::zeroed();
    let mut len = size_of::<libc::tcp_info>() as libc::socklen_t;
    // The fd is live and the buffer can hold up to the supplied TCP_INFO size.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    assert_eq!(result, 0, "TCP_INFO: {}", std::io::Error::last_os_error());
    assert!(
        len as usize >= offset_of!(libc::tcp_info, tcpi_snd_wnd) + size_of::<u32>(),
        "the running kernel did not return TCP_INFO tcpi_snd_wnd ({len} bytes)"
    );
    // The kernel returned the peer's advertised receive window in bytes,
    // after applying window scaling. The unreturned tail remains zeroed.
    unsafe { info.assume_init() }.tcpi_snd_wnd
}

async fn exchange<T>(
    proxy: SocketAddr,
    requested: SocketAddr,
    origin: &TcpListener,
    measure: fn(&TcpStream) -> T,
    response_len: u32,
) -> (T, T) {
    timeout(Duration::from_secs(5), async {
        let mut client = connect_socks(proxy.port(), requested).await.unwrap();
        let (mut server, peer) = origin.accept().await.unwrap();
        if requested.is_ipv6() {
            let loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
            assert_eq!(peer.ip(), loopback);
            assert_eq!(server.local_addr().unwrap().ip(), loopback);
        }
        // Both metrics are peer observations before application bytes:
        // on the SOCKS ingress and on the accepted native Direct connection.
        let client_metric = measure(&client);
        let origin_metric = measure(&server);

        let request: Vec<_> = (0..2210).map(|index| (index % 251) as u8).collect();
        let response: Vec<_> = (0..response_len)
            .rev()
            .map(|index| (index % 239) as u8)
            .collect();
        let request_reply = async {
            client.write_all(&request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, response);
        };
        let serve = async {
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, request);
            server.write_all(&response).await.unwrap();
            server.shutdown().await.unwrap();
        };
        tokio::join!(request_reply, serve);

        (client_metric, origin_metric)
    })
    .await
    .expect("the loopback SOCKS stream did not complete")
}

#[tokio::test]
async fn named_direct_max_segment_size_caps_only_the_outbound_handshake() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let capped_target = SocketAddr::from(([127, 0, 0, 2], origin_addr.port()));
    assert_outbound_handshake(
        origin,
        capped_target,
        json!({"ip_cidr": ["127.0.0.2/32"]}),
        json!({"ip_cidr": ["127.0.0.1/32"]}),
        "max_segment_size",
        MAX_SEGMENT_SIZE,
        effective_mss,
    )
    .await;
}

#[tokio::test]
async fn named_direct_max_segment_size_caps_only_the_ipv6_outbound_handshake() {
    assert_ipv6_outbound_handshake("max_segment_size", MAX_SEGMENT_SIZE, effective_mss).await;
}

#[cfg(any(target_env = "gnu", target_env = "musl"))]
#[tokio::test]
async fn named_direct_receive_window_clamp_caps_only_the_outbound_window() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let capped_target = SocketAddr::from(([127, 0, 0, 2], origin.local_addr().unwrap().port()));
    assert_outbound_handshake(
        origin,
        capped_target,
        json!({"ip_cidr": ["127.0.0.2/32"]}),
        json!({"ip_cidr": ["127.0.0.1/32"]}),
        "receive_window_clamp",
        RECEIVE_WINDOW_CLAMP,
        peer_receive_window,
    )
    .await;
}

#[cfg(any(target_env = "gnu", target_env = "musl"))]
#[tokio::test]
async fn named_direct_receive_window_clamp_caps_only_the_ipv6_outbound_window() {
    assert_ipv6_outbound_handshake(
        "receive_window_clamp",
        RECEIVE_WINDOW_CLAMP,
        peer_receive_window,
    )
    .await;
}

#[cfg(any(target_env = "gnu", target_env = "musl"))]
#[tokio::test]
async fn named_direct_applies_mss_and_window_clamp_to_one_ipv6_outbound() {
    let origin = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let mss_alias = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let both_alias = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let mss_target = mss_alias.local_addr().unwrap();
    let both_target = both_alias.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = json!([
        {
            "client_group": "mss-direct",
            "client_chain": "direct",
            "max_segment_size": MAX_SEGMENT_SIZE,
        },
        {
            "client_group": "both-direct",
            "client_chain": "direct",
            "max_segment_size": MAX_SEGMENT_SIZE,
            "receive_window_clamp": RECEIVE_WINDOW_CLAMP,
        },
        {
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                {
                    "conditions": ipv6_destination(mss_target.port()),
                    "client_chain": "mss-direct",
                    "override_address": origin_addr,
                },
                {
                    "conditions": ipv6_destination(both_target.port()),
                    "client_chain": "both-direct",
                    "override_address": origin_addr,
                },
                {"conditions": ipv6_destination(origin_addr.port()), "client_chain": "direct"},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let _proxy = start_proxy(&directory, reservation, &config).await;

    let measure = |stream: &TcpStream| (effective_mss(stream), peer_receive_window(stream));
    let response_len = 2 * RECEIVE_WINDOW_CLAMP;
    let (plain_ingress, plain_egress) =
        exchange(proxy_addr, origin_addr, &origin, measure, response_len).await;
    let (mss_ingress, mss_egress) =
        exchange(proxy_addr, mss_target, &origin, measure, response_len).await;
    let (both_ingress, both_egress) =
        exchange(proxy_addr, both_target, &origin, measure, response_len).await;

    for (mss, window) in [plain_ingress, mss_ingress, both_ingress, plain_egress] {
        assert!(mss > MAX_SEGMENT_SIZE);
        assert!(window > RECEIVE_WINDOW_CLAMP);
    }
    assert!((1..=MAX_SEGMENT_SIZE).contains(&mss_egress.0));
    assert!(mss_egress.1 > RECEIVE_WINDOW_CLAMP);
    assert!((1..=MAX_SEGMENT_SIZE).contains(&both_egress.0));
    assert!((1..=RECEIVE_WINDOW_CLAMP).contains(&both_egress.1));
    eprintln!(
        "IPv6 TCP observations (MSS, peer receive window) in bytes: plain ingress={plain_ingress:?} egress={plain_egress:?}; MSS-only ingress={mss_ingress:?} egress={mss_egress:?}; both ingress={both_ingress:?} egress={both_egress:?}"
    );
}

fn ipv6_destination(port: u16) -> Value {
    json!({"all": [{"ip_cidr": ["::1/128"]}, {"destination_port": [port]}]})
}

async fn assert_ipv6_outbound_handshake(setting: &str, cap: u32, measure: fn(&TcpStream) -> u32) {
    let origin = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let alias = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let capped_target = alias.local_addr().unwrap();
    assert_outbound_handshake(
        origin,
        capped_target,
        ipv6_destination(capped_target.port()),
        ipv6_destination(origin_addr.port()),
        setting,
        cap,
        measure,
    )
    .await;
    drop(alias);
}

async fn assert_outbound_handshake(
    origin: TcpListener,
    capped_target: SocketAddr,
    capped_conditions: Value,
    ordinary_conditions: Value,
    setting: &str,
    cap: u32,
    measure: fn(&TcpStream) -> u32,
) {
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let mut capped_direct = json!({"client_group": "capped-direct", "client_chain": "direct"});
    capped_direct[setting] = json!(cap);
    let config = json!([
        capped_direct,
        {
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                {
                    "conditions": capped_conditions,
                    "client_chain": "capped-direct",
                    "override_address": origin_addr,
                },
                {"conditions": ordinary_conditions, "client_chain": "direct"},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let _proxy = start_proxy(&directory, reservation, &config).await;

    // Send more than one capped receive window while retaining the existing
    // minimum response size used by the MSS cases.
    let response_len = (2 * cap).max(1820);
    let (ordinary_client, ordinary_origin) =
        exchange(proxy_addr, origin_addr, &origin, measure, response_len).await;
    let (capped_client, capped_origin) =
        exchange(proxy_addr, capped_target, &origin, measure, response_len).await;
    eprintln!(
        "{setting} observed TCP bytes (SOCKS client / accepted origin): ordinary {ordinary_client}/{ordinary_origin}; capped {capped_client}/{capped_origin}"
    );
    assert!(ordinary_origin > cap);
    assert!((1..=cap).contains(&capped_origin));
    assert!(ordinary_client > cap);
    assert!(capped_client > cap);
}

async fn start_proxy(
    directory: &tempfile::TempDir,
    reservation: std::net::TcpListener,
    config: &Value,
) -> Process {
    let path = directory.path().join("stand.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    proxy
}
