use std::{
    future::Future,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

use super::{Process, replace_config};

const HOST: &str = "direct-family.test";
const REQUEST: &[u8] = b"owned IP family request";

struct Origin {
    tcp: TcpListener,
    udp: UdpSocket,
    reply: &'static [u8; 8],
}

async fn bind_origins() -> [Origin; 2] {
    let [udp4, udp6] = bind_pair("UDP", UdpSocket::bind, UdpSocket::local_addr).await;
    let [tcp4, tcp6] = bind_pair("TCP", TcpListener::bind, TcpListener::local_addr).await;
    [
        Origin {
            tcp: tcp4,
            udp: udp4,
            reply: b"family-4",
        },
        Origin {
            tcp: tcp6,
            udp: udp6,
            reply: b"family-6",
        },
    ]
}

async fn bind_pair<S, F>(
    protocol: &str,
    bind: impl Fn(SocketAddr) -> F,
    local_addr: impl Fn(&S) -> io::Result<SocketAddr>,
) -> [S; 2]
where
    F: Future<Output = io::Result<S>>,
{
    const ATTEMPTS: u8 = 8;
    for attempt in 1..=ATTEMPTS {
        let ipv4 = bind((Ipv4Addr::LOCALHOST, 0).into())
            .await
            .unwrap_or_else(|error| {
                panic!("reserve an ephemeral IPv4 loopback {protocol} port: {error}")
            });
        let address = SocketAddr::new(
            Ipv6Addr::LOCALHOST.into(),
            local_addr(&ipv4).unwrap().port(),
        );
        match bind(address).await {
            Ok(ipv6) => return [ipv4, ipv6],
            Err(error)
                if attempt < ATTEMPTS
                    && (error.kind() == io::ErrorKind::AddrInUse
                        || (cfg!(windows) && error.raw_os_error() == Some(10013))) => {}
            Err(error) => {
                panic!(
                    "bind shared loopback {protocol} {address} (attempt {attempt}/{ATTEMPTS}): {error}"
                );
            }
        }
    }
    unreachable!("the last shared-port bind reports any failure");
}

async fn socks_connect_reply(proxy: SocketAddr, target: &SocksDestination) -> (TcpStream, u8) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);

    // CONNECT and UDP ASSOCIATE datagrams use the same SOCKS address representation.
    let frame = encode_udp_datagram(target, &[]).unwrap();
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(&frame[3..]);
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!([reply[0], reply[2]], [5, 0]);
    let address_bytes = match reply[3] {
        1 => 4,
        4 => 16,
        atyp => panic!("unexpected SOCKS CONNECT reply ATYP {atyp}"),
    };
    stream
        .read_exact(&mut [0; 18][..address_bytes + 2])
        .await
        .unwrap();
    (stream, reply[1])
}

async fn serve_tcp(origin: &Origin) {
    let (mut peer, remote) = origin.tcp.accept().await.unwrap();
    assert_eq!(remote.ip(), origin.tcp.local_addr().unwrap().ip());
    let mut request = [0; REQUEST.len()];
    peer.read_exact(&mut request).await.unwrap();
    assert_eq!(&request[..], REQUEST);
    peer.write_all(origin.reply).await.unwrap();
}

async fn assert_tcp_family(
    proxy: SocketAddr,
    target: &SocksDestination,
    origins: &[Origin; 2],
    expected: &Origin,
) {
    let (mut client, status) = socks_connect_reply(proxy, target).await;
    assert_eq!(status, 0, "the named Direct SOCKS CONNECT failed");
    client.write_all(REQUEST).await.unwrap();
    tokio::select! {
        () = serve_tcp(&origins[0]) => {},
        () = serve_tcp(&origins[1]) => {},
    }
    let mut reply = [0; 8];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, expected.reply);
}

async fn serve_udp(origin: &Origin) {
    let mut request = [0; 64];
    let (length, remote) = origin.udp.recv_from(&mut request).await.unwrap();
    assert_eq!(remote.ip(), origin.udp.local_addr().unwrap().ip());
    assert_eq!(&request[..length], REQUEST);
    origin.udp.send_to(origin.reply, remote).await.unwrap();
}

async fn assert_udp_family(
    proxy: SocketAddr,
    target: &SocksDestination,
    origins: &[Origin; 2],
    expected: &Origin,
) {
    let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let request = encode_udp_datagram(target, REQUEST).unwrap();
    association
        .socket()
        .send_to(&request, association.relay_addr())
        .await
        .unwrap();
    tokio::select! {
        () = serve_udp(&origins[0]) => {},
        () = serve_udp(&origins[1]) => {},
    }
    let mut buffer = [0; 64];
    let (length, relay) = association.socket().recv_from(&mut buffer).await.unwrap();
    assert_eq!(relay, association.relay_addr());
    let wire = encode_udp_datagram(
        &SocksDestination::Ip(expected.udp.local_addr().unwrap()),
        expected.reply,
    )
    .unwrap();
    assert_eq!(
        &buffer[..length],
        wire.as_slice(),
        "wrong SOCKS UDP reply address, ATYP, or bytes"
    );
}

async fn assert_incompatible_pin_is_rejected(
    proxy: SocketAddr,
    target: &SocksDestination,
    origins: &[Origin; 2],
) {
    let (_client, status) = socks_connect_reply(proxy, target).await;
    assert_eq!(status, 1, "an incompatible IPv4 pin must fail SOCKS setup");
    assert!(
        timeout(Duration::from_millis(150), async {
            tokio::select! {
                _peer = origins[0].tcp.accept() => _peer,
                _peer = origins[1].tcp.accept() => _peer,
            }
        })
        .await
        .is_err(),
        "the pinned route or its later IPv6 fallback opened an outbound connection",
    );
}

#[tokio::test]
async fn named_direct_ip_family_selects_tcp_and_udp_and_preserves_a_routing_pin() {
    let origins = bind_origins().await;
    let tcp_port = origins[0].tcp.local_addr().unwrap().port();
    let udp_port = origins[0].udp.local_addr().unwrap().port();
    let tcp_target = SocksDestination::Hostname(HOST.to_owned(), tcp_port);
    let udp_target = SocksDestination::Hostname(HOST.to_owned(), udp_port);
    let dns_trap = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dns = format!("udp://{}", dns_trap.local_addr().unwrap());
    let reserve = || std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (ipv4, ipv6, pinned) = (reserve(), reserve(), reserve());
    let (ipv4_proxy, ipv6_proxy, pinned_proxy) = (
        ipv4.local_addr().unwrap(),
        ipv6.local_addr().unwrap(),
        pinned.local_addr().unwrap(),
    );
    let listener = |address, rules| {
        json!({
            "address": address, "protocol": {"type": "socks"}, "sniff": false,
            "dns": {"servers": dns, "hosts": {(HOST): ["127.0.0.1", "::1"]}},
            "rules": rules,
        })
    };
    let route = |chain| {
        json!({
            "conditions": {"all": [{"domain": [HOST]}, {"destination_port": [tcp_port, udp_port]}]},
            "client_chain": chain,
        })
    };
    let block = json!({"conditions": {"any_destination": true}, "action": "block"});
    let config = json!([
        {"client_group": "family-v4", "client_chain": "direct", "ip_family": "ipv4_only"},
        {"client_group": "family-v6", "client_chain": "direct", "ip_family": "ipv6_only"},
        listener(ipv4_proxy, json!([route("family-v4"), block])),
        listener(ipv6_proxy, json!([route("family-v6"), block])),
        listener(pinned_proxy, json!([
            {
                "conditions": {"all": [{"destination_port": [tcp_port]}, {"ip_cidr": ["127.0.0.1/32"]}]},
                "client_chain": "family-v6",
            },
            {
                "conditions": {"all": [{"domain": [HOST]}, {"destination_port": [tcp_port]}]},
                "override_address": origins[1].tcp.local_addr().unwrap(),
            },
            block,
        ]))
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((ipv4, ipv6, pinned));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    timeout(Duration::from_secs(8), async {
        for (proxy, expected) in [(ipv4_proxy, &origins[0]), (ipv6_proxy, &origins[1])] {
            assert_tcp_family(proxy, &tcp_target, &origins, expected).await;
            assert_udp_family(proxy, &udp_target, &origins, expected).await;
        }
        assert_incompatible_pin_is_rejected(pinned_proxy, &tcp_target, &origins).await;
    })
    .await
    .expect("the owned SOCKS TCP/UDP IP family exchanges timed out");
    assert_eq!(
        dns_trap.try_recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[cfg(any(windows, target_os = "linux"))]
async fn assert_ipv4_udp_echo(
    association: &Socks5UdpAssociation,
    origin: &UdpSocket,
    request: &[u8],
) {
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let relay = association.relay_addr();
    let frame = encode_udp_datagram(&target, request).unwrap();
    assert_eq!(
        association.socket().send_to(&frame, relay).await.unwrap(),
        frame.len()
    );

    let mut buffer = [0; 2048];
    let (length, peer) = origin.recv_from(&mut buffer).await.unwrap();
    assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
    assert_eq!(&buffer[..length], request);
    assert_eq!(
        origin.send_to(&buffer[..length], peer).await.unwrap(),
        request.len()
    );

    let (length, source) = association.socket().recv_from(&mut buffer).await.unwrap();
    assert_eq!(source, relay);
    assert_eq!(&buffer[..length], frame.as_slice());
}

#[cfg(any(windows, target_os = "linux"))]
#[tokio::test]
async fn named_direct_ipv4_fragmentation_opt_in_preserves_udp_round_trip() {
    let selected = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ordinary = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy = reservation.local_addr().unwrap();
    let route = |origin: &UdpSocket, outbound: &str| {
        json!({
            "conditions": {"all": [
                {"network": "udp"}, {"ip_cidr": ["127.0.0.1/32"]},
                {"destination_port": [origin.local_addr().unwrap().port()]},
            ]},
            "client_chain": outbound,
        })
    };
    let config = json!([
        {"client_group": "fragmentation-allowed", "client_chain": "direct",
         "ip_family": "ipv4_only", "udp_allow_ipv4_fragmentation": true},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false,
         "rules": [route(&selected, "fragmentation-allowed"), route(&ordinary, "direct"),
                   {"conditions": {"any_destination": true}, "action": "block"}]},
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(reservation);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let payload: [u8; 1301] = std::array::from_fn(|index| (index % 251) as u8);
    timeout(Duration::from_secs(8), async {
        let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
            .await
            .unwrap();
        assert_ipv4_udp_echo(&association, &selected, &payload).await;
        assert_ipv4_udp_echo(&association, &ordinary, &payload).await;

        let mut selected_extra = [0; 2048];
        let mut ordinary_extra = [0; 2048];
        assert!(
            timeout(Duration::from_millis(100), async {
                tokio::select! {
                    _packet = selected.recv_from(&mut selected_extra) => _packet,
                    _packet = ordinary.recv_from(&mut ordinary_extra) => _packet,
                }
            })
            .await
            .is_err(),
            "the owned UDP origin received a duplicate datagram"
        );
    })
    .await
    .expect("the owned IPv4 UDP echo did not complete");
}
