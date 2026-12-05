use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::time::Duration;

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::Process;

#[tokio::test]
async fn socks_udp_direct_preserves_empty_first_datagram_and_reply() {
    for (ip, cidr) in [
        (IpAddr::V4(Ipv4Addr::LOCALHOST), "127.0.0.1/32"),
        (IpAddr::V6(Ipv6Addr::LOCALHOST), "::1/128"),
    ] {
        let listen = SocketAddr::new(ip, 0);
        let origin = UdpSocket::bind(listen).await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let reservation = TcpListener::bind(listen).unwrap();
        let proxy_addr = reservation.local_addr().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("stand.yaml");
        let config = json!([{
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [{
                "conditions": {"all": [
                    {"network": "udp"}, {"ip_cidr": [cidr]},
                    {"destination_port": [origin_addr.port()]}
                ]},
                "client_chain": "direct",
            }],
        }]);
        std::fs::write(&path, config.to_string()).unwrap();
        drop(reservation);
        let mut proxy = Process::start(&path, &["--no-reload"]);
        proxy.wait_for("Servers ready").await;

        timeout(Duration::from_secs(5), async {
            let association = Socks5UdpAssociation::connect(&ip.to_string(), proxy_addr.port())
                .await
                .unwrap();
            let relay = association.relay_addr();
            assert_eq!(relay.ip(), ip);
            let destination = SocksDestination::Ip(origin_addr);
            let mut established_peer = None;
            let mut buffer = [0; 128];

            for (request, reply) in [
                (b"".as_slice(), b"".as_slice()),
                (b"next request".as_slice(), b"next reply".as_slice()),
                (b"".as_slice(), b"".as_slice()),
            ] {
                let frame = encode_udp_datagram(&destination, request).unwrap();
                association.socket().send_to(&frame, relay).await.unwrap();
                let (length, peer) = origin.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..length], request);
                assert_eq!(peer.ip(), ip);
                assert_eq!(peer, *established_peer.get_or_insert(peer));
                assert_eq!(origin.send_to(reply, peer).await.unwrap(), reply.len());

                let (length, source) = association.socket().recv_from(&mut buffer).await.unwrap();
                assert_eq!(source, relay);
                let expected = encode_udp_datagram(&destination, reply).unwrap();
                assert_eq!(&buffer[..length], expected);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("SOCKS UDP exchange timed out over {ip}"));
    }
}
