use std::{io::ErrorKind, net::SocketAddr, time::Duration};

use blazecore_domain::datagram_setup::FIRST_DATAGRAM_PEEK;
use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use serde_json::{Value, json};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{sleep, timeout};

use super::diagnostics::{
    SECRET, anti_dpi_rejection_totals, configured_anti_dpi_plans,
    configured_anti_dpi_plans_without_udp_repeats, connections_snapshot, rules_snapshot,
};
use super::discord::{voice_ip_discovery_request, voice_ip_discovery_response};
use super::{
    ORDINARY, PROTECTED, Process, check_tcp_exchange, quinn_initial, quinn_initials, replace_config,
};

async fn receive_datagrams<'a>(
    origin: &UdpSocket,
    expected: impl IntoIterator<Item = &'a [u8]>,
) -> SocketAddr {
    let mut buffer = vec![0; 8192];
    let mut source = None;
    for expected in expected {
        let (len, peer) =
            tokio::time::timeout(Duration::from_secs(3), origin.recv_from(&mut buffer))
                .await
                .expect("expected input did not reach the UDP origin")
                .unwrap();
        assert_eq!(&buffer[..len], expected);
        assert_eq!(*source.get_or_insert(peer), peer);
    }
    source.unwrap()
}

async fn response_after<'a>(
    origin: &UdpSocket,
    expected: impl IntoIterator<Item = &'a [u8]>,
) -> SocketAddr {
    let source = receive_datagrams(origin, expected).await;
    origin.send_to(b"accepted", source).await.unwrap();
    source
}

async fn opens(proxy: SocketAddr) -> Socks5UdpAssociation {
    Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap()
}

async fn exchange(
    association: &Socks5UdpAssociation,
    origin: &UdpSocket,
    bytes: &[u8],
    copies: usize,
) -> SocketAddr {
    let destination = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    exchange_to(association, origin, destination, bytes, copies).await
}

async fn exchange_to(
    association: &Socks5UdpAssociation,
    origin: &UdpSocket,
    destination: SocksDestination,
    bytes: &[u8],
    copies: usize,
) -> SocketAddr {
    let (response, peer) = tokio::join!(
        association.send_to_with_timeout(destination, bytes, Duration::from_secs(3)),
        response_after(origin, std::iter::repeat_n(bytes, copies))
    );
    assert_eq!(response.unwrap(), b"accepted");
    peer
}

async fn no_extra_copy(origin: &UdpSocket) {
    let mut buffer = [0; 8192];
    assert!(
        tokio::time::timeout(Duration::from_millis(150), origin.recv_from(&mut buffer))
            .await
            .is_err(),
        "unexpected datagram at the local UDP origin"
    );
}

async fn send_initial(association: &Socks5UdpAssociation, datagram: &[u8]) {
    let destination = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    let datagram = encode_udp_datagram(&destination, datagram).unwrap();
    association
        .socket()
        .send_to(&datagram, association.relay_addr())
        .await
        .unwrap();
}

async fn assert_late_initial_is_forwarded_without_repeat(
    proxy: SocketAddr,
    origin: &UdpSocket,
    first: &[u8],
    second: &[u8],
) {
    let association = opens(proxy).await;
    send_initial(&association, first).await;
    let peer = receive_datagrams(origin, [first, first]).await;

    sleep(FIRST_DATAGRAM_PEEK.timeout + Duration::from_millis(50)).await;

    assert_eq!(exchange(&association, origin, second, 1).await, peer);
    no_extra_copy(origin).await;
}

async fn exchange_fragmented_flight(
    association: &Socks5UdpAssociation,
    origin: &UdpSocket,
    first: &[u8],
    second: &[u8],
) -> SocketAddr {
    send_initial(association, first).await;
    send_initial(association, first).await;
    let destination = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    let (response, peer) = tokio::join!(
        association.send_to_with_timeout(destination, second, Duration::from_secs(3)),
        response_after(origin, [first, first, first, second, second]),
    );
    assert_eq!(response.unwrap(), b"accepted");
    peer
}

async fn assert_fragmented_client_hello_repeats_once(
    proxy: SocketAddr,
    origin: &UdpSocket,
    later_initial: &[u8],
) {
    let flight = quinn_initials(rustls::NamedGroup::X25519MLKEM768, 2).await;
    let [first, second] = flight.as_slice() else {
        panic!("expected two Quinn Initial datagrams");
    };
    assert_ne!(first, second);
    let association = opens(proxy).await;
    let peer = exchange_fragmented_flight(&association, origin, first, second).await;

    for datagram in [first.as_slice(), second.as_slice(), later_initial] {
        assert_eq!(exchange(&association, origin, datagram, 1).await, peer);
    }
    no_extra_copy(origin).await;
    assert_late_initial_is_forwarded_without_repeat(proxy, origin, first, second).await;
}

fn config(address: SocketAddr, origin: SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": {"strategy": "quic_initial_repeat"}}}},
        {
            "address": address,
            "protocol": {"type": "socks"},
            "rules": [{
                "conditions": {"network": "udp"},
                "anti_dpi": "repeat",
                "override_address": origin,
            }]
        }
    ])
}

#[tokio::test]
async fn anti_dpi_quic_initial_repeat_recovers_one_dropped_initial() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let config = config(address, origin.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    let packet = quinn_initial().await;
    let association = opens(address).await;
    exchange(&association, &origin, &packet, 2).await;
    exchange(&association, &origin, &packet, 1).await;
    no_extra_copy(&origin).await;

    assert_fragmented_client_hello_repeats_once(address, &origin, &packet).await;

    let mut damaged = packet.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let mut trailing = packet.clone();
    trailing.extend_from_slice(b"trailing bytes");
    for bytes in [damaged.as_slice(), trailing.as_slice(), b"ordinary UDP"] {
        let association = opens(address).await;
        exchange(&association, &origin, bytes, 1).await;
        no_extra_copy(&origin).await;
    }
}

#[tokio::test]
async fn anti_dpi_quic_initial_repeat_accepts_out_of_order_client_hello_fragments() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let mut config = config(proxy_addr, origin.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["repeat"]["repeat_copies"] = json!(2);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    let flight = quinn_initials(rustls::NamedGroup::X25519MLKEM768, 2).await;
    let [head, tail] = flight.as_slice() else {
        panic!("expected two Quinn Initial datagrams");
    };
    assert_ne!(head, tail);
    timeout(Duration::from_secs(8), async {
        let association = opens(proxy_addr).await;
        send_initial(&association, tail).await;
        let peer = receive_datagrams(&origin, [tail.as_slice()]).await;

        // Keep the origin silent until the head and its copies arrive.
        assert_eq!(exchange(&association, &origin, head, 3).await, peer);
        no_extra_copy(&origin).await;
    })
    .await
    .expect("the out-of-order QUIC Initial exchange did not complete");
}

#[tokio::test]
async fn anti_dpi_quic_version_negotiation_shares_repeat_budget_across_versions() {
    let v2 = blazecore_test_support::quic::rfc9369_v2_client_initial();
    let v1 = quinn_initial().await;
    assert_eq!(&v2[1..5], &0x6b33_43cf_u32.to_be_bytes());
    assert_eq!(&v1[1..5], &1_u32.to_be_bytes());
    let v1_dcid_len = usize::from(v1[5]);
    assert!(v1_dcid_len >= 8);
    assert_ne!(&v1[6..6 + v1_dcid_len], &v2[6..14]);

    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (version_server, _) = super::http3::origin();
    let version_addr = version_server.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let mut config = config(proxy_addr, origin.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["repeat"] = json!({
        "strategy": "quic_initial_repeat",
        "repeat_copies": 2,
        "max_initial_datagrams": 2,
        "max_repeat_payload_bytes": 2 * v2.len() + v1.len(),
    });
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    timeout(Duration::from_secs(8), async {
        let association = opens(proxy_addr).await;
        let destination = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
        let origin_negotiation = async {
            let peer = receive_datagrams(&origin, [v2.as_slice(); 3]).await;
            // The owned Quinn endpoint supports v1 and generates Version Negotiation for v2.
            origin.send_to(&v2, version_addr).await.unwrap();
            let mut datagram = [0; 128];
            let (len, server) = origin.recv_from(&mut datagram).await.unwrap();
            assert_eq!(server, version_addr);
            let negotiation = &datagram[..len];
            assert_eq!(&negotiation[1..5], &[0; 4]);
            assert_eq!(&negotiation[5..7], &[0, 8]);
            assert_eq!(&negotiation[7..15], &v2[6..14]);
            let (versions, remainder) = negotiation[15..].as_chunks::<4>();
            assert!(remainder.is_empty());
            assert!(versions.contains(&1_u32.to_be_bytes()));
            origin.send_to(negotiation, peer).await.unwrap();
            (negotiation.to_vec(), peer)
        };
        let (reply, (negotiation, peer)) = tokio::join!(
            association.send_to_with_timeout(destination, &v2, Duration::from_secs(3)),
            origin_negotiation,
        );
        assert_eq!(reply.unwrap(), negotiation);

        // The fixture supplies the independent v1 flight. Only one copy fits after the v2 copies.
        assert_eq!(exchange(&association, &origin, &v1, 2).await, peer);
        no_extra_copy(&origin).await;
    })
    .await
    .expect("the local QUIC Version Negotiation exchange did not complete");
}

async fn bind_dual_transport_origin() -> std::io::Result<(TcpListener, UdpSocket)> {
    let mut retries = 15;
    loop {
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        match TcpListener::bind(udp.local_addr()?).await {
            Ok(tcp) => return Ok((tcp, udp)),
            Err(error)
                if retries > 0
                    && (error.kind() == ErrorKind::AddrInUse
                        || (cfg!(windows) && error.raw_os_error() == Some(10013))) =>
            {
                // A port assigned by the UDP stack can be reserved by the TCP stack.
                retries -= 1;
            }
            Err(error) => return Err(error),
        }
    }
}

#[tokio::test]
async fn anti_dpi_named_direct_outbound_selects_profiles_per_transport() {
    let (tcp_origin, udp_origin) = bind_dual_transport_origin().await.unwrap();
    let origin_addr = tcp_origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "trim-host": {"strategy": "http_host_case", "trim_host_ows": true},
            "repeat": {"strategy": "quic_initial_repeat"},
        }}},
        {
            "client_group": "protected-direct",
            "anti_dpi": {"tcp": "trim-host", "udp": "repeat"},
            "client_chain": "direct",
        },
        {
            "address": address,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                {
                    "conditions": {"domain": [PROTECTED]},
                    "client_chain": "protected-direct",
                    "override_address": origin_addr,
                },
                {
                    "conditions": {"domain": [ORDINARY]},
                    "client_chain": "direct",
                    "override_address": origin_addr,
                },
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    let request = b"GET / HTTP/1.1\r\nHost:\t local.test:8080 \t\r\n\r\n";
    let trimmed = b"GET / HTTP/1.1\r\nHost:local.test:8080\r\n\r\n";
    let initial = quinn_initial().await;
    for (name, expected, copies) in [
        (PROTECTED, trimmed.as_slice(), 2),
        (ORDINARY, request.as_slice(), 1),
    ] {
        check_tcp_exchange(address, &tcp_origin, name, request, expected).await;
        let association = timeout(Duration::from_secs(5), opens(address))
            .await
            .expect("SOCKS UDP association setup timed out");
        let target = SocksDestination::Hostname(name.into(), 443);
        let (reply, _) = tokio::join!(
            association.send_to_with_timeout(target, &initial, Duration::from_secs(5)),
            response_after(&udp_origin, std::iter::repeat_n(initial.as_slice(), copies)),
        );
        assert_eq!(reply.unwrap(), b"accepted", "UDP reply for {name}");
        no_extra_copy(&udp_origin).await;
    }
}

#[tokio::test]
async fn anti_dpi_profiled_udp_accepts_only_the_selected_peer() {
    let selected = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ordinary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let selected_addr = selected.local_addr().unwrap();
    let ordinary_addr = ordinary.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "repeat": {"strategy": "quic_initial_repeat"},
        }}},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"destination_port": [selected_addr.port()]}, "anti_dpi": "repeat"},
                {"conditions": {"destination_port": [ordinary_addr.port()]}},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(reservation);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    timeout(Duration::from_secs(8), async {
        let association = opens(proxy).await;
        let request = b"selected request";
        let (reply, ()) = tokio::join!(
            association.send_to_with_timeout(
                SocksDestination::Ip(selected_addr),
                request,
                Duration::from_secs(3),
            ),
            async {
                let peer = receive_datagrams(&selected, [request.as_slice()]).await;
                ordinary
                    .send_to(b"ordinary fixture reply", peer)
                    .await
                    .unwrap();
                selected
                    .send_to(b"selected fixture reply", peer)
                    .await
                    .unwrap();
            }
        );
        assert_eq!(reply.unwrap(), b"selected fixture reply");

        let mut buffer = [0; 128];
        assert!(
            timeout(
                Duration::from_millis(150),
                association.socket().recv_from(&mut buffer)
            )
            .await
            .is_err(),
            "the profiled destination delivered an additional reply"
        );

        exchange_to(
            &association,
            &ordinary,
            SocksDestination::Ip(ordinary_addr),
            b"ordinary request",
            1,
        )
        .await;
    })
    .await
    .expect("loopback UDP peer isolation exchange timed out");
}

#[tokio::test]
async fn anti_dpi_quic_repeat_budget_limits_fixed_and_mapped_profiles() {
    let flight = quinn_initials(rustls::NamedGroup::X25519MLKEM768, 2).await;
    let [first, second] = flight.as_slice() else {
        panic!("expected two Quinn Initial datagrams");
    };
    assert_ne!(first, second);
    let first = first.as_slice();
    let second = second.as_slice();
    let payload_limit = first.len();
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "default-repeat": {"strategy": "quic_initial_repeat"},
            "one-initial": {"strategy": "quic_initial_repeat", "max_initial_datagrams": 1},
            "fixed-payload": {"strategy": "udp_initial_repeat", "repeat_copies": 2,
                              "max_repeat_payload_bytes": payload_limit},
            "quic-payload": {"strategy": "quic_initial_repeat", "repeat_copies": 2,
                             "max_repeat_payload_bytes": payload_limit},
        }}},
        {"client_group": "mapped-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"quic": "one-initial"}}},
        {"client_group": "mapped-payload-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"quic": "quic-payload"}}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"domain": ["default.test"]}, "anti_dpi": "default-repeat",
                 "override_address": origin_addr},
                {"conditions": {"domain": ["fixed.test"]}, "anti_dpi": "one-initial",
                 "override_address": origin_addr},
                {"conditions": {"domain": ["mapped.test"]}, "client_chain": "mapped-direct",
                 "override_address": origin_addr},
                {"conditions": {"domain": ["fixed-payload.test"]}, "anti_dpi": "fixed-payload",
                 "override_address": origin_addr},
                {"conditions": {"domain": ["mapped-payload.test"]}, "client_chain": "mapped-payload-direct",
                 "override_address": origin_addr},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    assert_eq!(
        configured_anti_dpi_plans_without_udp_repeats(&rules_snapshot(controller).await),
        [
            Some(json!({"udp": "quic_initial_repeat"})),
            Some(json!({"udp": "quic_initial_repeat"})),
            Some(json!({"udp_protocols": {"quic": "quic_initial_repeat"}})),
            Some(json!({"udp": "udp_initial_repeat", "max_repeat_payload_bytes": payload_limit})),
            Some(json!({"udp_protocols": {"quic": "quic_initial_repeat"},
                        "max_repeat_payload_bytes": payload_limit})),
            None,
        ]
    );

    timeout(Duration::from_secs(12), async {
        let default = [first, first, second, second];
        let tightened = [first, first, second];
        for (host, expected) in [
            ("default.test", default.as_slice()),
            ("fixed.test", tightened.as_slice()),
            ("mapped.test", tightened.as_slice()),
            ("fixed-payload.test", tightened.as_slice()),
            ("mapped-payload.test", tightened.as_slice()),
        ] {
            let association = opens(proxy).await;
            let target = SocksDestination::Hostname(host.into(), 443);
            let datagram = encode_udp_datagram(&target, first).unwrap();
            association
                .socket()
                .send_to(&datagram, association.relay_addr())
                .await
                .unwrap();
            // The origin stays silent until it receives both fragments.
            let (response, _) = tokio::join!(
                association.send_to_with_timeout(target, second, Duration::from_secs(3)),
                response_after(&origin, expected.iter().copied())
            );
            assert_eq!(response.unwrap(), b"accepted", "UDP reply for {host}");
            no_extra_copy(&origin).await;
        }
    })
    .await
    .expect("QUIC Initial budget comparison timed out");
}

#[tokio::test]
async fn anti_dpi_named_direct_udp_initial_repeat_selects_one_protocol() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "repeat": {"strategy": "udp_initial_repeat"},
        }}},
        {"client_group": "protected-direct", "client_chain": "direct", "anti_dpi": "repeat"},
        {
            "address": address, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "udp"}, {"domain": [PROTECTED]}]},
                 "client_chain": "protected-direct", "override_address": origin_addr},
                {"conditions": {"domain": [ORDINARY]}, "client_chain": "direct",
                 "override_address": origin_addr},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    timeout(Duration::from_secs(12), async {
        let initial = quinn_initial().await;
        let discovery = voice_ip_discovery_request();
        let protected = SocksDestination::Hostname(PROTECTED.into(), 443);
        for (target, copies) in [
            (SocksDestination::Hostname(ORDINARY.into(), 443), 1),
            (protected.clone(), 2),
        ] {
            let association = opens(address).await;
            exchange_to(&association, &origin, target, &initial, copies).await;
            no_extra_copy(&origin).await;
        }

        let discord = opens(address).await;
        let (response, expected) = tokio::join!(
            discord.send_to_with_timeout(protected.clone(), &discovery, Duration::from_secs(3)),
            async {
                let bytes = discovery.as_slice();
                let peer = receive_datagrams(&origin, [bytes, bytes]).await;
                let response = voice_ip_discovery_response(&discovery, peer);
                origin.send_to(&response, peer).await.unwrap();
                response
            }
        );
        assert_eq!(response.unwrap(), expected.as_slice());
        no_extra_copy(&origin).await;

        let unmatched = opens(address).await;
        let peer = exchange_to(&unmatched, &origin, protected.clone(), b"ordinary UDP", 1).await;
        no_extra_copy(&origin).await;
        for bytes in [initial.as_slice(), discovery.as_slice()] {
            assert_eq!(
                exchange_to(&unmatched, &origin, protected.clone(), bytes, 1).await,
                peer
            );
            no_extra_copy(&origin).await;
        }
    })
    .await
    .expect("UDP Initial repeat exchanges did not finish");
}

async fn assert_udp_profile_rejects(
    proxy: SocketAddr,
    origin: &UdpSocket,
    fallback: &UdpSocket,
    host: &str,
    first: &[u8],
    initial: &[u8],
) {
    let association = opens(proxy).await;
    let destination = SocksDestination::Hostname(host.into(), 443);
    let healthy = SocksDestination::Hostname("fallback.test".into(), 443);

    for bytes in [first, initial] {
        let packet = encode_udp_datagram(&destination, bytes).unwrap();
        association
            .socket()
            .send_to(&packet, association.relay_addr())
            .await
            .unwrap();

        // The rejected destination must stay silent while another destination
        // on this same SOCKS association continues to send and receive.
        exchange_to(&association, fallback, healthy.clone(), b"healthy UDP", 1).await;
        tokio::join!(no_extra_copy(origin), no_extra_copy(fallback));
    }
}

#[tokio::test]
async fn anti_dpi_named_direct_udp_protocol_profiles_retain_the_first_decision() {
    const STRICT: &str = "strict.test";
    const EXPLICIT_PASS: &str = "explicit-pass.test";
    const EXPLICIT_REJECT: &str = "explicit-reject.test";
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let fallback_addr = fallback.local_addr().unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "quic-repeat": {"strategy": "quic_initial_repeat"},
            "voice-repeat": {"strategy": "discord_discovery_repeat", "repeat_copies": 2},
        }}},
        {"client_group": "both", "client_chain": "direct", "anti_dpi": {"udp": {
            "quic": "quic-repeat", "discord": "voice-repeat", "unmatched": "reject",
        }}},
        {"client_group": "strict-quic", "client_chain": "direct", "anti_dpi": {"udp": {
            "quic": "quic-repeat", "unmatched": "reject",
        }}},
        {"client_group": "default-quic", "client_chain": "direct", "anti_dpi": {"udp": {
            "quic": "quic-repeat",
        }}},
        {"client_group": "explicit-pass", "client_chain": "direct", "anti_dpi": {"udp": {
            "quic": "quic-repeat", "discord": {"action": "pass"}, "unmatched": "reject",
        }}},
        {"client_group": "explicit-reject", "client_chain": "direct", "anti_dpi": {"udp": {
            "quic": "quic-repeat", "discord": {"action": "reject"}, "unmatched": "pass",
        }}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"domain": [PROTECTED]}, "client_chain": "both",
                 "override_address": origin_addr},
                {"conditions": {"domain": [STRICT]}, "client_chain": "strict-quic",
                 "override_address": origin_addr},
                {"conditions": {"domain": [ORDINARY]}, "client_chain": "default-quic",
                 "override_address": origin_addr},
                {"conditions": {"domain": [EXPLICIT_PASS]}, "client_chain": "explicit-pass",
                 "override_address": origin_addr},
                {"conditions": {"domain": [EXPLICIT_REJECT]}, "client_chain": "explicit-reject",
                 "override_address": origin_addr},
                {"conditions": {"domain": [STRICT, EXPLICIT_PASS, EXPLICIT_REJECT, "fallback.test"]},
                 "client_chain": "direct", "override_address": fallback_addr},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    assert_eq!(
        configured_anti_dpi_plans_without_udp_repeats(&rules_snapshot(controller).await),
        [
            Some(json!({"udp_protocols": {
                "quic": "quic_initial_repeat", "discord": "discord_discovery_repeat",
                "unmatched": "reject",
            }})),
            Some(json!({"udp_protocols": {"quic": "quic_initial_repeat", "unmatched": "reject"}})),
            Some(json!({"udp_protocols": {"quic": "quic_initial_repeat"}})),
            Some(json!({"udp_protocols": {
                "quic": "quic_initial_repeat", "discord": {"action": "pass"}, "unmatched": "reject",
            }})),
            Some(json!({"udp_protocols": {
                "quic": "quic_initial_repeat", "discord": {"action": "reject"},
            }})),
            None,
            None,
        ]
    );

    timeout(Duration::from_secs(12), async {
        let initial = quinn_initial().await;
        let discovery = voice_ip_discovery_request();
        let protected = SocksDestination::Hostname(PROTECTED.into(), 443);
        let quic = opens(proxy).await;
        let quic_peer = exchange_to(&quic, &origin, protected.clone(), &initial, 2).await;
        no_extra_copy(&origin).await;
        assert_eq!(
            exchange_to(&quic, &origin, protected.clone(), &discovery, 1).await,
            quic_peer
        );
        no_extra_copy(&origin).await;

        let discord = opens(proxy).await;
        let (reply, (discord_peer, expected)) = tokio::join!(
            discord.send_to_with_timeout(protected.clone(), &discovery, Duration::from_secs(3)),
            async {
                let bytes = discovery.as_slice();
                let peer = receive_datagrams(&origin, [bytes, bytes, bytes]).await;
                let response = voice_ip_discovery_response(&discovery, peer);
                origin.send_to(&response, peer).await.unwrap();
                (peer, response)
            }
        );
        assert_eq!(reply.unwrap(), expected.as_slice());
        no_extra_copy(&origin).await;
        assert_eq!(
            exchange_to(&discord, &origin, protected, &initial, 1).await,
            discord_peer
        );
        no_extra_copy(&origin).await;

        let explicit = SocksDestination::Hostname(EXPLICIT_PASS.into(), 443);
        let first_discovery = opens(proxy).await;
        let peer = exchange_to(&first_discovery, &origin, explicit.clone(), &discovery, 1).await;
        assert_eq!(
            exchange_to(&first_discovery, &origin, explicit.clone(), &initial, 1).await,
            peer
        );
        no_extra_copy(&origin).await;
        let first_quic = opens(proxy).await;
        exchange_to(&first_quic, &origin, explicit, &initial, 2).await;
        no_extra_copy(&origin).await;

        let explicit = SocksDestination::Hostname(EXPLICIT_REJECT.into(), 443);
        let first_opaque = opens(proxy).await;
        let peer = exchange_to(&first_opaque, &origin, explicit.clone(), b"opaque UDP", 1).await;
        for packet in [discovery.as_slice(), initial.as_slice()] {
            assert_eq!(
                exchange_to(&first_opaque, &origin, explicit.clone(), packet, 1).await,
                peer
            );
        }
        no_extra_copy(&origin).await;
        let first_quic = opens(proxy).await;
        exchange_to(&first_quic, &origin, explicit, &initial, 2).await;
        no_extra_copy(&origin).await;
        assert!(anti_dpi_rejection_totals(controller).await.is_none());

        for (index, (host, first)) in [
            (STRICT, discovery.as_slice()),
            (STRICT, b"opaque UDP"),
            (EXPLICIT_PASS, b"opaque UDP"),
            (EXPLICIT_REJECT, discovery.as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            assert_udp_profile_rejects(proxy, &origin, &fallback, host, first, &initial).await;
            assert_eq!(
                anti_dpi_rejection_totals(controller).await,
                Some(json!({"tcpFlows": 0, "udpDestinations": index + 1}))
            );
        }

        let ordinary = SocksDestination::Hostname(ORDINARY.into(), 443);
        let pass = opens(proxy).await;
        let peer = exchange_to(&pass, &origin, ordinary.clone(), b"opaque UDP", 1).await;
        no_extra_copy(&origin).await;
        assert_eq!(
            exchange_to(&pass, &origin, ordinary, &initial, 1).await,
            peer
        );
        no_extra_copy(&origin).await;
        assert_eq!(
            anti_dpi_rejection_totals(controller).await,
            Some(json!({"tcpFlows": 0, "udpDestinations": 4}))
        );
    })
    .await
    .expect("UDP protocol profile exchanges did not finish");
}

async fn bind_after_release(address: SocketAddr) -> UdpSocket {
    timeout(Duration::from_secs(3), async {
        loop {
            match UdpSocket::bind(address).await {
                Ok(socket) => return socket,
                Err(error) if error.kind() == ErrorKind::AddrInUse => {
                    sleep(Duration::from_millis(20)).await;
                }
                Err(error) => panic!("checking UDP socket {address}: {error}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("UDP socket {address} was not released"))
}

fn rules_generation(snapshot: &[u8]) -> u64 {
    let response: Value = serde_json::from_slice(snapshot).unwrap();
    response["blazecoreGeneration"].as_u64().unwrap()
}

fn association_generations(snapshot: &Value, association: &Socks5UdpAssociation) -> Vec<u64> {
    let source_port = association
        .socket()
        .local_addr()
        .unwrap()
        .port()
        .to_string();
    snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|flow| {
            flow["metadata"]["network"] == "udp" && flow["metadata"]["sourcePort"] == source_port
        })
        .map(|flow| flow["blazecoreGeneration"].as_u64().unwrap())
        .collect()
}

#[tokio::test]
async fn anti_dpi_quic_reload_retains_the_association_and_releases_its_sockets_on_close() {
    let packet = quinn_initial().await;
    let old_cap = packet.len();
    let new_cap = old_cap - 1;
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let mut config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "repeat": {"strategy": "quic_initial_repeat", "max_repeat_payload_bytes": old_cap},
        }}},
        {"client_group": "strict-quic", "client_chain": "direct",
         "anti_dpi": {"udp": {"quic": "repeat", "unmatched": "reject"}}},
        {"address": address, "protocol": {"type": "socks"}, "sniff": false, "rules": [{
            "conditions": {"any": [{"protocol": "quic"}, {"domain": [PROTECTED]}]},
            "client_chain": "strict-quic", "override_address": origin.local_addr().unwrap(),
        }]},
        {"clash_api_address": controller, "secret": SECRET},
    ]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    replace_config(&path, &config);
    drop((reservation, controller_reservation));
    let mut proxy = Process::start(&path, &[]);
    proxy.wait_for("Servers ready").await;

    let expected_plan = |cap| {
        [Some(json!({
            "udp_protocols": {"quic": "quic_initial_repeat", "unmatched": "reject"},
            "max_repeat_payload_bytes": cap,
            "udp_repeats": {"quic": {
                "repeat_copies": 1, "repeat_delay_ms": null, "repeat_window_ms": 300,
                "max_repeat_payload_bytes": cap, "max_initial_datagrams": 4,
            }},
        }))]
    };
    let before = rules_snapshot(controller).await;
    let old_generation = rules_generation(&before);
    assert_eq!(configured_anti_dpi_plans(&before), expected_plan(old_cap));
    let destination = SocksDestination::Hostname(PROTECTED.into(), 443);
    let old = opens(address).await;
    let old_peer = exchange_to(&old, &origin, destination.clone(), &packet, 2).await;

    config[0]["global_settings"]["anti_dpi_profiles"]["repeat"]["max_repeat_payload_bytes"] =
        json!(new_cap);
    let mut invalid = config.clone();
    invalid[2]["rules"][0]["conditions"] = json!({"protocol": "discord"});
    replace_config(&path, &invalid);
    proxy
        .wait_for("anti_dpi strict UDP protocol map rejects every possible match for this rule")
        .await;
    assert_eq!(rules_snapshot(controller).await, before);
    assert_eq!(
        exchange_to(&old, &origin, destination.clone(), b"retained", 1).await,
        old_peer
    );
    let retained = opens(address).await;
    let retained_peer = exchange_to(&retained, &origin, destination.clone(), &packet, 2).await;
    assert_ne!(retained_peer, old_peer);
    no_extra_copy(&origin).await;
    let unchanged = connections_snapshot(controller).await;
    assert_eq!(association_generations(&unchanged, &old), [old_generation]);
    assert_eq!(
        association_generations(&unchanged, &retained),
        [old_generation]
    );
    drop(retained);

    replace_config(&path, &config);
    proxy.wait_for("Servers ready").await;
    let committed = rules_snapshot(controller).await;
    let new_generation = rules_generation(&committed);
    assert!(new_generation > old_generation);
    assert_eq!(
        configured_anti_dpi_plans(&committed),
        expected_plan(new_cap)
    );

    let new = opens(address).await;
    let new_peer = exchange_to(&new, &origin, destination.clone(), &packet, 1).await;
    no_extra_copy(&origin).await;
    assert_ne!(old_peer, new_peer);
    assert_eq!(
        exchange_to(&old, &origin, destination.clone(), b"still open", 1).await,
        old_peer
    );

    let fresh_destination = SocksDestination::Hostname(PROTECTED.into(), 444);
    let old_fresh_peer = exchange_to(&old, &origin, fresh_destination, &packet, 2).await;
    assert_ne!(old_fresh_peer, old_peer);
    assert_ne!(old_fresh_peer, new_peer);
    no_extra_copy(&origin).await;
    let active = connections_snapshot(controller).await;
    assert_eq!(
        association_generations(&active, &old),
        [old_generation, old_generation]
    );
    assert_eq!(association_generations(&active, &new), [new_generation]);

    let relay = old.relay_addr();
    drop(old);
    let (_relay_socket, _outbound_socket, _fresh_destination_socket) = tokio::join!(
        bind_after_release(relay),
        bind_after_release(old_peer),
        bind_after_release(old_fresh_peer),
    );
    assert_eq!(
        exchange_to(&new, &origin, destination, b"other flow", 1).await,
        new_peer
    );
}
