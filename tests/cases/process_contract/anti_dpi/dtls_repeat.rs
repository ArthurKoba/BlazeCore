use std::{net::SocketAddr, ops::Range, path::Path, time::Duration};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use serde_json::{Value, json};
use tokio::{net::UdpSocket, time::timeout};

use super::{Process, replace_config};

const UDP_TIMEOUT: Duration = Duration::from_secs(3);
const QUIET_WINDOW: Duration = Duration::from_millis(350);
const PARTIAL_QUIET: Duration = Duration::from_millis(25);
const REPLY: &[u8] = b"owned DTLS test peer";

// The same captured classic DTLS records used by the sniffer tests in src/sniff/udp.rs.
const CLIENT_HELLO: &str = concat!(
    "16fefd0000000000000000007e010000720000000000000072fefd",
    "668a43523798e064bd806d0c87660de9c611a59bbdfc3892c4e072d94f2cafc4",
    "0000000cc02bc02fc00ac014c02cc0300100003c000d0010000e0403050306030401050106010807",
    "ff01000100000a00080006001d00170018000b00020100000e000900060008000700010000170000",
);
const ENCRYPTED_APPLICATION: &str = concat!(
    "17fefd000100000000000100440001000000000001a4f682b77ecadd10f3f3a2f78d905662",
    "12366ff8209fd77314f5a49352f9bb9bd12f4daba0b4736ae29e46b9714d3b424b3e6d0234736619b5aa0d3f",
);

fn decode_hex(hex: &str) -> Vec<u8> {
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn server_hello() -> Vec<u8> {
    // Plaintext DTLS 1.2 ServerHello with no session ID or extensions.
    let mut packet = decode_hex("16fefd00000000000000000032020000260000000000000026fefd");
    packet.extend_from_slice(&[0x5a; 32]);
    packet.extend_from_slice(&[0, 0xc0, 0x2b, 0]);
    packet
}

fn client_hello_fragment(hello: &[u8], sequence: u8, range: Range<usize>) -> Vec<u8> {
    let fragment = &hello[25..][range.clone()];
    let mut result = hello[..25].to_vec();
    result[10] = sequence;
    result[11..13].copy_from_slice(&u16::try_from(12 + fragment.len()).unwrap().to_be_bytes());
    // Keep epoch, handshake message sequence and total logical length from the capture.
    result[19..22].copy_from_slice(&u32::try_from(range.start).unwrap().to_be_bytes()[1..]);
    result[22..25].copy_from_slice(&u32::try_from(fragment.len()).unwrap().to_be_bytes()[1..]);
    result.extend_from_slice(fragment);
    result
}

async fn expect_native(origin: &UdpSocket, payload: &[u8]) -> SocketAddr {
    let mut incoming = [0; 2048];
    let (length, sender) = timeout(UDP_TIMEOUT, origin.recv_from(&mut incoming))
        .await
        .expect("DTLS test datagram did not reach the local origin")
        .unwrap();
    assert_eq!(&incoming[..length], payload);
    assert!(sender.ip().is_loopback());
    sender
}

async fn expect_no_copy(origin: &UdpSocket, wait: Duration) {
    assert!(
        timeout(wait, origin.recv_from(&mut [0; 2048]))
            .await
            .is_err(),
        "the local DTLS route sent an extra datagram before the reply"
    );
}

async fn send_socks_datagram(
    socks: &Socks5UdpAssociation,
    target: &SocksDestination,
    payload: &[u8],
) {
    let frame = encode_udp_datagram(target, payload).unwrap();
    assert_eq!(
        socks
            .socket()
            .send_to(&frame, socks.relay_addr())
            .await
            .unwrap(),
        frame.len(),
    );
}

async fn expect_socks_datagram(
    socks: &Socks5UdpAssociation,
    target: &SocksDestination,
    data: &[u8],
) {
    let expected = encode_udp_datagram(target, data).unwrap();
    let mut frame = [0; 2048];
    let (length, sender) = timeout(UDP_TIMEOUT, socks.socket().recv_from(&mut frame))
        .await
        .expect("the response did not reach SOCKS")
        .unwrap();
    assert_eq!(sender, socks.relay_addr());
    assert_eq!(&frame[..length], expected);
}

async fn exchange(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    payload: &[u8],
    expected_copies: usize,
) -> SocketAddr {
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let (response, sender) = tokio::join!(
        socks.send_to_with_timeout(target, payload, UDP_TIMEOUT),
        async {
            let sender = expect_native(origin, payload).await;
            for _ in 0..expected_copies {
                assert_eq!(expect_native(origin, payload).await, sender);
            }
            expect_no_copy(origin, QUIET_WINDOW).await;
            origin.send_to(REPLY, sender).await.unwrap();
            sender
        },
    );
    assert_eq!(response.unwrap(), REPLY);
    sender
}

async fn check_first_packet(
    proxy: SocketAddr,
    origin: &UdpSocket,
    first: &[u8],
    expected_copies: usize,
    follow_up: &[u8],
) {
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let sender = exchange(&socks, origin, first, expected_copies).await;
    assert_eq!(exchange(&socks, origin, follow_up, 0).await, sender);
}

async fn start_dtls_proxy(
    path: &Path,
    fixed: &[(SocketAddr, &str)],
    mapped: SocketAddr,
    profiles: Value,
    mapped_profile: &str,
) -> (SocketAddr, Process) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let udp_port = |origin: SocketAddr| {
        json!({"all": [
            {"network": "udp"},
            {"ip_cidr": ["127.0.0.1/32"]},
            {"destination_port": [origin.port()]},
        ]})
    };
    let mut rules: Vec<_> = fixed
        .iter()
        .map(|&(address, profile)| json!({"conditions": udp_port(address), "anti_dpi": profile}))
        .collect();
    rules.extend([
        json!({"conditions": udp_port(mapped), "client_chain": "dtls-direct"}),
        json!({"conditions": {"any_destination": true}, "action": "block"}),
    ]);
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": profiles}},
        {"client_group": "dtls-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"dtls": mapped_profile, "unmatched": "reject"}}},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": rules},
    ]);
    replace_config(path, &config);
    drop(reservation);
    let mut process = Process::start(path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    (proxy, process)
}

#[tokio::test]
async fn anti_dpi_dtls_repeats_only_the_complete_first_client_hello() {
    let fixed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mapped = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_dtls_proxy(
        &directory.path().join("config.yaml"),
        &[(fixed.local_addr().unwrap(), "hello")],
        mapped.local_addr().unwrap(),
        json!({"hello": {"strategy": "dtls_client_hello_repeat"}}),
        "hello",
    )
    .await;
    let hello = decode_hex(CLIENT_HELLO);
    assert_eq!(hello.len(), 139);
    timeout(Duration::from_secs(12), async {
        for origin in [&fixed, &mapped] {
            check_first_packet(proxy, origin, &hello, 1, b"later ordinary UDP").await;
        }
        for ineligible in [
            server_hello(),
            decode_hex(ENCRYPTED_APPLICATION),
            client_hello_fragment(&hello, 0, 0..32),
        ] {
            check_first_packet(proxy, &mapped, &ineligible, 0, &hello).await;
        }
    })
    .await
    .expect("the local SOCKS DTLS exchanges did not finish");
}

async fn check_fragmented_hello(
    proxy: SocketAddr,
    origin: &UdpSocket,
    fragments: &[Vec<u8>; 3],
    repeat: bool,
) {
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let (last, partial) = fragments.split_last().unwrap();
    let mut peer = None;
    for fragment in partial {
        send_socks_datagram(&socks, &target, fragment).await;
        let sender = expect_native(origin, fragment).await;
        assert_eq!(*peer.get_or_insert(sender), sender);
        expect_no_copy(origin, PARTIAL_QUIET).await;
    }

    let peer = peer.unwrap();
    let (reply, ()) = tokio::join!(
        socks.send_to_with_timeout(target, last, UDP_TIMEOUT),
        async {
            assert_eq!(expect_native(origin, last).await, peer);
            if repeat {
                for fragment in fragments {
                    assert_eq!(expect_native(origin, fragment).await, peer);
                }
            }
            expect_no_copy(origin, QUIET_WINDOW).await;
            origin.send_to(REPLY, peer).await.unwrap();
        },
    );
    assert_eq!(reply.unwrap(), REPLY);
    assert_eq!(
        exchange(&socks, origin, b"later ordinary UDP", 0).await,
        peer
    );
}

#[tokio::test]
async fn anti_dpi_dtls_opt_in_repeats_each_fragment_only_after_the_first_hello_is_complete() {
    let default = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let enabled = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_dtls_proxy(
        &directory.path().join("config.yaml"),
        &[(default.local_addr().unwrap(), "hello")],
        enabled.local_addr().unwrap(),
        json!({
            "hello": {"strategy": "dtls_client_hello_repeat"},
            "fragmented": {
                "strategy": "dtls_client_hello_repeat",
                "max_initial_datagrams": 3,
                "repeat_delay_ms": 20,
            },
        }),
        "fragmented",
    )
    .await;

    let hello = decode_hex(CLIENT_HELLO);
    let body = &hello[25..];
    assert_eq!(body.len(), 114);
    assert_eq!(body[34..36], [0, 0]); // Empty session ID and cookie.
    let fragments = [
        client_hello_fragment(&hello, 0, 0..36),
        client_hello_fragment(&hello, 1, 36..72),
        client_hello_fragment(&hello, 2, 72..body.len()),
    ];
    timeout(Duration::from_secs(12), async {
        check_fragmented_hello(proxy, &default, &fragments, false).await;
        check_fragmented_hello(proxy, &enabled, &fragments, true).await;
    })
    .await
    .expect("the local fragmented DTLS SOCKS exchanges did not finish");
}

fn complete_handshake_lengths(packet: &mut [u8]) {
    let handshake_length = u16::try_from(packet.len() - 13).unwrap().to_be_bytes();
    let body_length = u32::try_from(packet.len() - 25).unwrap().to_be_bytes();
    packet[11..13].copy_from_slice(&handshake_length);
    packet[14..17].copy_from_slice(&body_length[1..]);
    packet[22..25].copy_from_slice(&body_length[1..]);
}

fn modeled_hello_verify_request(cookie: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 25];
    packet[..3].copy_from_slice(&[22, 0xfe, 0xff]);
    packet[13] = 3;
    packet.extend_from_slice(&[0xfe, 0xff, u8::try_from(cookie.len()).unwrap()]);
    packet.extend_from_slice(cookie);
    complete_handshake_lengths(&mut packet);
    packet
}

fn modeled_cookie_hello(first: &[u8], cookie: &[u8], same_random: bool) -> Vec<u8> {
    let mut packet = first.to_vec();
    let cookie_len_offset = 25 + 35 + usize::from(packet[25 + 34]);
    assert_eq!(packet[cookie_len_offset], 0);
    packet[cookie_len_offset] = u8::try_from(cookie.len()).unwrap();
    drop(packet.splice(
        cookie_len_offset + 1..cookie_len_offset + 1,
        cookie.iter().copied(),
    ));
    packet[18] = 1; // The client's handshake message sequence after HelloVerifyRequest.
    if !same_random {
        packet[27] ^= 1;
    }
    complete_handshake_lengths(&mut packet);
    packet
}

async fn check_cookie_retry(
    proxy: SocketAddr,
    origin: &UdpSocket,
    initial: &[u8],
    challenge: &[u8],
    retried: &[Vec<u8>; 2],
    repeat: bool,
) {
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let peer =
        exchange_initial_cookie_challenge(&socks, origin, &target, initial, challenge, repeat)
            .await;
    expect_no_copy(origin, PARTIAL_QUIET).await;

    send_socks_datagram(&socks, &target, &retried[0]).await;
    assert_eq!(expect_native(origin, &retried[0]).await, peer);
    expect_no_copy(origin, PARTIAL_QUIET).await;
    send_socks_datagram(&socks, &target, &retried[1]).await;
    assert_eq!(expect_native(origin, &retried[1]).await, peer);
    if repeat {
        check_paced_cookie_retry_copies(&socks, origin, &target, challenge, retried, peer).await;
    }
    check_ordinary_udp_after_cookie(&socks, origin, &target, peer).await;
}

async fn exchange_initial_cookie_challenge(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    target: &SocksDestination,
    initial: &[u8],
    challenge: &[u8],
    repeat: bool,
) -> SocketAddr {
    let (returned_challenge, peer) = tokio::join!(
        socks.send_to_with_timeout(target.clone(), initial, UDP_TIMEOUT),
        async {
            let peer = expect_native(origin, initial).await;
            assert_eq!(expect_native(origin, initial).await, peer);
            origin.send_to(challenge, peer).await.unwrap();
            if repeat {
                origin.send_to(challenge, peer).await.unwrap();
            }
            peer
        },
    );
    assert_eq!(returned_challenge.unwrap(), challenge);
    if repeat {
        expect_socks_datagram(socks, target, challenge).await;
    }
    peer
}

async fn check_paced_cookie_retry_copies(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    target: &SocksDestination,
    challenge: &[u8],
    retried: &[Vec<u8>; 2],
    peer: SocketAddr,
) {
    origin.send_to(challenge, peer).await.unwrap();
    let mut premature_copy = [0; 2048];
    tokio::select! {
        biased;
        _ = origin.recv_from(&mut premature_copy) => {
            panic!("a paced copy reached the origin before the late HelloVerifyRequest returned");
        }
        () = expect_socks_datagram(socks, target, challenge) => {}
    }
    for fragment in retried {
        assert_eq!(expect_native(origin, fragment).await, peer);
    }
}

async fn check_ordinary_udp_after_cookie(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    target: &SocksDestination,
    peer: SocketAddr,
) {
    expect_no_copy(origin, QUIET_WINDOW).await;
    origin.send_to(REPLY, peer).await.unwrap();
    expect_socks_datagram(socks, target, REPLY).await;
    assert_eq!(
        exchange(socks, origin, b"later ordinary UDP", 0).await,
        peer
    );
}

#[tokio::test]
async fn anti_dpi_dtls_repeats_only_the_opted_in_client_hello_matching_the_cookie_challenge() {
    let default = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let enabled = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_dtls_proxy(
        &directory.path().join("config.yaml"),
        &[(default.local_addr().unwrap(), "hello")],
        enabled.local_addr().unwrap(),
        json!({
            "hello": {"strategy": "dtls_client_hello_repeat", "max_initial_datagrams": 2},
            "cookie": {
                "strategy": "dtls_client_hello_repeat",
                "max_initial_datagrams": 2,
                "repeat_after_cookie": true,
                "repeat_delay_ms": 60,
            },
        }),
        "cookie",
    )
    .await;

    const COOKIE: &[u8] = b"owned-cookie-abc";
    let initial = decode_hex(CLIENT_HELLO);
    let challenge = modeled_hello_verify_request(COOKIE);
    timeout(Duration::from_secs(12), async {
        for (origin, cookie, same_random, repeat) in [
            (&enabled, COOKIE, true, true),
            (&default, COOKIE, true, false),
            (&enabled, b"owned-cookie-xyz".as_slice(), true, false),
            (&enabled, COOKIE, false, false),
        ] {
            let hello = modeled_cookie_hello(&initial, cookie, same_random);
            let body_len = hello.len() - 25;
            let retry = [
                client_hello_fragment(&hello, 1, 0..64),
                client_hello_fragment(&hello, 2, 64..body_len),
            ];
            check_cookie_retry(proxy, origin, &initial, &challenge, &retry, repeat).await;
        }
    })
    .await
    .expect("the local DTLS cookie retry exchanges did not finish");
}

async fn repeat_tail_first_hello(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    [head, tail]: [&[u8]; 2],
) -> SocketAddr {
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    send_socks_datagram(socks, &target, tail).await;
    let peer = expect_native(origin, tail).await;
    expect_no_copy(origin, PARTIAL_QUIET).await;

    send_socks_datagram(socks, &target, tail).await;
    assert_eq!(expect_native(origin, tail).await, peer);
    expect_no_copy(origin, PARTIAL_QUIET).await;

    send_socks_datagram(socks, &target, head).await;
    assert_eq!(expect_native(origin, head).await, peer);
    for fragment in [tail, head] {
        assert_eq!(expect_native(origin, fragment).await, peer);
    }
    peer
}

#[tokio::test]
async fn anti_dpi_dtls_repeats_reordered_unique_fragments_after_each_complete_hello() {
    let fixed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_dtls_proxy(
        &directory.path().join("config.yaml"),
        &[(fixed.local_addr().unwrap(), "hello")],
        origin.local_addr().unwrap(),
        json!({
            "hello": {"strategy": "dtls_client_hello_repeat"},
            "cookie": {
                "strategy": "dtls_client_hello_repeat",
                "max_initial_datagrams": 2,
                "repeat_after_cookie": true,
            },
        }),
        "cookie",
    )
    .await;

    const COOKIE: &[u8] = b"owned-cookie-abc";
    let initial = decode_hex(CLIENT_HELLO);
    let retried = modeled_cookie_hello(&initial, COOKIE, true);
    let challenge = modeled_hello_verify_request(COOKIE);
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    timeout(Duration::from_secs(12), async {
        let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
            .await
            .unwrap();
        let first = [
            client_hello_fragment(&initial, 0, 0..64),
            client_hello_fragment(&initial, 1, 64..initial.len() - 25),
        ];
        let peer = repeat_tail_first_hello(&socks, &origin, [&first[0], &first[1]]).await;

        origin.send_to(&challenge, peer).await.unwrap();
        expect_socks_datagram(&socks, &target, &challenge).await;
        let second = [
            client_hello_fragment(&retried, 2, 0..64),
            client_hello_fragment(&retried, 3, 64..retried.len() - 25),
        ];
        assert_eq!(
            repeat_tail_first_hello(&socks, &origin, [&second[0], &second[1]]).await,
            peer
        );
        expect_no_copy(&origin, QUIET_WINDOW).await;
        origin.send_to(REPLY, peer).await.unwrap();
        expect_socks_datagram(&socks, &target, REPLY).await;
        assert_eq!(
            exchange(&socks, &origin, b"later ordinary UDP", 0).await,
            peer
        );
    })
    .await
    .expect("the local reordered DTLS ClientHello exchanges did not finish");
}

async fn check_grouped_dtls_cookie_exchange(
    proxy: SocketAddr,
    origin: &UdpSocket,
    originals: &[&[u8]],
    challenge: &[u8],
    late: &[&[u8]],
    cookie_hello: &[u8],
    repeat_cookie: bool,
) {
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let peer = observe_grouped_dtls_hello(&socks, origin, &target, originals).await;
    check_late_dtls_fragments_after_challenge(&socks, origin, &target, peer, challenge, late).await;
    send_socks_datagram(&socks, &target, cookie_hello).await;
    assert_eq!(expect_native(origin, cookie_hello).await, peer);
    if repeat_cookie {
        assert_eq!(expect_native(origin, cookie_hello).await, peer);
    }
    check_ordinary_udp_after_cookie(&socks, origin, &target, peer).await;
}

async fn check_late_dtls_fragments_after_challenge(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    target: &SocksDestination,
    peer: SocketAddr,
    challenge: &[u8],
    late: &[&[u8]],
) {
    origin.send_to(challenge, peer).await.unwrap();
    expect_socks_datagram(socks, target, challenge).await;
    for datagram in late {
        send_socks_datagram(socks, target, datagram).await;
        assert_eq!(expect_native(origin, datagram).await, peer);
        expect_no_copy(origin, PARTIAL_QUIET).await;
    }
}

async fn observe_grouped_dtls_hello(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    target: &SocksDestination,
    originals: &[&[u8]],
) -> SocketAddr {
    let mut observed_peer = None;
    for (index, datagram) in originals.iter().enumerate() {
        send_socks_datagram(socks, target, datagram).await;
        let peer = expect_native(origin, datagram).await;
        assert_eq!(*observed_peer.get_or_insert(peer), peer);
        if index + 1 < originals.len() {
            expect_no_copy(origin, PARTIAL_QUIET).await;
        }
    }
    let peer = observed_peer.unwrap();
    for datagram in originals {
        assert_eq!(expect_native(origin, datagram).await, peer);
    }
    peer
}

fn grouped_cookie_hello(hello: &[u8], first_record: u8) -> Vec<u8> {
    [
        client_hello_fragment(hello, first_record, 0..64),
        client_hello_fragment(hello, 9, 64..hello.len() - 25),
    ]
    .concat()
}

#[tokio::test]
async fn anti_dpi_dtls_repeats_grouped_records_once_per_datagram_before_and_after_cookie() {
    let fixed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mapped = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let default = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_dtls_proxy(
        &directory.path().join("config.yaml"),
        &[
            (fixed.local_addr().unwrap(), "grouped"),
            (default.local_addr().unwrap(), "default"),
        ],
        mapped.local_addr().unwrap(),
        json!({
            "default": {"strategy": "dtls_client_hello_repeat"},
            "grouped": {
                "strategy": "dtls_client_hello_repeat",
                "max_initial_datagrams": 2,
                "repeat_after_cookie": true,
            },
        }),
        "grouped",
    )
    .await;

    const COOKIE: &[u8] = b"owned-cookie-abc";
    let initial = decode_hex(CLIENT_HELLO);
    let cold = [
        client_hello_fragment(&initial, 0, 0..36),
        client_hello_fragment(&initial, 4, 36..72),
        client_hello_fragment(&initial, 7, 72..initial.len() - 25),
    ];
    let whole = cold.concat();
    let partial = cold[..2].concat();
    let repacked = [cold[2].as_slice(), cold[0].as_slice()].concat();
    let mut challenge = modeled_hello_verify_request(COOKIE);
    challenge[10] = 4; // Echo the nonfirst record from the grouped cold datagram.
    let retried = modeled_cookie_hello(&initial, COOKIE, true);
    let cookie_hello = grouped_cookie_hello(&retried, 8);
    // Both records must advance beyond the maximum cold record (7), not merely HVR's 4.
    let stale_cookie_hello = grouped_cookie_hello(&retried, 6);
    let mixed = [whole.as_slice(), server_hello().as_slice()].concat();
    let truncated = [whole.as_slice(), &[22, 0xfe, 0xfd]].concat();

    timeout(Duration::from_secs(12), async {
        let late = [cold[1].as_slice(), repacked.as_slice()];
        let split_datagrams = [partial.as_slice(), cold[2].as_slice()];
        check_grouped_dtls_cookie_exchange(
            proxy,
            &fixed,
            &[whole.as_slice()],
            &challenge,
            &late,
            &cookie_hello,
            true,
        )
        .await;
        check_grouped_dtls_cookie_exchange(
            proxy,
            &mapped,
            &split_datagrams,
            &challenge,
            &late,
            &cookie_hello,
            true,
        )
        .await;
        check_grouped_dtls_cookie_exchange(
            proxy,
            &mapped,
            &split_datagrams,
            &challenge,
            &[],
            &stale_cookie_hello,
            false,
        )
        .await;
        check_first_packet(proxy, &default, &whole, 0, b"later ordinary UDP").await;
        for packet in [&mixed, &truncated] {
            check_first_packet(proxy, &fixed, packet, 0, b"later ordinary UDP").await;
        }
    })
    .await
    .expect("the local grouped DTLS ClientHello exchanges did not finish");
}
