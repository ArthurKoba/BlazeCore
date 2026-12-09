//! End-to-end raw IP regressions across real encrypted WG/AWG peers.
//! Packet fixtures deliberately do not use the production forwarding codecs.

use super::{
    DnsRegistry, PeerSettings, Prepared, Running,
    backend::Backend,
    io::{Factory, IpSink, IpSource},
    test_support::{key, public},
};
use crate::{
    atomic::AtomicU64,
    config::wireguard::{
        WireguardBackendPolicy, WireguardDeviceConfig, WireguardKey, WireguardProvider,
        WireguardTraffic,
    },
    ip_stack::packet::PacketBuffer,
    socket_util::EgressSockets,
};
use WireguardProvider::{AwgTun, GotaTun};
use futures::FutureExt;
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    panic::AssertUnwindSafe,
    sync::Arc,
    time::Duration,
};
use tokio::{sync::mpsc, task::JoinHandle};
use tokio_util::sync::CancellationToken;

const A: usize = 0;
const B: usize = 1;
const UPSTREAM: usize = 2;
const MTU: u16 = 1408;
const DELIVERY: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(150);

fn profile(provider: WireguardProvider) -> Option<Value> {
    (provider == AwgTun).then(|| {
        json!({
            "version": "3.1", "s1": 12, "s2": 12, "s3": 12, "s4": 12,
            "h1": "101-110", "h2": "201-210", "h3": 301, "h4": "401-410",
            "random_trailers": true,
        })
    })
}

fn set_profile(protocol: &mut Value, provider: WireguardProvider) {
    if let Some(profile) = profile(provider) {
        protocol["amnezia"] = profile;
    }
}

struct RawPeer {
    task: Option<JoinHandle<()>>,
    cancel: CancellationToken,
    input: mpsc::Sender<PacketBuffer>,
    output: Option<mpsc::Receiver<PacketBuffer>>,
    local: SocketAddr,
}

impl RawPeer {
    async fn start(
        provider: WireguardProvider,
        private: u8,
        remote: u8,
        endpoint: Option<SocketAddr>,
    ) -> Self {
        let config = WireguardDeviceConfig {
            id: format!("packet-test-peer-{private}"),
            traffic: WireguardTraffic::RawIp,
            backend: WireguardBackendPolicy::RequireUserspace,
            private_key: WireguardKey([private; 32]),
            addresses: vec![],
            peers: vec![],
            listen: None,
            bind_interface: None,
            peer_client_chain: None,
            mtu: MTU,
            inbound: None,
            resource_limits: Default::default(),
            amnezia: profile(provider).map(|value| serde_json::from_value(value).unwrap()),
        };
        let peer = PeerSettings {
            public_key: serde_yaml::from_str(&public(remote)).unwrap(),
            preshared_key: Some(WireguardKey([43; 32])),
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
            endpoint,
            keepalive: None,
        };
        let drops = Arc::new(AtomicU64::new(0));
        let (udp, released, local) = Factory::new(
            Some("127.0.0.1:0".parse().unwrap()),
            None,
            drops.clone(),
            &EgressSockets::Standalone,
        )
        .unwrap();
        let (input, receiver) = mpsc::channel(32);
        let (sender, output) = mpsc::channel(32);
        let mut device = Backend::start(
            provider,
            &config,
            vec![peer],
            udp,
            IpSink {
                sender,
                wake: None,
                mtu: MTU,
                drops,
                budget: None,
            },
            IpSource { receiver, mtu: MTU },
        )
        .await
        .unwrap();
        let cancel = CancellationToken::new();
        let shutdown = cancel.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = shutdown.cancelled() => {},
                _ = device.wait() => {},
            }
            device.stop().await;
            released
                .await
                .expect("peer did not release its encrypted UDP socket");
        });
        Self {
            task: Some(task),
            cancel,
            input,
            output: Some(output),
            local,
        }
    }

    async fn send(&self, packet: &[u8]) {
        self.input
            .send(PacketBuffer::copy_from_slice(packet))
            .await
            .unwrap();
    }

    async fn receive(&mut self, timeout: Duration) -> Option<Vec<u8>> {
        tokio::time::timeout(timeout, self.output.as_mut().unwrap().recv())
            .await
            .ok()
            .map(|packet| {
                packet
                    .expect("encrypted peer stopped unexpectedly")
                    .to_vec()
            })
    }

    async fn expect(&mut self, original: &[u8], context: &str) {
        let received = self.receive(DELIVERY).await.expect(context);
        assert_eq!(received, after_one_router(original), "{context}");
    }

    async fn expect_quiet(&mut self, context: &str) {
        assert_eq!(self.receive(QUIET).await, None, "{context}");
    }

    async fn stop(mut self) {
        // GotaTun may be waiting on its plaintext sink: close it before joining.
        drop(self.output.take());
        self.cancel.cancel();
        self.task
            .take()
            .unwrap()
            .await
            .expect("encrypted peer cleanup panicked");
        std::net::UdpSocket::bind(self.local).expect("peer socket remained bound after stop");
    }
}

impl Drop for RawPeer {
    fn drop(&mut self) {
        drop(self.output.take());
        self.cancel.cancel();
    }
}

fn site_peer(private: u8, endpoint: SocketAddr, networks: &[&str]) -> Value {
    json!({
        "public_key": public(private), "pre_shared_key": key(43),
        "endpoint": endpoint.to_string(), "allowed_ips": networks,
    })
}

fn hub_config(port: u16, peers: &[RawPeer], ingress: WireguardProvider) -> Value {
    let mut hub = json!({
        "address": format!("127.0.0.1:{port}"),
        "protocol": {
            "type": "wireguard", "traffic": "raw_ip", "backend": "require_userspace",
            "wireguard_name": format!("packet-hub-{port}"), "private_key": key(41),
            "addresses": ["10.77.0.1/32", "fd77::1/128"], "mtu": MTU,
            "peers": [
                site_peer(42, peers[A].local, &["10.77.0.2/32", "fd77::2/128", "10.10.0.0/24", "fd10::/64"]),
                site_peer(44, peers[B].local, &["10.77.0.3/32", "fd77::3/128", "10.20.0.0/24", "fd20::/64"]),
            ],
        },
        "rules": [
            {"masks": ["10.20.0.99/32", "fd20::99/128"], "action": "block"},
            {"masks": ["0.0.0.0/0", "::/0"], "action": "allow"},
        ],
    });
    set_profile(&mut hub["protocol"], ingress);
    hub
}

fn upstream_config(endpoint: SocketAddr, provider: WireguardProvider) -> Value {
    let mut client = json!({
        "client_group": "raw-upstream",
        "client_chains": [{
            "address": endpoint.to_string(),
            "protocol": {
                "type": "wireguard", "traffic": "raw_ip", "backend": "require_userspace",
                "private_key": key(61), "public_key": public(62), "pre_shared_key": key(43),
                "addresses": ["10.77.9.2/32", "fd77:9::2/128"],
                "allowed_ips": ["0.0.0.0/0", "::/0"], "persistent_keepalive": 1, "mtu": 1280,
            },
        }],
    });
    set_profile(&mut client["client_chains"][0]["protocol"], provider);
    client
}

struct Fixture {
    running: Running,
    peers: Vec<RawPeer>,
    hub: SocketAddr,
    network: crate::resources::NetworkRevision,
}

impl Fixture {
    async fn start(
        ingress: WireguardProvider,
        egress: Option<WireguardProvider>,
        carrier: Option<Value>,
    ) -> Self {
        let reservation = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let hub = reservation.local_addr().unwrap();
        let mut peers = vec![
            RawPeer::start(ingress, 42, 41, Some(hub)).await,
            RawPeer::start(ingress, 44, 41, Some(hub)).await,
        ];
        let mut server = hub_config(hub.port(), &peers, ingress);
        let mut config = vec![];
        if let Some(provider) = egress {
            peers.push(RawPeer::start(provider, 62, 61, None).await);
            let mut upstream = upstream_config(peers[UPSTREAM].local, provider);
            if let Some(carrier) = carrier {
                upstream["client_chains"][0]["protocol"]["peer_client_chain"] = carrier;
            }
            config.push(upstream);
            server["rules"].as_array_mut().unwrap().insert(
                1,
                json!({
                    "masks": ["198.51.100.0/24", "2001:db8:feed::/64"], "action": "allow",
                    "client_chain": "raw-upstream",
                }),
            );
        }
        config.push(server);
        let mut validated = crate::config::create_server_configs(
            serde_yaml::from_str(&serde_yaml::to_string(&config).unwrap()).unwrap(),
        )
        .unwrap();
        let resources = crate::resources::test_support::new_scope(Default::default());
        let prepared = Prepared::new(&mut validated, &resources).await.unwrap();
        drop(reservation);
        let mut running = Running::default();
        prepared
            .start(&mut DnsRegistry::new(&resources), &mut running)
            .await
            .unwrap();
        Self {
            running,
            peers,
            hub,
            network: resources.network_revision().clone(),
        }
    }

    async fn deliver(&mut self, from: usize, to: usize, packet: &[u8], context: &str) {
        self.peers[from].send(packet).await;
        self.peers[to].expect(packet, context).await;
    }

    async fn stop(mut self) {
        tokio::time::timeout(Duration::from_secs(3), self.running.stop())
            .await
            .expect("hub cancellation did not finish");
        std::net::UdpSocket::bind(self.hub)
            .expect("hub UDP socket remained bound after cancellation");
        for peer in self.peers.drain(..) {
            tokio::time::timeout(Duration::from_secs(3), peer.stop())
                .await
                .expect("encrypted peer cancellation did not finish");
        }
    }
}

// Internet checksum over independently assembled network-order reference bytes.
fn reference_checksum(bytes: &[u8]) -> u16 {
    let sum: u64 = bytes
        .iter()
        .enumerate()
        .map(|(index, byte)| u64::from(*byte) << if index % 2 == 0 { 8 } else { 0 })
        .sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    let folded = (folded & 0xffff) + (folded >> 16);
    !(folded as u16)
}

fn ipv4(source: &str, destination: &str, protocol: u8, fragment: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x46, 0xb9, 0, 0, 0x72, 0x3a, 0, 0, 61, protocol, 0, 0];
    bytes.extend_from_slice(&source.parse::<Ipv4Addr>().unwrap().octets());
    bytes.extend_from_slice(&destination.parse::<Ipv4Addr>().unwrap().octets());
    // Unknown copied option: routers must preserve it, including on fragments.
    bytes.extend_from_slice(&[0x9e, 4, 0xa5, 0x5a]);
    bytes.extend_from_slice(body);
    let length = bytes.len() as u16;
    bytes[2..4].copy_from_slice(&length.to_be_bytes());
    bytes[6..8].copy_from_slice(&fragment.to_be_bytes());
    let checksum = reference_checksum(&bytes[..24]);
    bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
    bytes
}

fn ipv6(source: &str, destination: &str, next: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x6a, 0xb5, 0x43, 0x21];
    bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&[next, 47]);
    bytes.extend_from_slice(&source.parse::<Ipv6Addr>().unwrap().octets());
    bytes.extend_from_slice(&destination.parse::<Ipv6Addr>().unwrap().octets());
    bytes.extend_from_slice(body);
    bytes
}

fn icmp4() -> Vec<u8> {
    let mut body = vec![8, 0, 0, 0, 0x5a, 0x72, 0, 1];
    body.extend_from_slice(b"unsolicited ICMP: no TCP or UDP flow");
    let checksum = reference_checksum(&body);
    body[2..4].copy_from_slice(&checksum.to_be_bytes());
    body
}

fn icmp6(source: &str, destination: &str) -> Vec<u8> {
    let mut body = vec![128, 0, 0, 0, 0x72, 0x5a, 0, 2];
    body.extend_from_slice(b"unsolicited IPv6 ICMP echo");
    let mut pseudo = source.parse::<Ipv6Addr>().unwrap().octets().to_vec();
    pseudo.extend_from_slice(&destination.parse::<Ipv6Addr>().unwrap().octets());
    pseudo.extend_from_slice(&(body.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&body);
    body[2..4].copy_from_slice(&reference_checksum(&pseudo).to_be_bytes());
    ipv6(source, destination, 58, &body)
}

fn packets(source4: &str, target4: &str, source6: &str, target6: &str) -> Vec<Vec<u8>> {
    let payload: Vec<u8> = (0..=96).map(|byte| byte ^ 0xa5).collect();
    let mut extension = vec![44, 0, 5, 2, 0xa5, 0x5a, 1, 0];
    // Hop-by-hop options followed by a noninitial fragment of protocol 253.
    extension.extend_from_slice(&[253, 0, 0, 17, 0x12, 0x34, 0x56, 0x78]);
    extension.extend_from_slice(&payload[..16]);
    vec![
        ipv4(source4, target4, 1, 0, &icmp4()),
        ipv4(source4, target4, 253, 0, &payload),
        ipv4(source4, target4, 253, 0x2000, &payload[..16]),
        ipv4(source4, target4, 253, 2, &payload[16..37]),
        icmp6(source6, target6),
        ipv6(source6, target6, 0, &extension),
        ipv6(source6, target6, 253, &payload),
    ]
}

fn after_one_router(original: &[u8]) -> Vec<u8> {
    let mut expected = original.to_vec();
    match expected[0] >> 4 {
        4 => {
            expected[8] -= 1;
            expected[10..12].fill(0);
            let header_length = usize::from(expected[0] & 15) * 4;
            let checksum = reference_checksum(&expected[..header_length]);
            expected[10..12].copy_from_slice(&checksum.to_be_bytes());
        }
        6 => expected[7] -= 1,
        _ => panic!("invalid reference packet"),
    }
    expected
}

async fn same_server_scenario(fixture: &mut Fixture) {
    // B is the first source, so this cannot depend on an earlier A->B flow.
    for packet in packets("10.20.0.8", "10.10.0.7", "fd20::8", "fd10::7") {
        fixture
            .deliver(B, A, &packet, "unsolicited same-server B->A packet")
            .await;
    }
    for packet in packets("10.10.0.7", "10.20.0.8", "fd10::7", "fd20::8") {
        fixture
            .deliver(A, B, &packet, "same-server A->B packet changed")
            .await;
    }
    reject_invalid_routes(fixture).await;
}

async fn reject_invalid_routes(fixture: &mut Fixture) {
    // A is authenticated, but is not authorized to originate B's LAN addresses.
    let rejected = [
        ipv4(
            "10.20.0.7",
            "10.20.0.8",
            253,
            0,
            b"spoofed authenticated peer",
        ),
        ipv6(
            "fd20::7",
            "fd20::8",
            253,
            b"spoofed authenticated IPv6 peer",
        ),
        ipv4(
            "10.10.0.7",
            "10.20.0.99",
            253,
            0,
            b"blocked IPv4 LAN target",
        ),
        ipv6("fd10::7", "fd20::99", 253, b"blocked IPv6 LAN target"),
        ipv4("10.10.0.7", "192.0.2.9", 253, 0, b"no IPv4 site route"),
        ipv6("fd10::7", "2001:db8:ffff::9", 253, b"no IPv6 site route"),
    ];
    for packet in rejected {
        fixture.peers[A].send(&packet).await;
    }
    let mut invalid_ihl = ipv4("10.10.0.7", "10.20.0.8", 253, 0, &[1; 16]);
    invalid_ihl[0] = 0x44;
    invalid_ihl[10..12].fill(0);
    let checksum = reference_checksum(&invalid_ihl[..16]);
    invalid_ihl[10..12].copy_from_slice(&checksum.to_be_bytes());
    fixture.peers[A].send(&invalid_ihl).await;
    let mut invalid_length = ipv4("10.10.0.7", "10.20.0.8", 253, 0, &[1; 16]);
    invalid_length[2..4].copy_from_slice(&23u16.to_be_bytes());
    invalid_length[10..12].fill(0);
    let checksum = reference_checksum(&invalid_length[..24]);
    invalid_length[10..12].copy_from_slice(&checksum.to_be_bytes());
    fixture.peers[A].send(&invalid_length).await;
    // A positive barrier proves that the crypto/runtime is still forwarding.
    let barrier = ipv4("10.10.0.7", "10.20.0.8", 253, 0, b"after rejected packets");
    fixture
        .deliver(
            A,
            B,
            &barrier,
            "rejected packet reached peer B before barrier",
        )
        .await;
    fixture.peers[B]
        .expect_quiet("rejected packet reached peer B after barrier")
        .await;
    if fixture.peers.len() > UPSTREAM {
        fixture.peers[UPSTREAM]
            .expect_quiet("no-route packet escaped through upstream /0")
            .await;
    }
}

async fn unsolicited_upstream(fixture: &mut Fixture) {
    let packet = icmp6("2001:db8:feed::9", "fd10::7");
    // The hub initiates only a keepalive handshake, never an IP flow. The
    // remote learns its ephemeral outer endpoint from that handshake. Retry
    // the first unsolicited packet until that authenticated endpoint exists.
    let expected = after_one_router(&packet);
    let mut arrived = false;
    for _ in 0..5 {
        fixture.peers[UPSTREAM].send(&packet).await;
        if let Some(received) = fixture.peers[A].receive(Duration::from_secs(1)).await {
            assert_eq!(received, expected, "unsolicited upstream packet changed");
            arrived = true;
            break;
        }
    }
    assert!(
        arrived,
        "unsolicited upstream IPv6 traffic requires a prior forward flow"
    );
    // An implementation may queue the initial packet while handshaking.
    while let Some(duplicate) = fixture.peers[A].receive(QUIET).await {
        assert_eq!(
            duplicate, expected,
            "unexpected packet after upstream handshake"
        );
    }
}

async fn matrix_scenario(fixture: &mut Fixture) {
    unsolicited_upstream(fixture).await;
    // Site FIB and explicit /0 client egress must coexist on one running hub.
    same_server_scenario(fixture).await;
    for packet in packets("10.10.0.7", "198.51.100.9", "fd10::7", "2001:db8:feed::9") {
        fixture
            .deliver(
                A,
                UPSTREAM,
                &packet,
                "explicit upstream egress packet changed",
            )
            .await;
        fixture.peers[B]
            .expect_quiet("upstream packet leaked into LAN peer B")
            .await;
    }
    for packet in packets("198.51.100.10", "10.20.0.8", "2001:db8:feed::10", "fd20::8") {
        fixture
            .deliver(
                UPSTREAM,
                B,
                &packet,
                "unsolicited upstream packet to LAN B changed",
            )
            .await;
    }
    router_control_scenario(fixture).await;
}

fn validate_control(packet: &[u8], source: &str, destination: &str, kind: u8, code: u8) -> usize {
    let header = if packet[0] >> 4 == 4 {
        assert_eq!(
            &packet[12..16],
            &source.parse::<Ipv4Addr>().unwrap().octets()
        );
        assert_eq!(
            &packet[16..20],
            &destination.parse::<Ipv4Addr>().unwrap().octets()
        );
        assert_eq!(reference_checksum(&packet[..20]), 0);
        assert_eq!(reference_checksum(&packet[20..]), 0);
        20
    } else {
        assert_eq!(
            &packet[8..24],
            &source.parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(
            &packet[24..40],
            &destination.parse::<Ipv6Addr>().unwrap().octets()
        );
        let mut pseudo = packet[8..40].to_vec();
        pseudo.extend_from_slice(&((packet.len() - 40) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
        pseudo.extend_from_slice(&packet[40..]);
        assert_eq!(reference_checksum(&pseudo), 0);
        40
    };
    assert_eq!(&packet[header..header + 2], &[kind, code]);
    header
}

async fn router_control_scenario(fixture: &mut Fixture) {
    // Earlier no-route negatives may have generated bounded unreachable errors.
    while fixture.peers[A].receive(QUIET).await.is_some() {}
    expired_hop_scenario(fixture).await;
    refragment_scenario(fixture).await;
    pmtu_scenario(fixture).await;
}

async fn refragment_scenario(fixture: &mut Fixture) {
    let body: Vec<_> = (0..1368).map(|offset| offset as u8).collect();
    let packet = ipv4("10.10.0.7", "198.51.100.9", 253, 0, &body);
    fixture.peers[A].send(&packet).await;
    let mut fragments = Vec::new();
    for _ in 0..2 {
        fragments.push(
            fixture.peers[UPSTREAM]
                .receive(DELIVERY)
                .await
                .expect("IPv4 refragment did not reach encrypted upstream"),
        );
    }
    fragments.sort_by_key(|fragment| u16::from_be_bytes([fragment[6], fragment[7]]) & 0x1fff);
    let mut restored = Vec::new();
    for (index, fragment) in fragments.iter().enumerate() {
        assert!(fragment.len() <= 1280);
        assert_eq!(fragment[0], packet[0]);
        assert_eq!(fragment[8], packet[8] - 1);
        assert_eq!(&fragment[4..6], &packet[4..6]);
        assert_eq!(&fragment[12..24], &packet[12..24]);
        assert_eq!(reference_checksum(&fragment[..24]), 0);
        let flags = u16::from_be_bytes([fragment[6], fragment[7]]);
        assert_eq!(usize::from(flags & 0x1fff) * 8, restored.len());
        assert_eq!(flags & 0x2000 != 0, index == 0);
        restored.extend_from_slice(&fragment[24..]);
    }
    assert_eq!(restored, body);
}

async fn expired_hop_scenario(fixture: &mut Fixture) {
    let mut v4 = ipv4("10.10.0.7", "10.20.0.8", 253, 0, &[4; 16]);
    v4[8] = 1;
    v4[10..12].fill(0);
    let checksum = reference_checksum(&v4[..24]);
    v4[10..12].copy_from_slice(&checksum.to_be_bytes());
    fixture.peers[A].send(&v4).await;
    let reply = fixture.peers[A]
        .receive(DELIVERY)
        .await
        .expect("IPv4 TTL expiry did not return ICMP");
    let header = validate_control(&reply, "10.77.0.1", "10.10.0.7", 11, 0);
    assert_eq!(&reply[header + 8..], v4.as_slice());
    let mut v6 = ipv6("fd10::7", "fd20::8", 253, &[6; 16]);
    v6[7] = 1;
    fixture.peers[A].send(&v6).await;
    let reply = fixture.peers[A]
        .receive(DELIVERY)
        .await
        .expect("IPv6 hop expiry did not return ICMP");
    let header = validate_control(&reply, "fd77::1", "fd10::7", 3, 0);
    assert_eq!(&reply[header + 8..], v6.as_slice());
    fixture.peers[B]
        .expect_quiet("expired hop was forwarded to site B")
        .await;
}

async fn pmtu_scenario(fixture: &mut Fixture) {
    let v4 = ipv4("10.10.0.7", "198.51.100.9", 253, 0x4000, &[4; 1368]);
    fixture.peers[A].send(&v4).await;
    let reply = fixture.peers[A]
        .receive(DELIVERY)
        .await
        .expect("DF packet did not return frag-needed");
    let header = validate_control(&reply, "10.77.0.1", "10.10.0.7", 3, 4);
    assert_eq!(&reply[header + 6..header + 8], &1280u16.to_be_bytes());
    assert_eq!(&reply[header + 8..], &v4[..548]);
    assert!(reply.len() <= 576);
    let v6 = ipv6("fd10::7", "2001:db8:feed::9", 253, &[6; 1352]);
    fixture.peers[A].send(&v6).await;
    let reply = fixture.peers[A]
        .receive(DELIVERY)
        .await
        .expect("IPv6 packet did not return Packet Too Big");
    let header = validate_control(&reply, "fd77::1", "fd10::7", 2, 0);
    assert_eq!(&reply[header + 4..header + 8], &1280u32.to_be_bytes());
    assert_eq!(&reply[header + 8..], &v6[..1232]);
    assert!(reply.len() <= 1280);
    fixture.peers[UPSTREAM]
        .expect_quiet("PMTU rejected packet reached encrypted egress")
        .await;
}

async fn check_case(ingress: WireguardProvider, egress: Option<WireguardProvider>) {
    let mut fixture = Fixture::start(ingress, egress, None).await;
    let result = AssertUnwindSafe(async {
        if egress.is_some() {
            matrix_scenario(&mut fixture).await;
        } else {
            same_server_scenario(&mut fixture).await;
        }
    })
    .catch_unwind()
    .await;
    fixture.stop().await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test]
async fn raw_wireguard_to_wireguard_preserves_lan_and_default_routes() {
    check_case(GotaTun, Some(GotaTun)).await;
}

#[tokio::test]
async fn raw_wireguard_to_amnezia_preserves_lan_and_default_routes() {
    check_case(GotaTun, Some(AwgTun)).await;
}

#[tokio::test]
async fn raw_amnezia_to_wireguard_preserves_lan_and_default_routes() {
    check_case(AwgTun, Some(GotaTun)).await;
}

#[tokio::test]
async fn raw_amnezia_to_amnezia_preserves_lan_and_default_routes() {
    check_case(AwgTun, Some(AwgTun)).await;
}

#[tokio::test]
async fn raw_wireguard_same_port_routes_unsolicited_lan_packets_and_rejects_spoofing() {
    check_case(GotaTun, None).await;
}

#[tokio::test]
async fn raw_amnezia_same_port_routes_unsolicited_lan_packets_and_rejects_spoofing() {
    check_case(AwgTun, None).await;
}

async fn start_udp_carrier(
    server: Value,
    client: Value,
) -> (Value, Vec<tokio_util::task::AbortOnDropHandle<()>>) {
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = crate::logging::init_multi_logger(
            vec![Box::new(crate::logging::StderrWriter)],
            crate::logging::resolve_directives(),
        );
    }
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reserved.local_addr().unwrap().to_string();
    let config = json!([{
        "address": address, "protocol": server,
        "rules": [{"masks": "127.0.0.1/32", "action": "allow"}],
    }]);
    let validated =
        crate::config::create_server_configs(serde_json::from_value(config).unwrap()).unwrap();
    let resources = crate::resources::test_support::new_scope(Default::default());
    drop(reserved);
    let tasks = crate::tcp::tcp_server::start_servers(
        validated.configs.into_iter().next().unwrap(),
        Arc::new(crate::resolver::NativeResolver::new()),
        &resources,
    )
    .await
    .unwrap()
    .into_iter()
    .map(tokio_util::task::AbortOnDropHandle::new)
    .collect();
    (json!([{"address": address, "protocol": client}]), tasks)
}

async fn check_bidirectional_udp_carrier(carrier: Value) {
    for provider in [GotaTun, AwgTun] {
        let mut fixture = Fixture::start(GotaTun, Some(provider), Some(carrier.clone())).await;
        let ipv4_packet = ipv4("10.10.0.7", "198.51.100.9", 253, 0, &[4; 16]);
        establish_through_carrier(&mut fixture, &ipv4_packet).await;
        fixture.network.monitor_started();
        fixture.network.advance();
        establish_through_carrier(&mut fixture, &ipv4_packet).await;
        let ipv6_packet = ipv6("fd10::7", "2001:db8:feed::9", 253, &[6; 16]);
        fixture
            .deliver(A, UPSTREAM, &ipv6_packet, "IPv6 over a proxy carrier")
            .await;
        let reply = ipv4("198.51.100.9", "10.10.0.7", 253, 0, &[7; 16]);
        fixture
            .deliver(UPSTREAM, A, &reply, "IPv4 return over a proxy carrier")
            .await;
        fixture.stop().await;
    }
}

async fn establish_through_carrier(fixture: &mut Fixture, packet: &[u8]) {
    // A proxy can take longer to connect than the initial WireGuard handshake.
    // Retry an application datagram while the tunnel establishes.
    let expected = after_one_router(packet);
    tokio::time::timeout(Duration::from_secs(18), async {
        loop {
            fixture.peers[A].send(packet).await;
            if let Some(received) = fixture.peers[UPSTREAM]
                .receive(Duration::from_secs(1))
                .await
            {
                assert_eq!(received, expected);
                break;
            }
        }
        while let Some(duplicate) = fixture.peers[UPSTREAM].receive(QUIET).await {
            assert_eq!(duplicate, expected);
        }
    })
    .await
    .expect("encrypted tunnel did not establish through the proxy carrier");
}

#[tokio::test]
async fn raw_wireguard_uses_vless_xhttp_udp_carrier() {
    let protocol = json!({
        "type": "xhttp", "path": "/raw-carrier", "http_version": "h2", "mode": "stream-one",
        "protocol": {
            "type": "vless", "user_id": "00000000-0000-4000-8000-000000000001",
            "udp_enabled": true,
        },
    });
    let (carrier, _relay) = start_udp_carrier(protocol.clone(), protocol).await;
    check_bidirectional_udp_carrier(carrier).await;
}

#[tokio::test]
async fn raw_wireguard_uses_both_socks_udp_carriers() {
    for mode in ["associate", "uot_v2"] {
        let server = json!({
            "type": "socks", "username": "wg-test", "password": "test-password", "udp_enabled": true,
        });
        let client = json!({
            "type": "socks", "username": "wg-test", "password": "test-password", "udp_mode": mode,
        });
        let (carrier, _relay) = start_udp_carrier(server, client).await;
        check_bidirectional_udp_carrier(carrier).await;
    }
}

#[tokio::test]
async fn raw_wireguard_udp_carrier_transports_full_ip_packets() {
    for provider in [GotaTun, AwgTun] {
        let carrier = json!([{"protocol": {"type": "direct"}}]);
        let mut fixture = Fixture::start(GotaTun, Some(provider), Some(carrier)).await;
        for packet in [
            ipv4("10.10.0.7", "198.51.100.9", 253, 0, &[4; 16]),
            ipv6("fd10::7", "2001:db8:feed::9", 253, &[6; 16]),
        ] {
            fixture
                .deliver(A, UPSTREAM, &packet, "raw IP over a UDP carrier")
                .await;
        }
        fixture.stop().await;
    }
}

#[cfg(all(unix, feature = "ffi"))]
mod embedded_endpoint_change {
    use super::*;
    use crate::config::wireguard::WireguardPeer;
    use crate::tcp::chain_builder::ClientTransportFactory;
    use hickory_resolver::proto::{
        op::Message,
        rr::{RData, Record, RecordType, rdata::A},
    };
    use tokio::{net::UdpSocket, sync::watch};
    use tokio_util::task::AbortOnDropHandle;

    async fn relay(front: UdpSocket, peer: SocketAddr) {
        let mut bytes = [0; 2048];
        let mut client = None;
        loop {
            let (len, from) = front.recv_from(&mut bytes).await.unwrap();
            let target = if from == peer {
                client
            } else {
                client = Some(from);
                Some(peer)
            };
            if let Some(target) = target {
                front.send_to(&bytes[..len], target).await.unwrap();
            }
        }
    }

    async fn serve_dns(socket: UdpSocket, address: watch::Receiver<Ipv4Addr>) {
        let mut bytes = [0; 2048];
        loop {
            let (len, client) = socket.recv_from(&mut bytes).await.unwrap();
            let mut response = Message::from_vec(&bytes[..len]).unwrap().into_response();
            let question = &response.queries[0];
            assert_eq!(question.name().to_ascii(), "wg-refresh.test.");
            if question.query_type == RecordType::A {
                response.add_answer(Record::from_rdata(
                    question.name().clone(),
                    600,
                    RData::A(A(*address.borrow())),
                ));
            }
            socket
                .send_to(&response.to_vec().unwrap(), client)
                .await
                .unwrap();
        }
    }

    fn client_config(provider: WireguardProvider, port: u16) -> WireguardDeviceConfig {
        WireguardDeviceConfig {
            id: "embedded-dns-refresh".to_owned(),
            traffic: WireguardTraffic::RawIp,
            backend: WireguardBackendPolicy::RequireUserspace,
            private_key: WireguardKey([61; 32]),
            addresses: vec!["10.77.9.2/32".to_owned(), "fd77:9::2/128".to_owned()],
            peers: vec![WireguardPeer {
                public_key: serde_yaml::from_str(&public(62)).unwrap(),
                pre_shared_key: Some(WireguardKey([43; 32])),
                endpoint: Some(format!("wg-refresh.test.:{port}")),
                allowed_ips: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
                persistent_keepalive: 1,
            }],
            listen: Some("127.0.0.1:0".parse().unwrap()),
            bind_interface: None,
            peer_client_chain: None,
            mtu: MTU,
            inbound: None,
            resource_limits: crate::resources::PacketResourceLimits {
                tcp_buffer_size: 32 * 1024,
                ..Default::default()
            },
            amnezia: profile(provider).map(|config| serde_json::from_value(config).unwrap()),
        }
    }

    async fn deliver(
        outgoing: &mpsc::Sender<PacketBuffer>,
        peer: &mut RawPeer,
        packet: &[u8],
        context: &str,
    ) {
        tokio::time::timeout(DELIVERY, async {
            loop {
                outgoing
                    .send(PacketBuffer::copy_from_slice(packet))
                    .await
                    .unwrap();
                if let Some(received) = peer.receive(QUIET).await {
                    assert_eq!(received, packet);
                    break;
                }
            }
        })
        .await
        .expect(context);
    }

    async fn start_client(
        provider: WireguardProvider,
        port: u16,
        dns_address: SocketAddr,
        resources: &Arc<crate::resources::ResourceScope>,
        incoming: mpsc::Sender<PacketBuffer>,
        plaintext: mpsc::Receiver<PacketBuffer>,
    ) -> super::super::packet_provider::Running {
        let mut validated = crate::config::create_server_configs(Vec::new()).unwrap();
        validated.wireguard_bootstrap_dns = Some(dns_address);
        let clock = Arc::new(crate::clock::RuntimeClock::default());
        let egress = EgressSockets::required(Arc::new(crate::tun::NoOpSocketProtector));
        let transport = ClientTransportFactory::new(
            resources,
            crate::thread_util::WorkerCount::STANDALONE,
            &clock,
            &egress,
        );
        let resolver =
            crate::dns::wireguard_endpoint_resolver(&validated, &[], &transport).unwrap();
        let prepared = super::super::packet_provider::Prepared::new(
            client_config(provider, port),
            resolver,
            &transport,
            &validated,
        )
        .await
        .unwrap();
        prepared
            .start(
                incoming,
                plaintext,
                Arc::new(AtomicU64::new(0)),
                Arc::new(tokio::sync::Semaphore::new(128)),
                CancellationToken::new(),
            )
            .await
            .unwrap()
    }

    async fn verify(provider: WireguardProvider) {
        let mut peer = RawPeer::start(provider, 62, 61, None).await;
        let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = old.local_addr().unwrap().port();
        let new = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), port))
            .await
            .unwrap();
        let old_relay = AbortOnDropHandle::new(tokio::spawn(relay(old, peer.local)));
        let _new_relay = AbortOnDropHandle::new(tokio::spawn(relay(new, peer.local)));

        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bootstrap = dns.local_addr().unwrap();
        let (dns_address, answers) = watch::channel(Ipv4Addr::LOCALHOST);
        let _dns = AbortOnDropHandle::new(tokio::spawn(serve_dns(dns, answers)));

        let resources = crate::resources::test_support::new_scope(Default::default());
        let (incoming, mut delivered) = mpsc::channel(32);
        let (outgoing, plaintext) = mpsc::channel(32);
        let running =
            start_client(provider, port, bootstrap, &resources, incoming, plaintext).await;

        let before = ipv4("10.77.9.2", "198.51.100.1", 253, 0, b"before");
        deliver(
            &outgoing,
            &mut peer,
            &before,
            "initial DNS endpoint was unreachable",
        )
        .await;
        old_relay.abort();
        while peer.receive(QUIET).await.is_some() {}
        dns_address.send_replace(Ipv4Addr::new(127, 0, 0, 2));
        resources.network_revision().embedded_path_changed();
        let after = ipv6("fd77:9::2", "2001:db8::1", 253, b"after");
        deliver(
            &outgoing,
            &mut peer,
            &after,
            "fresh DNS address did not carry packets",
        )
        .await;
        let reply = ipv6("2001:db8::1", "fd77:9::2", 253, b"reply");
        peer.send(&reply).await;
        let received = tokio::time::timeout(DELIVERY, delivered.recv())
            .await
            .expect("reverse packet did not follow the new endpoint")
            .unwrap();
        assert_eq!(received.to_vec(), reply);
        running.stop().await;
        peer.stop().await;
    }

    #[tokio::test]
    async fn wireguard_reconnects_to_new_bootstrap_dns_address() {
        verify(GotaTun).await;
    }

    #[tokio::test]
    async fn amnezia_reconnects_to_new_bootstrap_dns_address() {
        verify(AwgTun).await;
    }
}
