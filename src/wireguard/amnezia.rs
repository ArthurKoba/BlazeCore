use std::{
    collections::{HashMap, hash_map::Entry},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use awgtun::{
    amnezia::Amnezia3Config,
    noise::{
        Packet, PacketClassifier, Tunn, TunnResult, handshake::parse_handshake_anon,
        rate_limiter::RateLimiter,
    },
    x25519::{PublicKey, StaticSecret},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ipnetwork::IpNetwork;
use tokio::time::{MissedTickBehavior, interval};

use super::{
    MAX_DATAGRAM, PeerSettings,
    io::{IpSink, IpSource, UdpReceiver, UdpSender},
    peer_refresh::PeerEndpointUpdate,
};
use crate::atomic::AtomicU64;

const HANDSHAKE_RATE_LIMIT: u64 = 100;

struct Session {
    public_key: [u8; 32],
    allowed_ips: Vec<IpNetwork>,
    endpoint: Option<SocketAddr>,
    tunnel: Tunn,
}

impl Session {
    fn allows(&self, address: IpAddr) -> bool {
        self.allowed_ips
            .iter()
            .any(|network| network.contains(address))
    }

    fn update_endpoint(&mut self, source: SocketAddr) {
        if self.endpoint != Some(source) {
            self.endpoint = Some(source);
            self.tunnel.reset_udp_window();
        }
    }
}

pub(super) struct Device {
    config: Amnezia3Config,
    secret: StaticSecret,
    public: PublicKey,
    limiter: Arc<RateLimiter>,
    by_key: HashMap<[u8; 32], usize>,
    by_index: HashMap<u32, usize>,
    sessions: Vec<Session>,
}

impl Device {
    pub fn new(
        config: Amnezia3Config,
        secret: [u8; 32],
        peers: Vec<PeerSettings>,
    ) -> io::Result<Self> {
        // The provider reserves the low eight bits for per-peer session indices.
        if peers.len() >= 1 << 24 {
            return Err(io::Error::other("too many AmneziaWG peers"));
        }
        let secret = StaticSecret::from(secret);
        let public = PublicKey::from(&secret);
        let limiter = Arc::new(RateLimiter::new(&public, HANDSHAKE_RATE_LIMIT));
        let mut by_key = HashMap::with_capacity(peers.len());
        let mut by_index = HashMap::with_capacity(peers.len());
        let mut sessions = Vec::with_capacity(peers.len());
        for peer in peers {
            let key = peer.public_key.0;
            let position = sessions.len();
            let index = loop {
                let index = rand::random::<u32>() >> 8;
                if let Entry::Vacant(entry) = by_index.entry(index) {
                    entry.insert(position);
                    break index;
                }
            };
            let tunnel = Tunn::new_with_amnezia3(
                secret.clone(),
                PublicKey::from(key),
                peer.preshared_key.map(|key| key.0),
                peer.keepalive,
                index,
                Some(limiter.clone()),
                config.clone(),
            )
            .map_err(|_| io::Error::other("invalid AmneziaWG provider configuration"))?;
            by_key.insert(key, position);
            sessions.push(Session {
                public_key: key,
                allowed_ips: peer.allowed_ips,
                endpoint: peer.endpoint,
                tunnel,
            });
        }
        Ok(Self {
            config,
            secret,
            public,
            limiter,
            by_key,
            by_index,
            sessions,
        })
    }

    pub async fn run(
        mut self,
        name: &str,
        sender: UdpSender,
        mut receiver: UdpReceiver,
        sink: IpSink,
        mut source: IpSource,
        mut updates: tokio::sync::mpsc::Receiver<Vec<PeerEndpointUpdate>>,
    ) -> io::Result<()> {
        // An additional byte lets the direct socket detect oversized datagrams.
        let mut input = [0; MAX_DATAGRAM + 1];
        let mut output = [0; MAX_DATAGRAM];
        let mut ticks = interval(Duration::from_millis(250));
        let mut report = interval(Duration::from_secs(60));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        report.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _received = receiver.recv_datagram(&mut input) => {
                    let (length, address) = _received?;
                    if length > MAX_DATAGRAM {
                        sink.drops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    self.receive(&mut input[..length], address, &mut output, &sender, &sink).await?;
                }
                _packet = source.receiver.recv() => {
                    let packet = _packet.ok_or(io::ErrorKind::BrokenPipe)?;
                    self.send(&packet, &mut output, &sender, &sink).await;
                }
                Some(_updates) = updates.recv() => self.update_endpoints(_updates),
                _ = ticks.tick() => self.tick(&mut output, &sender, &sink.drops).await,
                _ = report.tick() => self.report(name),
            }
        }
    }

    fn update_endpoints(&mut self, updates: Vec<PeerEndpointUpdate>) {
        for update in updates {
            if let Some(&peer) = self.by_key.get(&update.key) {
                self.sessions[peer].update_endpoint(update.endpoint);
            }
        }
    }

    fn peer_index(&self, packet: &Packet<'_>) -> Option<usize> {
        let receiver_index = match packet {
            Packet::HandshakeInit(init) => {
                let peer = parse_handshake_anon(&self.secret, &self.public, init).ok()?;
                return self.by_key.get(&peer.peer_static_public).copied();
            }
            Packet::HandshakeResponse(response) => response.receiver_idx,
            Packet::PacketCookieReply(cookie) => cookie.receiver_idx,
            Packet::PacketData(data) => data.receiver_idx,
        };
        self.by_index.get(&(receiver_index >> 8)).copied()
    }

    async fn receive(
        &mut self,
        datagram: &mut [u8],
        address: SocketAddr,
        output: &mut [u8],
        sender: &UdpSender,
        sink: &IpSink,
    ) -> io::Result<()> {
        let verified = PacketClassifier::from_config(&self.config).verify_datagram(
            &self.limiter,
            address.ip(),
            datagram,
            output,
            self.config.disable_cookies,
        );
        let packet = match verified {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(reply)) => {
                send_datagram(sender, reply, address, &sink.drops).await;
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
        let Some(index) = self.peer_index(&packet) else {
            return Ok(());
        };
        let session = &mut self.sessions[index];
        if !sender.supports_roaming() && session.endpoint != Some(address) {
            return Ok(());
        }
        session.receive(packet, address, output, sender, sink).await
    }

    async fn send(&mut self, packet: &[u8], output: &mut [u8], sender: &UdpSender, sink: &IpSink) {
        let Some((session, address)) = self.route(packet, sink.mtu) else {
            sink.drops.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let result = session.tunnel.encapsulate(packet, output);
        session
            .send_result(result, address, sender, &sink.drops)
            .await;
    }

    fn route(&mut self, packet: &[u8], mtu: u16) -> Option<(&mut Session, SocketAddr)> {
        if packet.len() > usize::from(mtu) {
            return None;
        }
        let destination = Tunn::dst_address(packet)?;
        let session = self
            .sessions
            .iter_mut()
            .find(|session| session.allows(destination))?;
        let address = session.endpoint?;
        Some((session, address))
    }

    async fn tick(&mut self, output: &mut [u8], sender: &UdpSender, drops: &AtomicU64) {
        self.limiter.reset_count();
        for session in &mut self.sessions {
            tokio::task::consume_budget().await;
            if let Some(address) = session.endpoint {
                let result = session.tunnel.update_timers(output);
                if let TunnResult::WriteToNetwork(packet) = result {
                    session
                        .send_result(TunnResult::WriteToNetwork(packet), address, sender, drops)
                        .await;
                }
            }
        }
    }

    fn report(&self, name: &str) {
        for session in &self.sessions {
            let (age, tx_bytes, rx_bytes, _, _) = session.tunnel.stats();
            log::info!(
                "WireGuard endpoint {name} peer={} handshake_age={age:?} rx_bytes={rx_bytes} tx_bytes={tx_bytes}",
                STANDARD.encode(session.public_key),
            );
        }
    }
}

impl Session {
    async fn receive(
        &mut self,
        packet: Packet<'_>,
        address: SocketAddr,
        output: &mut [u8],
        sender: &UdpSender,
        sink: &IpSink,
    ) -> io::Result<()> {
        // A cookie reply is not proof of the peer's static identity or session key.
        let cookie = matches!(packet, Packet::PacketCookieReply(_));
        let result = self.tunnel.handle_verified_packet(packet, output);
        let allowed = match result {
            TunnResult::Done if cookie => return Ok(()),
            TunnResult::Done => true,
            TunnResult::Err(_) => return Ok(()),
            TunnResult::WriteToNetwork(response) => {
                send_datagram(sender, response, address, &sink.drops).await;
                true
            }
            TunnResult::WriteToTunnelV4(packet, source) => {
                self.deliver(packet, source.into(), sink)?
            }
            TunnResult::WriteToTunnelV6(packet, source) => {
                self.deliver(packet, source.into(), sink)?
            }
        };
        if allowed {
            self.update_endpoint(address);
            self.flush(output, address, sender, &sink.drops).await;
        }
        Ok(())
    }

    fn deliver(&self, packet: &[u8], source: IpAddr, sink: &IpSink) -> io::Result<bool> {
        if !self.allows(source) {
            sink.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        sink.send_datagram(packet)?;
        Ok(true)
    }

    async fn flush(
        &mut self,
        output: &mut [u8],
        address: SocketAddr,
        sender: &UdpSender,
        drops: &AtomicU64,
    ) {
        while let TunnResult::WriteToNetwork(packet) = self.tunnel.decapsulate(None, &[], output) {
            self.send_result(TunnResult::WriteToNetwork(packet), address, sender, drops)
                .await;
        }
    }

    async fn send_result(
        &mut self,
        result: TunnResult<'_>,
        address: SocketAddr,
        sender: &UdpSender,
        drops: &AtomicU64,
    ) {
        match result {
            TunnResult::WriteToNetwork(packet) => {
                while let Some(prelude) = self.tunnel.poll_outgoing_packet() {
                    send_datagram(sender, &prelude, address, drops).await;
                }
                send_datagram(sender, packet, address, drops).await;
            }
            TunnResult::Err(_) => {
                drops.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

async fn send_datagram(sender: &UdpSender, packet: &[u8], address: SocketAddr, drops: &AtomicU64) {
    if let Err(error) = sender.send_datagram(packet, address).await {
        drops.fetch_add(1, Ordering::Relaxed);
        log::trace!("AmneziaWG datagram send failed: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::wireguard::WireguardKey, ip_stack::wake::Wake};
    use awgtun::amnezia::PaddingConfig;
    use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

    fn network_packet(result: TunnResult<'_>) -> Vec<u8> {
        match result {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("expected AWG network packet, received {other:?}"),
        }
    }

    fn protected_profile() -> Amnezia3Config {
        let mut profile = Amnezia3Config::wireguard_compatible();
        profile.paddings = PaddingConfig::new(12, 12, 12, 12).unwrap();
        profile.header_protection_key = Some([3; 32]);
        profile.random_trailers = true;
        profile
    }

    #[test]
    fn protected_cookie_challenge_allows_a_retry_under_load() {
        let profile = protected_profile();
        let address = "127.0.0.1".parse().unwrap();
        let public = PublicKey::from(&StaticSecret::from([1; 32]));
        let limiter = RateLimiter::new(&public, 0);
        let mut peer = Tunn::new_with_amnezia3(
            StaticSecret::from([2; 32]),
            public,
            None,
            None,
            123,
            None,
            profile.clone(),
        )
        .unwrap();
        let mut scratch = [0; MAX_DATAGRAM];
        let mut init = network_packet(peer.format_handshake_initiation(&mut scratch, false));
        let mut response = [0; MAX_DATAGRAM];
        let classifier = PacketClassifier::from_config(&profile);
        let cookie = classifier
            .verify_datagram(&limiter, address, &mut init, &mut response, false)
            .expect_err("the first handshake does not know the cookie");
        let cookie = network_packet(cookie);
        assert!((76..awgtun::amnezia::AWG31_DEFAULT_UDP_WINDOW as usize).contains(&cookie.len()));
        assert!(matches!(
            peer.decapsulate(Some(address), &cookie, &mut scratch),
            TunnResult::Done
        ));
        let mut retry = network_packet(peer.format_handshake_initiation(&mut scratch, true));
        assert!(matches!(
            classifier.verify_datagram(&limiter, address, &mut retry, &mut response, false),
            Ok(Packet::HandshakeInit(_))
        ));
    }

    #[tokio::test]
    async fn direct_roaming_requires_authentication_and_allowed_source() {
        let profile = protected_profile();

        let original = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let original_addr = original.local_addr().unwrap();
        let roaming = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let new_addr = roaming.local_addr().unwrap();
        let server_secret = [1; 32];
        let client_secret = StaticSecret::from([2; 32]);
        let client_public = PublicKey::from(&client_secret);
        let preshared_key = [4; 32];
        let peer = PeerSettings {
            public_key: WireguardKey(*client_public.as_bytes()),
            preshared_key: Some(WireguardKey(preshared_key)),
            allowed_ips: vec!["10.0.0.2/32".parse().unwrap()],
            endpoint: None,
            keepalive: Some(25),
        };
        let mut server = Device::new(profile.clone(), server_secret, vec![peer]).unwrap();
        assert_eq!(server.sessions[0].tunnel.persistent_keepalive(), Some(25));
        let mut client = Tunn::new_with_amnezia3(
            client_secret,
            PublicKey::from(&StaticSecret::from(server_secret)),
            Some(preshared_key),
            None,
            123,
            None,
            profile,
        )
        .unwrap();
        let drops = Arc::default();
        let (factory, _, _) = super::super::io::Factory::new(
            Some("127.0.0.1:0".parse().unwrap()),
            None,
            Arc::clone(&drops),
            &crate::socket_util::EgressSockets::Standalone,
        )
        .unwrap();
        let (sender, _receiver) = factory.into_pair();
        let (wake, _wake_reader) = Wake::new().unwrap();
        let (incoming, mut delivered) = mpsc::channel(1);
        let sink = IpSink {
            sender: incoming,
            wake: Some(wake),
            mtu: 1408,
            drops,
            budget: None,
        };
        let mut scratch = [0; MAX_DATAGRAM];

        let init = network_packet(client.format_handshake_initiation(&mut scratch, false));
        server
            .receive(
                &mut init.clone(),
                original_addr,
                &mut scratch,
                &sender,
                &sink,
            )
            .await
            .unwrap();
        assert_eq!(server.sessions[0].endpoint, Some(original_addr));
        let mut response = [0; MAX_DATAGRAM];
        let (len, source) = timeout(Duration::from_secs(2), original.recv_from(&mut response))
            .await
            .unwrap()
            .unwrap();
        let keepalive =
            network_packet(client.decapsulate(Some(source.ip()), &response[..len], &mut scratch));
        server
            .receive(&mut init.clone(), new_addr, &mut scratch, &sender, &sink)
            .await
            .unwrap();
        assert_eq!(server.sessions[0].endpoint, Some(original_addr));

        let mut forged_keepalive = keepalive.clone();
        *forged_keepalive.last_mut().unwrap() ^= 1;
        server
            .receive(
                &mut forged_keepalive,
                new_addr,
                &mut scratch,
                &sender,
                &sink,
            )
            .await
            .unwrap();
        assert_eq!(server.sessions[0].endpoint, Some(original_addr));

        let mut inner = [0; 20];
        inner[0] = 0x45;
        inner[3] = 20;
        inner[12..16].copy_from_slice(&[10, 0, 0, 3]);
        inner[16..20].copy_from_slice(&[10, 0, 0, 1]);
        let mut data = network_packet(client.encapsulate(&inner, &mut scratch));
        server
            .receive(&mut data, new_addr, &mut scratch, &sender, &sink)
            .await
            .unwrap();
        assert_eq!(server.sessions[0].endpoint, Some(original_addr));
        assert!(delivered.try_recv().is_err());

        server
            .receive(
                &mut keepalive.clone(),
                new_addr,
                &mut scratch,
                &sender,
                &sink,
            )
            .await
            .unwrap();
        assert_eq!(server.sessions[0].endpoint, Some(new_addr));
        server
            .receive(
                &mut keepalive.clone(),
                original_addr,
                &mut scratch,
                &sender,
                &sink,
            )
            .await
            .unwrap();
        assert_eq!(server.sessions[0].endpoint, Some(new_addr));

        inner[15] = 2;
        let mut data = network_packet(client.encapsulate(&inner, &mut scratch));
        server
            .receive(&mut data, new_addr, &mut scratch, &sender, &sink)
            .await
            .unwrap();
        assert_eq!(&*delivered.try_recv().unwrap(), &inner);
    }
}
