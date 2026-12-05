use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::net::UdpSocket;

use super::socks_udp::{associate, control_failure, packet_header};
use super::traffic::TrafficCounter;
use super::{
    AttemptTimeout, DISCORD_DISCOVERY_TRANSPORT, FailureReason, SocksTraffic, invalid, run_attempt,
    validate_listeners, validate_loopback,
};
use crate::address::NetLocation;
use crate::socks5_udp_relay::parse_socks5_udp_packet;

const DISCOVERY_BYTES: usize = 74;

/// Inputs for one Discord IP Discovery comparison through two local SOCKS5 listeners.
pub struct DiscordDiscoveryProbeRequest {
    /// A literal unicast UDP endpoint with a nonzero port.
    pub target: SocketAddr,
    /// The synchronization source identifier supplied by the caller.
    pub ssrc: u32,
    /// The baseline SOCKS5 listener on loopback.
    pub baseline: SocketAddr,
    /// A different SOCKS5 listener on loopback.
    pub strategy: SocketAddr,
}

/// Inputs for one Discord IP Discovery request through one local SOCKS5 listener.
pub struct SingleDiscordDiscoveryProbeRequest {
    /// A literal unicast UDP endpoint with a nonzero port.
    pub target: SocketAddr,
    /// The synchronization source identifier supplied by the caller.
    pub ssrc: u32,
    /// The SOCKS5 listener on loopback.
    pub socks: SocketAddr,
}

/// Phase in progress when one Discord IP Discovery attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscordDiscoveryPhase {
    SocksConnect,
    SocksHandshake,
    DiscordDiscovery,
}

/// The outcome of one Discord IP Discovery attempt.
#[derive(Debug, Serialize)]
pub struct DiscordDiscoverySample {
    pub reachable: bool,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_phase: Option<DiscordDiscoveryPhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<FailureReason>,
    pub socks_traffic: SocksTraffic,
}

/// Discord IP Discovery results in the same order as the two supplied routes.
#[derive(Debug, Serialize)]
pub struct DiscordDiscoveryReport {
    pub transport: &'static str,
    pub baseline: DiscordDiscoverySample,
    pub strategy: DiscordDiscoverySample,
}

/// Outcome of Discord IP Discovery through one explicitly selected SOCKS5 listener.
#[derive(Debug, Serialize)]
pub struct SingleDiscordDiscoveryReport {
    pub transport: &'static str,
    pub sample: DiscordDiscoverySample,
}

/// Send one Discord IP Discovery request per route, baseline first.
///
/// Run inside a Tokio runtime with I/O and time enabled. Each route has five
/// seconds. Dropping the future cancels the active attempt and closes its
/// SOCKS5 association. Each sample reports Discovery reachability and local
/// SOCKS5 socket traffic. Voice connectivity is outside the probe's scope.
pub async fn compare_discord_discovery(
    request: DiscordDiscoveryProbeRequest,
) -> io::Result<DiscordDiscoveryReport> {
    request.compare(AttemptTimeout::DEFAULT).await
}

/// Compare Discord IP Discovery with an independent timeout per attempt.
///
/// The timeout must be between 1 millisecond and 30 seconds, inclusive. The
/// baseline runs first. Dropping the future cancels the comparison.
pub async fn compare_discord_discovery_with_timeout(
    request: DiscordDiscoveryProbeRequest,
    timeout: Duration,
) -> io::Result<DiscordDiscoveryReport> {
    request.compare(AttemptTimeout::new(timeout)?).await
}

/// Probe Discord IP Discovery through one local SOCKS5 listener with a five-second timeout.
///
/// Run inside a Tokio runtime with I/O and time enabled. Dropping the future
/// closes the attempt's SOCKS5 association.
pub async fn probe_discord_discovery(
    request: SingleDiscordDiscoveryProbeRequest,
) -> io::Result<SingleDiscordDiscoveryReport> {
    request.probe(AttemptTimeout::DEFAULT).await
}

/// Probe Discord IP Discovery with a timeout from 1 millisecond to 30 seconds.
pub async fn probe_discord_discovery_with_timeout(
    request: SingleDiscordDiscoveryProbeRequest,
    timeout: Duration,
) -> io::Result<SingleDiscordDiscoveryReport> {
    request.probe(AttemptTimeout::new(timeout)?).await
}

impl SingleDiscordDiscoveryProbeRequest {
    pub(crate) async fn probe(
        self,
        timeout: AttemptTimeout,
    ) -> io::Result<SingleDiscordDiscoveryReport> {
        let target = validate_target(self.target)?;
        validate_loopback(self.socks)?;
        let packet = request_packet(target, self.ssrc)?;
        Ok(SingleDiscordDiscoveryReport {
            transport: DISCORD_DISCOVERY_TRANSPORT,
            sample: attempt(self.socks, target, self.ssrc, &packet, timeout).await,
        })
    }
}

impl DiscordDiscoveryProbeRequest {
    pub(crate) async fn compare(
        self,
        timeout: AttemptTimeout,
    ) -> io::Result<DiscordDiscoveryReport> {
        let target = validate_target(self.target)?;
        validate_listeners(self.baseline, self.strategy)?;
        let packet = request_packet(target, self.ssrc)?;
        Ok(DiscordDiscoveryReport {
            transport: DISCORD_DISCOVERY_TRANSPORT,
            baseline: attempt(self.baseline, target, self.ssrc, &packet, timeout).await,
            strategy: attempt(self.strategy, target, self.ssrc, &packet, timeout).await,
        })
    }
}

fn request_packet(target: SocketAddr, ssrc: u32) -> io::Result<Vec<u8>> {
    let mut packet = packet_header(&NetLocation::from_ip_addr(target.ip(), target.port()))?;
    let mut discovery = [0; DISCOVERY_BYTES];
    discovery[..4].copy_from_slice(&[0, 1, 0, 70]);
    discovery[4..8].copy_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&discovery);
    Ok(packet)
}

fn validate_target(address: SocketAddr) -> io::Result<SocketAddr> {
    if matches!(address, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0) {
        return Err(invalid(
            "SOCKS UDP does not carry an IPv6 scope or flow label",
        ));
    }
    let ip = address.ip().to_canonical();
    if address.port() == 0
        || ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
        return Err(invalid(
            "expected a literal unicast Discord Discovery address and nonzero port",
        ));
    }
    Ok(SocketAddr::new(ip, address.port()))
}

async fn attempt(
    proxy: SocketAddr,
    target: SocketAddr,
    ssrc: u32,
    packet: &[u8],
    timeout: AttemptTimeout,
) -> DiscordDiscoverySample {
    let start = Instant::now();
    let traffic = TrafficCounter::new();
    let mut phase = DiscordDiscoveryPhase::SocksConnect;
    let exchange = async {
        let (mut control, udp, _) = associate(proxy, &traffic, || {
            phase = DiscordDiscoveryPhase::SocksHandshake
        })
        .await?;
        phase = DiscordDiscoveryPhase::DiscordDiscovery;
        tokio::select! {
            biased;
            _result = request_reply(&udp, target, ssrc, packet, &traffic) => _result,
            _error = control_failure(&mut control) => Err(_error),
        }
    };
    let failure = run_attempt(exchange, timeout).await.err();
    DiscordDiscoverySample {
        reachable: failure.is_none(),
        elapsed_ms: start.elapsed().as_millis() as u64,
        failed_phase: failure.as_ref().map(|_| phase),
        failure_reason: failure.as_ref().map(|failure| failure.reason),
        error: failure.map(|failure| failure.error.to_string()),
        socks_traffic: traffic.seal(),
    }
}

async fn request_reply(
    udp: &UdpSocket,
    target: SocketAddr,
    ssrc: u32,
    packet: &[u8],
    traffic: &TrafficCounter,
) -> io::Result<()> {
    let sent = udp.send(packet).await?;
    traffic.udp_sent(sent);
    if sent != packet.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "incomplete Discord Discovery send",
        ));
    }
    // Read a full UDP datagram so an oversized reply cannot masquerade as an exact one.
    let mut incoming = vec![0; usize::from(u16::MAX)];
    loop {
        let len = udp.recv(&mut incoming).await?;
        traffic.udp_received(len);
        if valid_reply(&incoming[..len], target, ssrc) {
            return Ok(());
        }
        // A ready stream of unrelated datagrams must not starve the timeout or control socket.
        tokio::task::yield_now().await;
    }
}

fn valid_reply(datagram: &[u8], target: SocketAddr, ssrc: u32) -> bool {
    let Ok((source, body)) = parse_socks5_udp_packet(datagram) else {
        return false;
    };
    let Some(source) = source.to_socket_addr_nonblocking() else {
        return false;
    };
    let Ok(body) = <&[u8; DISCOVERY_BYTES]>::try_from(body) else {
        return false;
    };
    if source.ip().to_canonical() != target.ip().to_canonical()
        || source.port() != target.port()
        || body[..4] != [0, 2, 0, 70]
        || body[4..8] != ssrc.to_be_bytes()
        || body[72..] == [0, 0]
    {
        return false;
    }
    let address = &body[8..72];
    let Some(end) = address.iter().position(|&byte| byte == 0) else {
        return false;
    };
    std::str::from_utf8(&address[..end]).is_ok_and(|text| text.parse::<IpAddr>().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSRC: u32 = 0x1234_5678;

    fn response(source: SocketAddr, ssrc: u32, discovered: &[u8]) -> Vec<u8> {
        let mut packet = request_packet(source, ssrc).unwrap();
        let start = packet.len() - DISCOVERY_BYTES;
        packet[start + 1] = 2;
        packet[start + 8..start + 8 + discovered.len()].copy_from_slice(discovered);
        packet[start + 72..].copy_from_slice(&1234u16.to_be_bytes());
        packet
    }

    #[test]
    fn discord_discovery_validates_complete_reply_and_source() {
        let v4 = "192.0.2.1:5000".parse().unwrap();
        let mapped = "[::ffff:192.0.2.1]:5000".parse().unwrap();
        let v6 = "[2001:db8::1]:5000".parse().unwrap();
        let request = request_packet(v4, SSRC).unwrap();
        let (_, payload) = parse_socks5_udp_packet(&request).unwrap();
        assert!(crate::sniff::udp::discord_ip_discovery_request(payload));
        assert_eq!(payload[4..8], SSRC.to_be_bytes());
        assert_eq!(validate_target(mapped).unwrap(), v4);

        for (source, target) in [(v4, v4), (mapped, v4), (v6, v6)] {
            assert!(valid_reply(
                &response(source, SSRC, b"2001:db8::2"),
                target,
                SSRC
            ));
        }
        for source in ["192.0.2.2:5000", "192.0.2.1:5001"] {
            assert!(!valid_reply(
                &response(source.parse().unwrap(), SSRC, b"192.0.2.3"),
                v4,
                SSRC
            ));
        }
        assert!(!valid_reply(
            &response(v4, SSRC + 1, b"192.0.2.3"),
            v4,
            SSRC
        ));
        assert!(!valid_reply(&response(v4, SSRC, b"invalid"), v4, SSRC));
        assert!(!valid_reply(&response(v4, SSRC, &[b'a'; 64]), v4, SSRC));

        let mut packet = response(v4, SSRC, b"192.0.2.3");
        packet.push(0);
        assert!(!valid_reply(&packet, v4, SSRC));
        packet.pop();
        let port = packet.len() - 2;
        packet[port..].fill(0);
        assert!(!valid_reply(&packet, v4, SSRC));
    }
}
