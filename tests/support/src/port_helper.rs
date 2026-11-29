//! Port allocation and readiness helper for tests
//!
//! Provides centralized port allocation with tracking and synchronization.
//! Use PortHelper when a fixture needs the address before its listener can bind.
//! Fixtures that own their socket can bind port zero and keep that socket.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use tokio::net::TcpStream;
use tokio::time::{Duration, Instant, sleep, timeout};

const PORT_ATTEMPTS: usize = 10;
const FIRST_UNPRIVILEGED_PORT: u16 = 1024;
const FIRST_DEFAULT_EPHEMERAL_PORT: u16 = 32768;

/// Helper for allocating random ports and waiting for them to be ready.
/// Tracks all listener ports so we can wait for them to be ready before tests run.
#[derive(Default)]
pub struct PortHelper {
    listener_addrs: Vec<SocketAddr>,
    allocated_ports: HashSet<u16>,
}

impl PortHelper {
    /// Create a new PortHelper
    pub fn new() -> Self {
        Self::default()
    }

    /// Get a random available address (IP, port) for a listening server.
    /// Checks both TCP and UDP on the same IPv4 loopback address.
    /// Releases the sockets before returning and tracks the TCP address for readiness.
    pub fn get_listener_port(&mut self) -> (String, u16) {
        let address = self
            .allocate_paired_port(random_loopback().into())
            .expect("failed to allocate a test port for TCP and UDP");
        self.track_listener(address)
    }

    /// Check a random IPv4 loopback address for both TCP and UDP availability.
    /// Releases the sockets before returning and does not track readiness.
    pub fn get_port(&mut self) -> (String, u16) {
        let address = self
            .allocate_paired_port(random_loopback().into())
            .expect("failed to allocate an untracked test port for TCP and UDP");
        (address.ip().to_string(), address.port())
    }

    /// Get a random available address for a QUIC/UDP listener.
    /// This address will NOT be tracked for TCP readiness checks since QUIC uses UDP.
    /// Use this for Hysteria2, TUIC, and other QUIC-based servers.
    pub fn get_quic_listener_port(&mut self) -> (String, u16) {
        let ip = random_loopback().into();
        let address = self
            .allocate_port(
                ephemeral_candidates(),
                |port| bind_udp(ip, port),
                |_| Ok(()),
            )
            .expect("failed to allocate a QUIC/UDP test port");
        (address.ip().to_string(), address.port())
    }

    /// Get a random available port on 127.0.0.1 for a listening server.
    ///
    /// IMPORTANT: This is required for tests using libcronet (sing-box naive outbound).
    /// libcronet rejects connections to non-127.0.0.1 loopback addresses (e.g., 127.x.y.z)
    /// with "connection refused" or "invalid argument" errors. This appears to be a
    /// security restriction in Chromium's network stack.
    ///
    /// Returns ("127.0.0.1", port).
    pub fn get_localhost_listener_port(&mut self) -> (String, u16) {
        self.allocate_tcp_listener_port(Ipv4Addr::LOCALHOST.into())
    }

    pub fn get_ipv6_listener_port(&mut self) -> (String, u16) {
        self.allocate_tcp_listener_port(Ipv6Addr::LOCALHOST.into())
    }

    fn track_listener(&mut self, address: SocketAddr) -> (String, u16) {
        self.listener_addrs.push(address);
        (address.ip().to_string(), address.port())
    }

    fn allocate_tcp_listener_port(&mut self, ip: IpAddr) -> (String, u16) {
        let address = self
            .allocate_port(
                ephemeral_candidates(),
                |port| bind_tcp(ip, port),
                |_| Ok(()),
            )
            .expect("failed to allocate a loopback TCP test port");
        self.track_listener(address)
    }

    fn allocate_paired_port(&mut self, ip: IpAddr) -> io::Result<SocketAddr> {
        // TCP and UDP can have different excluded ports on Windows. If TCP cannot
        // use the UDP-assigned port, sample distinct ports outside the default pools.
        let fallback_count = (FIRST_DEFAULT_EPHEMERAL_PORT - FIRST_UNPRIVILEGED_PORT) as usize;
        let fallback_ports =
            rand::seq::index::sample(&mut rand::rng(), fallback_count, PORT_ATTEMPTS - 1)
                .into_iter()
                .map(|index| FIRST_UNPRIVILEGED_PORT + index as u16);
        self.allocate_port(
            std::iter::once(0).chain(fallback_ports),
            |port| bind_udp(ip, port),
            |address| bind_tcp(address.ip(), address.port()).map(drop),
        )
    }

    fn allocate_port<S>(
        &mut self,
        candidates: impl IntoIterator<Item = u16>,
        bind: impl Fn(u16) -> io::Result<(S, SocketAddr)>,
        probe: impl Fn(SocketAddr) -> io::Result<()>,
    ) -> io::Result<SocketAddr> {
        let mut last_error = io::Error::new(
            io::ErrorKind::AddrInUse,
            "could not find a test port distinct from this fixture's allocated ports",
        );
        let mut held = Vec::new();
        for port in candidates {
            if self.allocated_ports.contains(&port) {
                continue;
            }
            let (socket, address) = match bind(port) {
                Ok(bound) => bound,
                Err(error) if port != 0 && port_unavailable(&error) => {
                    last_error = error;
                    continue;
                }
                Err(error) => return Err(error),
            };
            if self.allocated_ports.contains(&address.port()) {
                // Keep the socket bound so port zero cannot return this port again.
                held.push(socket);
                continue;
            }
            match probe(address) {
                Ok(()) => {
                    self.allocated_ports.insert(address.port());
                    return Ok(address);
                }
                Err(error) if port_unavailable(&error) => {
                    last_error = error;
                    held.push(socket);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error)
    }

    /// Wait for all tracked listener addresses to be ready for connections.
    /// Waits for all addresses in parallel with a 30 second timeout per address.
    /// If any address doesn't become ready, returns an error.
    pub async fn wait_for_all_ports(&mut self) -> std::io::Result<()> {
        use futures::future::join_all;

        let futures: Vec<_> = std::mem::take(&mut self.listener_addrs)
            .into_iter()
            .map(|addr| wait_for_addr(addr, Duration::from_secs(30)))
            .collect();

        let results = join_all(futures).await;

        // Check if any failed
        for result in results {
            result?;
        }

        Ok(())
    }
}

fn random_loopback() -> Ipv4Addr {
    use rand::RngExt;
    let mut rng = rand::rng();
    let ip = Ipv4Addr::new(
        127,
        rng.random_range(0..=255),
        rng.random_range(0..=255),
        rng.random_range(1..=254),
    );
    if ip == Ipv4Addr::LOCALHOST {
        Ipv4Addr::new(127, 0, 0, 2)
    } else {
        ip
    }
}

fn ephemeral_candidates() -> impl Iterator<Item = u16> {
    std::iter::repeat_n(0, PORT_ATTEMPTS)
}

fn bind_tcp(ip: IpAddr, port: u16) -> io::Result<(TcpListener, SocketAddr)> {
    let requested = SocketAddr::new(ip, port);
    let listener =
        TcpListener::bind(requested).map_err(|error| bind_error("TCP", requested, error))?;
    let address = listener.local_addr()?;
    Ok((listener, address))
}

fn bind_udp(ip: IpAddr, port: u16) -> io::Result<(UdpSocket, SocketAddr)> {
    let requested = SocketAddr::new(ip, port);
    let socket = UdpSocket::bind(requested).map_err(|error| bind_error("UDP", requested, error))?;
    let address = socket.local_addr()?;
    Ok((socket, address))
}

fn bind_error(protocol: &str, address: SocketAddr, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("could not bind {protocol} test socket at {address}: {error}"),
    )
}

fn port_unavailable(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::AddrInUse
        || (cfg!(windows) && error.kind() == io::ErrorKind::PermissionDenied)
}

/// Wait for an address (IP, port) to be ready for connections by attempting TCP connections.
/// Retries every 100ms for up to the specified timeout duration.
/// Returns Ok(()) if address becomes available, Err if timeout is reached.
async fn wait_for_addr(addr: SocketAddr, wait_timeout: Duration) -> std::io::Result<()> {
    let deadline = Instant::now() + wait_timeout;

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("Address {addr} did not become ready within {wait_timeout:?}"),
            ));
        }

        let remaining = deadline - now;
        if timeout(remaining, TcpStream::connect(addr))
            .await
            .is_ok_and(|result| result.is_ok())
        {
            return Ok(());
        }

        // Wait a bit before retrying
        sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_localhost_listeners_have_distinct_ports() {
        let mut helper = PortHelper::new();
        let ports: std::collections::HashSet<_> = (0..128)
            .map(|_| helper.get_localhost_listener_port().1)
            .collect();
        assert_eq!(ports.len(), 128);
        assert_eq!(helper.listener_addrs.len(), 128);
    }

    #[tokio::test]
    async fn readiness_only_waits_for_pending_listeners() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ports = PortHelper::new();
        ports.listener_addrs.push(addr);

        ports.wait_for_all_ports().await.unwrap();
        drop(listener);

        ports.wait_for_all_ports().await.unwrap();
    }

    #[tokio::test]
    async fn readiness_uses_the_shared_deadline() {
        // Reserve the port without listening so it cannot be reused while probing.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();

        let wait_timeout = Duration::from_millis(25);
        let started = Instant::now();
        let error = wait_for_addr(addr, wait_timeout).await.unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn occupied_udp_candidate_falls_back_to_ephemeral_port() {
        let ip = Ipv4Addr::LOCALHOST.into();
        let (occupied, occupied_addr) = bind_udp(ip, 0).unwrap();
        let mut helper = PortHelper::new();
        let selected = helper
            .allocate_port(
                [occupied_addr.port(), 0],
                |port| bind_udp(ip, port),
                |_| Ok(()),
            )
            .unwrap();

        assert_eq!(selected.ip(), ip);
        assert_ne!(selected.port(), 0);
        assert_ne!(selected, occupied_addr);
        assert_eq!(helper.allocated_ports, HashSet::from([selected.port()]));
        drop(occupied);
    }
}
