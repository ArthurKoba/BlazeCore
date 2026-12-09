//! DNS resolver module with configurable DNS servers.
//!
//! Supports:
//! - System resolver (NativeResolver)
//! - UDP DNS
//! - TCP DNS
//! - DNS-over-TLS (DoT) - requires `hickory-tls` feature
//! - DNS-over-HTTPS (DoH) - requires `hickory-https` feature
//!
//! TCP-based protocols (tcp://, tls://, https://) support routing through
//! proxy chains via the ProxyRuntimeProvider.

#[cfg(any(windows, all(target_os = "linux", any(feature = "flow-stack", test))))]
mod bootstrap;
mod builder;
mod composite_resolver;
mod context;
mod exchange;
pub mod fake_ip;
mod guard;
mod hickory_resolver;
mod hosts;
mod message;
mod parsed;
mod proxy_runtime;
mod runtime;
mod stream;
mod system;
#[cfg(test)]
mod tendns_resolver;

#[cfg(any(windows, all(target_os = "linux", any(feature = "flow-stack", test))))]
pub(crate) use bootstrap::controlled_for as controlled_bootstrap_for;
pub(crate) use builder::check_interception;
pub use context::{DnsContext, FakeDnsResolver};
pub use hosts::StaticHosts;

pub(crate) fn canonical_hostname(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 || name.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

pub(crate) use guard::{SyntheticDnsAnswer, real_only};

pub(crate) use builder::TunProtection;
#[cfg(all(test, target_os = "linux", feature = "flow-stack"))]
pub(crate) use builder::build_dns_registry_for_workers;
#[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
pub(crate) use builder::wireguard_endpoint_resolver;
#[allow(unused_imports)]
pub use builder::{
    DnsRegistry, DnsSnapshotTask, build_dns_registry, build_dns_registry_for_runtime,
    build_dns_registry_reusing, build_dns_registry_with_limits,
};
pub use parsed::{IpStrategy, ParsedDnsUrl};
#[cfg(all(
    test,
    any(unix, windows),
    feature = "wireguard",
    any(feature = "flow-stack", not(target_os = "linux"))
))]
pub(crate) use proxy_runtime::ProxyRuntimeProvider;
pub(crate) use runtime::{RuntimeDns, scoped_native_resolver};

/// Reserves one loopback port in both transport namespaces.
#[cfg(test)]
pub(crate) async fn bind_tcp_and_udp() -> (tokio::net::TcpListener, tokio::net::UdpSocket) {
    let (tcp, udp) = test_ports::bind().unwrap_or_else(|error| panic!("{error}"));
    tcp.set_nonblocking(true).unwrap();
    udp.set_nonblocking(true).unwrap();
    (
        tokio::net::TcpListener::from_std(tcp).unwrap(),
        tokio::net::UdpSocket::from_std(udp).unwrap(),
    )
}

#[cfg(test)]
mod test_ports {
    use std::{
        fmt, io,
        net::{Ipv4Addr, TcpListener, UdpSocket},
    };

    type Pair = (TcpListener, UdpSocket);

    #[derive(Debug)]
    struct Failure {
        transport: &'static str,
        port: u16,
        error: io::Error,
        exhausted: bool,
    }

    impl fmt::Display for Failure {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            if self.exhausted {
                write!(
                    formatter,
                    "exhausted common DNS test port candidates; last "
                )?;
            }
            write!(
                formatter,
                "binding {} port {}: {}",
                self.transport, self.port, self.error
            )
        }
    }

    fn failed(transport: &'static str, port: u16, error: io::Error) -> Failure {
        Failure {
            transport,
            port,
            error,
            exhausted: false,
        }
    }

    fn retryable(error: &io::Error) -> bool {
        error.kind() == io::ErrorKind::AddrInUse
            || (cfg!(windows) && error.raw_os_error() == Some(10013))
    }

    fn tcp_first(
        tcp: &mut impl FnMut(u16) -> io::Result<TcpListener>,
        udp: &mut impl FnMut(u16) -> io::Result<UdpSocket>,
    ) -> Result<Pair, Failure> {
        let listener = tcp(0).map_err(|error| failed("TCP", 0, error))?;
        let port = listener
            .local_addr()
            .map_err(|error| failed("TCP", 0, error))?
            .port();
        let socket = udp(port).map_err(|error| failed("UDP", port, error))?;
        Ok((listener, socket))
    }

    fn udp_first(
        tcp: &mut impl FnMut(u16) -> io::Result<TcpListener>,
        udp: &mut impl FnMut(u16) -> io::Result<UdpSocket>,
    ) -> Result<Pair, Failure> {
        let socket = udp(0).map_err(|error| failed("UDP", 0, error))?;
        let port = socket
            .local_addr()
            .map_err(|error| failed("UDP", 0, error))?
            .port();
        let listener = tcp(port).map_err(|error| failed("TCP", port, error))?;
        Ok((listener, socket))
    }

    fn bind_with(
        attempts: usize,
        mut tcp: impl FnMut(u16) -> io::Result<TcpListener>,
        mut udp: impl FnMut(u16) -> io::Result<UdpSocket>,
    ) -> Result<Pair, Failure> {
        assert!(attempts > 0);
        let mut last = None;
        for index in 0..attempts {
            // Each protocol gets OS-selected candidates, avoiding another protocol's
            // long excluded range instead of walking sequential TCP allocations.
            let result = if index % 2 == 0 {
                tcp_first(&mut tcp, &mut udp)
            } else {
                udp_first(&mut tcp, &mut udp)
            };
            match result {
                Ok(pair) => return Ok(pair),
                Err(error) if retryable(&error.error) => last = Some(error),
                Err(error) => return Err(error),
            }
        }
        let mut last = last.unwrap();
        last.exhausted = true;
        Err(last)
    }

    pub(super) fn bind() -> Result<Pair, impl fmt::Display> {
        bind_with(
            64,
            |port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)),
            |port| UdpSocket::bind((Ipv4Addr::LOCALHOST, port)),
        )
    }

    fn assert_rejection_recovers(error: io::Error) {
        use std::cell::Cell;
        let rejected = Cell::new(None);
        let mut rejection = Some(error);
        let (tcp, udp) = bind_with(
            64,
            |port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)),
            |port| {
                if port != 0
                    && let Some(error) = rejection.take()
                {
                    rejected.set(Some(port));
                    return Err(error);
                }
                if port == 0 {
                    drop(
                        TcpListener::bind((Ipv4Addr::LOCALHOST, rejected.get().unwrap())).unwrap(),
                    );
                }
                UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
            },
        )
        .unwrap();
        assert!(rejected.get().is_some());
        assert_eq!(
            tcp.local_addr().unwrap().port(),
            udp.local_addr().unwrap().port()
        );
    }

    #[test]
    fn rejected_candidate_releases_partial_listener_and_returns_one_port() {
        assert_rejection_recovers(io::ErrorKind::AddrInUse.into());
    }

    #[test]
    fn unexpected_failure_is_immediate_and_releases_the_partial_listener() {
        use std::cell::Cell;
        let port = Cell::new(0);
        let failure = bind_with(
            64,
            |candidate| {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, candidate))?;
                port.set(listener.local_addr()?.port());
                Ok(listener)
            },
            |_| Err(io::ErrorKind::InvalidInput.into()),
        )
        .unwrap_err();
        assert!(!failure.exhausted);
        assert_eq!(failure.transport, "UDP");
        assert_eq!(failure.port, port.get());
        assert_eq!(failure.error.kind(), io::ErrorKind::InvalidInput);
        drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port.get())).unwrap());
    }

    #[test]
    fn exhaustion_is_bounded_and_alternates_the_candidate_transport() {
        use std::cell::RefCell;
        let transports = RefCell::new(Vec::new());
        let failure = bind_with(
            4,
            |_| {
                transports.borrow_mut().push("TCP");
                Err(io::ErrorKind::AddrInUse.into())
            },
            |_| {
                transports.borrow_mut().push("UDP");
                Err(io::ErrorKind::AddrInUse.into())
            },
        )
        .unwrap_err();
        assert!(failure.exhausted);
        assert_eq!(*transports.borrow(), ["TCP", "UDP", "TCP", "UDP"]);
        assert_eq!(failure.transport, "UDP");
        assert_eq!(failure.port, 0);
        assert!(failure.to_string().contains("exhausted"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_excluded_port_recovers_but_other_permission_errors_stop() {
        assert_rejection_recovers(io::Error::from_raw_os_error(10013));
        let failure = bind_with(
            64,
            |_| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "other permission failure",
                ))
            },
            |_| unreachable!("unexpected failure must not try another transport"),
        )
        .unwrap_err();
        assert!(!failure.exhausted);
        assert_eq!(failure.error.kind(), io::ErrorKind::PermissionDenied);
    }
}
