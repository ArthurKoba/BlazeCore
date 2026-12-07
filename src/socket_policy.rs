#[cfg(target_os = "linux")]
use std::io;
#[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
use std::sync::Arc;

#[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
use crate::resolver::Resolver;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::WindowsSocketPolicy;

#[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
#[derive(Debug)]
pub(crate) struct LinuxSocketPolicy {
    interface: String,
    bypass_mark: u32,
    mark_mask: u32,
    addresses: Vec<ipnetwork::IpNetwork>,
    bootstrap_endpoints: Vec<std::net::SocketAddr>,
    bootstrap: std::sync::OnceLock<std::sync::Weak<dyn Resolver>>,
    retired: std::sync::atomic::AtomicBool,
}

#[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
impl LinuxSocketPolicy {
    pub(crate) fn new(
        interface: String,
        bypass_mark: u32,
        mark_mask: u32,
        addresses: Vec<ipnetwork::IpNetwork>,
        bootstrap_endpoints: Vec<std::net::SocketAddr>,
    ) -> io::Result<Arc<Self>> {
        if bypass_mark == 0 || bypass_mark & !mark_mask != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid managed bypass mark",
            ));
        }
        Ok(Arc::new(Self {
            interface,
            bypass_mark,
            mark_mask,
            addresses,
            bootstrap_endpoints,
            bootstrap: std::sync::OnceLock::new(),
            retired: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    pub(crate) fn set_bootstrap(&self, resolver: &Arc<dyn Resolver>) -> io::Result<()> {
        self.bootstrap
            .set(Arc::downgrade(resolver))
            .map_err(|_| io::Error::other("managed bootstrap already set"))
    }

    #[cfg(any(feature = "flow-stack", test))]
    pub(crate) fn retire(&self) {
        self.retired
            .store(true, std::sync::atomic::Ordering::Release);
    }

    fn ensure_live(&self) -> io::Result<()> {
        if self.retired.load(std::sync::atomic::Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "managed socket policy retired",
            ));
        }
        Ok(())
    }

    pub(crate) fn bootstrap(&self) -> io::Result<Arc<dyn Resolver>> {
        self.ensure_live()?;
        self.bootstrap
            .get()
            .and_then(std::sync::Weak::upgrade)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "managed bootstrap is no longer available",
                )
            })
    }

    pub(crate) fn bootstrap_endpoints(&self) -> &[std::net::SocketAddr] {
        &self.bootstrap_endpoints
    }

    pub(crate) fn apply(
        &self,
        socket: socket2::SockRef<'_>,
        interface: Option<&str>,
    ) -> io::Result<()> {
        self.ensure_live()?;
        if interface == Some(self.interface.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed egress cannot bind to the TUN interface",
            ));
        }
        let mark = (socket.mark()? & !self.mark_mask) | self.bypass_mark;
        socket.set_mark(mark)
    }

    pub(crate) fn check_dns_endpoint(&self, address: std::net::IpAddr) -> io::Result<()> {
        self.ensure_live()?;
        let address = address.to_canonical();
        if address.is_loopback()
            || address.is_unspecified()
            || address.is_multicast()
            || self.addresses.iter().any(|range| range.contains(address))
            || local_address(address, None)?
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed DNS upstream cannot use a host-local address or TUN subnet",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_outbound_address(&self, address: std::net::IpAddr) -> io::Result<()> {
        self.ensure_live()?;
        if self
            .addresses
            .iter()
            .any(|range| range.contains(address.to_canonical()))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed TUN subnet cannot be an outbound target",
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn local_address(
    address: std::net::IpAddr,
    interface: Option<&std::ffi::CStr>,
) -> io::Result<bool> {
    struct Addresses(*mut libc::ifaddrs);
    impl Drop for Addresses {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let mut addresses = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addresses) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let addresses = Addresses(addresses);
    let mut current = addresses.0;
    while !current.is_null() {
        let entry = unsafe { &*current };
        let matches_interface = interface.is_none_or(|name| {
            !entry.ifa_name.is_null() && unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) == name }
        });
        if matches_interface && !entry.ifa_addr.is_null() {
            let ip = unsafe {
                match i32::from((*entry.ifa_addr).sa_family) {
                    libc::AF_INET => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                        (*(entry.ifa_addr as *const libc::sockaddr_in))
                            .sin_addr
                            .s_addr
                            .to_ne_bytes(),
                    ))),
                    libc::AF_INET6 => Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                        (*(entry.ifa_addr as *const libc::sockaddr_in6))
                            .sin6_addr
                            .s6_addr,
                    ))),
                    _ => None,
                }
            };
            if ip == Some(address) {
                return Ok(true);
            }
        }
        current = entry.ifa_next;
    }
    Ok(false)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Unavailable;
    impl Resolver for Unavailable {
        fn resolve_location(
            &self,
            _: &crate::address::NetLocation,
        ) -> crate::resolver::ResolveFuture {
            Box::pin(async { Err(io::Error::other("controlled bootstrap failed")) })
        }
    }

    #[tokio::test]
    async fn managed_resolution_is_scoped_and_never_falls_back() {
        use crate::socket_util::EgressSockets;
        use crate::tcp::chain_builder::ClientTransportFactory;
        use crate::thread_util::WorkerCount;

        let make = |mark| {
            LinuxSocketPolicy::new(
                "test0".into(),
                mark,
                0x60000000,
                vec!["10.233.0.1/30".parse().unwrap()],
                vec!["192.0.2.53:53".parse().unwrap()],
            )
            .unwrap()
        };
        let policy = make(0x40000000);
        let independent = make(0x20000000);
        let resolver: Arc<dyn Resolver> = Arc::new(Unavailable);
        policy.set_bootstrap(&resolver).unwrap();
        independent.set_bootstrap(&resolver).unwrap();
        let egress = EgressSockets::ManagedLinux(policy.clone());
        let other = EgressSockets::ManagedLinux(independent);
        assert!(egress.same_owner(&egress.clone()));
        assert!(!egress.same_owner(&other));

        let peer = "127.0.0.1:9".parse().unwrap();
        assert!(egress.tcp_for(Some("test0".into()), peer).is_err());
        for socket in [
            egress
                .tcp_for(None, peer)
                .map(|socket| socket2::SockRef::from(&socket).mark().unwrap()),
            egress
                .udp_for(peer, None)
                .map(|socket| socket2::SockRef::from(&socket).mark().unwrap()),
            egress
                .tcp_listener("127.0.0.1:0".parse().unwrap(), 16, None)
                .map(|socket| socket2::SockRef::from(&socket).mark().unwrap()),
        ] {
            match socket {
                Ok(mark) => assert_eq!(mark, 0x40000000),
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::PermissionDenied),
            }
        }
        let standalone = EgressSockets::Standalone.udp_for(peer, None).unwrap();
        assert_eq!(socket2::SockRef::from(&standalone).mark().unwrap(), 0);
        let resources = crate::resources::test_support::new_scope(Default::default());
        let clock = Arc::default();
        let factory =
            ClientTransportFactory::new(&resources, WorkerCount::STANDALONE, &clock, &egress);
        let error = crate::dns::scoped_native_resolver(&factory)
            .resolve_location(&crate::address::NetLocation::from_str("localhost:53", None).unwrap())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "controlled bootstrap failed");
        let bind = |range| {
            crate::address::NetLocationPortRange::from_str(range)
                .unwrap()
                .to_socket_addrs_for(&egress)
        };
        assert!(bind("localhost:80").is_err());
        assert!(bind("127.0.0.1:80").is_ok());
        assert_eq!(
            bind("[fe80::1%2]:80-81").unwrap(),
            vec![
                "[fe80::1%2]:80".parse().unwrap(),
                "[fe80::1%2]:81".parse().unwrap(),
            ]
        );
        for address in ["127.0.0.53", "::ffff:127.0.0.1", "10.233.0.2"] {
            assert!(egress.check_dns_endpoint(address.parse().unwrap()).is_err());
        }
        assert!(
            egress
                .check_dns_endpoint("192.0.2.53".parse().unwrap())
                .is_ok()
        );
        assert!(
            EgressSockets::Standalone
                .managed_bootstrap()
                .unwrap()
                .is_none()
        );
        policy.retire();
        assert_eq!(
            egress.managed_bootstrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert!(other.managed_bootstrap().unwrap().is_some());
    }
}
