use std::{fmt, io, net::SocketAddr};

use blazecore_domain::endpoint::DirectIpFamily;

#[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
use std::{os::fd::AsRawFd, sync::Arc};

use super::{
    get_unspecified_socket_addr, into_tokio_udp_socket, new_tcp_socket_inner, new_udp_socket_inner,
    prefer_ipv6_socket,
};
use crate::address::NetLocation;
use crate::resolver::{Resolver, resolve_addresses};

/// Outbound socket construction for a standalone caller or a protected VPN service.
#[derive(Clone, Default)]
pub(crate) enum EgressSockets {
    #[default]
    Standalone,
    #[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
    ManagedLinux(std::sync::Arc<crate::socket_policy::LinuxSocketPolicy>),
    #[cfg(windows)]
    ManagedWindows(std::sync::Arc<crate::socket_policy::WindowsSocketPolicy>),
    #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
    Required(Arc<SocketProtection>),
}

impl fmt::Debug for EgressSockets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standalone => f.write_str("EgressSockets::Standalone"),
            #[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
            Self::ManagedLinux(_) => f.write_str("EgressSockets::ManagedLinux"),
            #[cfg(windows)]
            Self::ManagedWindows(_) => f.write_str("EgressSockets::ManagedWindows"),
            #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
            Self::Required(_) => f.write_str("EgressSockets::Required"),
        }
    }
}

impl EgressSockets {
    #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
    pub(crate) fn required(callback: Arc<dyn crate::tun::SocketProtector>) -> Self {
        Self::Required(Arc::new(SocketProtection {
            callback: parking_lot::RwLock::new(Some(callback)),
        }))
    }

    #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
    pub(crate) fn revoke(&self) {
        if let Self::Required(protection) = self {
            // The foreign callback may own application state that runs code during drop.
            let callback = protection.callback.write().take();
            drop(callback);
        }
    }

    #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
    pub(super) fn protect(&self, fd: std::os::fd::RawFd) -> io::Result<()> {
        match self {
            Self::Standalone => Ok(()),
            #[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
            Self::ManagedLinux(_) => Ok(()),
            Self::Required(protection) => protection.protect(fd),
        }
    }

    #[cfg(windows)]
    pub(super) fn windows_policy(&self) -> Option<&crate::socket_policy::WindowsSocketPolicy> {
        match self {
            Self::ManagedWindows(policy) => Some(policy),
            Self::Standalone => None,
        }
    }

    pub(crate) fn managed_bootstrap(
        &self,
    ) -> io::Result<Option<std::sync::Arc<dyn crate::resolver::Resolver>>> {
        #[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
        if let Self::ManagedLinux(policy) = self {
            return policy.bootstrap().map(Some);
        }
        #[cfg(windows)]
        if let Self::ManagedWindows(policy) = self {
            return policy.bootstrap().map(Some);
        }
        Ok(None)
    }

    #[cfg(any(unix, test))]
    pub(crate) fn bootstrap_endpoints(&self) -> Option<&[SocketAddr]> {
        #[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
        if let Self::ManagedLinux(policy) = self {
            return Some(policy.bootstrap_endpoints());
        }
        #[cfg(windows)]
        if let Self::ManagedWindows(policy) = self {
            return Some(policy.bootstrap_endpoints());
        }
        None
    }

    pub(crate) fn same_owner(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Standalone, Self::Standalone) => true,
            #[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
            (Self::ManagedLinux(ours), Self::ManagedLinux(theirs)) => {
                std::sync::Arc::ptr_eq(ours, theirs)
            }
            #[cfg(windows)]
            (Self::ManagedWindows(ours), Self::ManagedWindows(theirs)) => {
                std::sync::Arc::ptr_eq(ours, theirs)
            }
            #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
            (Self::Required(ours), Self::Required(theirs)) => Arc::ptr_eq(ours, theirs),
            #[cfg(any(
                windows,
                all(target_os = "linux", any(feature = "flow-stack", test)),
                target_os = "android",
                target_os = "ios",
                all(unix, feature = "ffi")
            ))]
            _ => false,
        }
    }

    pub(crate) fn tcp_listener(
        &self,
        addr: SocketAddr,
        backlog: u32,
        interface: Option<String>,
    ) -> io::Result<tokio::net::TcpListener> {
        super::new_tcp_listener_with_egress(addr, backlog, interface, self)
    }

    pub(crate) fn udp_listener(
        &self,
        ipv6: bool,
        interface: Option<String>,
        bind: Option<SocketAddr>,
        reuse_port: bool,
        buffer_size: Option<usize>,
    ) -> io::Result<socket2::Socket> {
        super::new_udp_listener(ipv6, interface, bind, reuse_port, buffer_size, self)
    }

    pub(crate) fn apply_mark(
        &self,
        socket: socket2::SockRef<'_>,
        interface: Option<&str>,
    ) -> io::Result<()> {
        #[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
        if let Self::ManagedLinux(policy) = self {
            return policy.apply(socket, interface);
        }
        let _ = (socket, interface);
        Ok(())
    }

    pub(crate) fn check_native_hostname(&self) -> io::Result<()> {
        if self.requires_protection() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VPN socket protection requires literal listener addresses; native hostname lookup is disabled",
            ));
        }
        #[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
        if matches!(self, Self::ManagedLinux(_)) {
            return Err(managed_hostname_error());
        }
        #[cfg(windows)]
        if matches!(self, Self::ManagedWindows(_)) {
            return Err(managed_hostname_error());
        }
        Ok(())
    }

    pub(crate) fn requires_protection(&self) -> bool {
        match self {
            #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
            Self::Required(_) => true,
            _ => false,
        }
    }

    pub(crate) fn check_dns_endpoint(&self, address: std::net::IpAddr) -> io::Result<()> {
        #[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
        if let Self::ManagedLinux(policy) = self {
            return policy.check_dns_endpoint(address);
        }
        #[cfg(windows)]
        if let Self::ManagedWindows(policy) = self {
            return policy.check_dns_endpoint(address);
        }
        let _ = address;
        Ok(())
    }

    pub(crate) fn check_outbound_address(&self, address: std::net::IpAddr) -> io::Result<()> {
        #[cfg(all(target_os = "linux", any(feature = "flow-stack", test)))]
        if let Self::ManagedLinux(policy) = self {
            return policy.check_outbound_address(address);
        }
        #[cfg(windows)]
        if let Self::ManagedWindows(policy) = self {
            return policy.check_outbound_address(address);
        }
        let _ = address;
        Ok(())
    }

    pub(crate) async fn resolve_direct_udp_peer(
        &self,
        resolver: &std::sync::Arc<dyn Resolver>,
        target: &NetLocation,
        pinned: Option<SocketAddr>,
        family: Option<DirectIpFamily>,
    ) -> io::Result<SocketAddr> {
        if let Some(address) = pinned.or_else(|| target.to_socket_addr_nonblocking()) {
            self.check_outbound_address(address.ip())?;
            check_direct_ip_family(family, address)?;
            return Ok(address);
        }

        let addresses = resolve_family_candidates(resolver, target, family).await?;
        if matches!(self, Self::Standalone) {
            return Ok(addresses[0]);
        }
        let mut first_denial = None;
        for address in addresses {
            match self.check_outbound_address(address.ip()) {
                Ok(()) => return Ok(address),
                Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                    first_denial.get_or_insert(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(first_denial.expect("resolve_addresses returned at least one candidate"))
    }

    pub(crate) async fn resolve_tcp_candidates(
        &self,
        resolver: &std::sync::Arc<dyn Resolver>,
        target: &crate::address::ResolvedLocation,
        family: Option<DirectIpFamily>,
    ) -> io::Result<Vec<SocketAddr>> {
        if let Some(address) = target
            .resolved_addr()
            .or_else(|| target.location().to_socket_addr_nonblocking())
        {
            self.check_outbound_address(address.ip())?;
            check_direct_ip_family(family, address)?;
            return Ok(vec![address]);
        }
        let mut addresses = resolve_family_candidates(resolver, target.location(), family).await?;
        self.retain_tcp_candidates(&mut addresses)?;
        Ok(addresses)
    }

    pub(crate) fn retain_tcp_candidates(&self, addresses: &mut Vec<SocketAddr>) -> io::Result<()> {
        if matches!(self, Self::Standalone) {
            return Ok(());
        }
        let mut denied = None;
        let mut fatal = None;
        addresses.retain(|address| {
            if fatal.is_some() {
                return false;
            }
            match self.check_outbound_address(address.ip()) {
                Ok(()) => true,
                Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                    denied.get_or_insert(error);
                    false
                }
                Err(error) => {
                    fatal = Some(error);
                    false
                }
            }
        });
        if let Some(error) = fatal {
            return Err(error);
        }
        if addresses.is_empty()
            && let Some(error) = denied
        {
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn tcp_for(
        &self,
        interface: Option<String>,
        peer: SocketAddr,
    ) -> io::Result<tokio::net::TcpSocket> {
        self.check_outbound_address(peer.ip())?;
        new_tcp_socket_inner(
            interface,
            peer.is_ipv6(),
            peer.ip().to_canonical().is_loopback(),
            self,
        )
    }

    pub(crate) fn udp(
        &self,
        ipv6: bool,
        interface: Option<String>,
    ) -> io::Result<tokio::net::UdpSocket> {
        let socket = self.udp_bound(
            ipv6,
            interface,
            Some(get_unspecified_socket_addr(ipv6)),
            None,
        )?;
        into_tokio_udp_socket(socket)
    }

    pub(crate) fn udp_for(
        &self,
        peer: SocketAddr,
        interface: Option<String>,
    ) -> io::Result<tokio::net::UdpSocket> {
        let socket = self.udp_bound(
            peer.is_ipv6(),
            interface,
            Some(get_unspecified_socket_addr(peer.is_ipv6())),
            Some(peer),
        )?;
        into_tokio_udp_socket(socket)
    }

    pub(crate) fn udp_bound(
        &self,
        ipv6: bool,
        interface: Option<String>,
        bind: Option<SocketAddr>,
        peer: Option<SocketAddr>,
    ) -> io::Result<socket2::Socket> {
        if let Some(peer) = peer {
            self.check_outbound_address(peer.ip())?;
        }
        let local = bind
            .into_iter()
            .chain(peer)
            .any(|address| address.ip().to_canonical().is_loopback());
        let socket = new_udp_socket_inner(ipv6, interface, bind, false, None, Some(local), self)?;
        #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
        self.protect(socket.as_raw_fd())?;
        Ok(socket)
    }

    pub(crate) fn hostname_udp(
        &self,
        interface: Option<String>,
    ) -> io::Result<tokio::net::UdpSocket> {
        let socket = prefer_ipv6_socket(|ipv6| {
            new_udp_socket_inner(
                ipv6,
                interface.clone(),
                Some(get_unspecified_socket_addr(ipv6)),
                false,
                None,
                Some(false),
                self,
            )
        })?;
        #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
        self.protect(socket.as_raw_fd())?;
        into_tokio_udp_socket(socket)
    }
}

fn check_direct_ip_family(family: Option<DirectIpFamily>, address: SocketAddr) -> io::Result<()> {
    if family.is_some_and(|family| !family.allows(address.ip())) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Direct outbound ip_family excludes the destination address",
        ));
    }
    Ok(())
}

async fn resolve_family_candidates(
    resolver: &std::sync::Arc<dyn Resolver>,
    target: &NetLocation,
    family: Option<DirectIpFamily>,
) -> io::Result<Vec<SocketAddr>> {
    let mut addresses = resolve_addresses(resolver, target).await?;
    if let Some(family) = family {
        addresses.retain(|address| family.allows(address.ip()));
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Direct outbound ip_family excludes all resolved destination addresses",
            ));
        }
    }
    Ok(addresses)
}

#[cfg(any(windows, all(target_os = "linux", any(feature = "flow-stack", test))))]
fn managed_hostname_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "managed TUN requires literal listener addresses; native hostname lookup is disabled",
    )
}

#[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
pub(crate) struct SocketProtection {
    callback: parking_lot::RwLock<Option<Arc<dyn crate::tun::SocketProtector>>>,
}

#[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
impl SocketProtection {
    fn protect(&self, fd: std::os::fd::RawFd) -> io::Result<()> {
        let callback = self.callback.read().clone().ok_or_else(unavailable)?;
        callback.protect(fd)?;
        // A shutdown can revoke the service while its callback is still running.
        if self.callback.read().is_none() {
            return Err(unavailable());
        }
        Ok(())
    }
}

#[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "VPN socket protector is no longer available",
    )
}

#[cfg(all(
    test,
    any(target_os = "android", target_os = "ios", all(unix, feature = "ffi"))
))]
mod tests {
    use std::{sync::mpsc, time::Duration};

    use super::*;

    #[test]
    fn revocation_rejects_in_flight_callback_without_affecting_replacement() {
        let (entered, waiting) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let released = parking_lot::Mutex::new(released);
        let previous =
            EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(move |_| {
                entered.send(()).unwrap();
                released
                    .lock()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                Ok(())
            })));
        let replacement =
            EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(|fd| {
                assert_eq!(fd, 7);
                Ok(())
            })));

        std::thread::scope(|scope| {
            let in_flight = scope.spawn(|| previous.protect(5));
            waiting.recv_timeout(Duration::from_secs(5)).unwrap();
            previous.revoke();
            replacement.protect(7).unwrap();
            release.send(()).unwrap();
            assert_eq!(
                in_flight.join().unwrap().unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
        });
        assert_eq!(
            previous.protect(6).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        replacement.protect(7).unwrap();
    }

    #[tokio::test]
    async fn protected_tcp_and_udp_constructors_surface_callback_error() {
        let denied = EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(|_| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "test protector denied socket",
            ))
        })));
        let peer = "127.0.0.1:9".parse().unwrap();
        let tcp = denied.tcp_for(None, peer).unwrap_err();
        let udp = denied.udp_for(peer, None).unwrap_err();
        let hostname = denied.hostname_udp(None).unwrap_err();
        for error in [tcp, udp, hostname] {
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(error.to_string(), "test protector denied socket");
        }
    }
}
