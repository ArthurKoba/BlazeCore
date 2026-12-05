use std::{
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    sync::{Arc, OnceLock, Weak},
};

use ipnetwork::IpNetwork;
use parking_lot::RwLock;

use crate::resolver::Resolver;

struct Interfaces {
    defaults: [Option<NonZeroU32>; 2],
    tunnel: Option<NonZeroU32>,
}

pub(crate) struct WindowsSocketPolicy {
    interfaces: RwLock<Option<Interfaces>>,
    loopback: [Option<NonZeroU32>; 2],
    networks: Vec<IpNetwork>,
    bootstrap_endpoints: Vec<SocketAddr>,
    bootstrap: OnceLock<Weak<dyn Resolver>>,
}

impl WindowsSocketPolicy {
    pub(crate) fn new(
        defaults: [Option<NonZeroU32>; 2],
        loopback: [Option<NonZeroU32>; 2],
        networks: Vec<IpNetwork>,
        bootstrap_endpoints: Vec<SocketAddr>,
    ) -> io::Result<Self> {
        validate_upstreams(defaults, &bootstrap_endpoints)?;
        Ok(Self {
            interfaces: RwLock::new(Some(Interfaces {
                defaults,
                tunnel: None,
            })),
            loopback,
            networks,
            bootstrap_endpoints,
            bootstrap: OnceLock::new(),
        })
    }

    pub(crate) fn set_bootstrap(&self, resolver: &Arc<dyn Resolver>) -> io::Result<()> {
        self.bootstrap.set(Arc::downgrade(resolver)).map_err(|_| {
            io::Error::other("managed Windows bootstrap already belongs to this session")
        })
    }

    pub(crate) fn bootstrap(&self) -> io::Result<Arc<dyn Resolver>> {
        self.ensure_live()?;
        self.bootstrap.get().and_then(Weak::upgrade).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "managed Windows bootstrap is unavailable",
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn bootstrap_endpoints(&self) -> &[SocketAddr] {
        &self.bootstrap_endpoints
    }

    pub(crate) fn set_tunnel(&self, index: NonZeroU32) {
        self.interfaces
            .write()
            .as_mut()
            .expect("running socket policy")
            .tunnel = Some(index);
    }

    pub(crate) fn update_defaults(&self, defaults: [Option<NonZeroU32>; 2]) -> io::Result<()> {
        let mut state = self.interfaces.write();
        let interfaces = state.as_mut().ok_or_else(retired)?;
        interfaces.defaults = defaults;
        validate_upstreams(defaults, &self.bootstrap_endpoints)
    }

    pub(crate) fn has_defaults(&self, defaults: [Option<NonZeroU32>; 2]) -> io::Result<bool> {
        let state = self.interfaces.read();
        Ok(state.as_ref().ok_or_else(retired)?.defaults == defaults)
    }

    pub(crate) fn retire(&self) {
        self.interfaces.write().take();
    }

    fn ensure_live(&self) -> io::Result<()> {
        self.interfaces
            .read()
            .as_ref()
            .map(|_| ())
            .ok_or_else(retired)
    }

    pub(crate) fn socket_index(
        &self,
        explicit: Option<NonZeroU32>,
        ipv6: bool,
        local: bool,
    ) -> io::Result<NonZeroU32> {
        let state = self.interfaces.read();
        let interfaces = state.as_ref().ok_or_else(retired)?;
        let family = usize::from(ipv6);
        let index = match (explicit, local) {
            (Some(index), _) => Some(index),
            (None, true) => self.loopback[family],
            (None, false) => interfaces.defaults[family].or(self.loopback[family]),
        };
        match index {
            Some(index) if Some(index) == interfaces.tunnel => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed egress cannot bind to the TUN interface",
            )),
            Some(index) => Ok(index),
            None => Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no Windows egress interface for this address family",
            )),
        }
    }

    pub(crate) fn check_dns_endpoint(&self, address: IpAddr) -> io::Result<()> {
        self.ensure_live()?;
        let address = address.to_canonical();
        if address.is_loopback() || address.is_unspecified() || address.is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed DNS requires a nonlocal upstream",
            ));
        }
        self.check_network(address)
    }

    pub(crate) fn check_outbound_address(&self, address: IpAddr) -> io::Result<()> {
        self.ensure_live()?;
        self.check_network(address.to_canonical())
    }

    fn check_network(&self, address: IpAddr) -> io::Result<()> {
        if self
            .networks
            .iter()
            .any(|network| network.contains(address))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed TUN subnet cannot be an outbound target",
            ));
        }
        Ok(())
    }
}

fn retired() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "managed Windows socket policy is retired",
    )
}

fn validate_upstreams(
    defaults: [Option<NonZeroU32>; 2],
    endpoints: &[SocketAddr],
) -> io::Result<()> {
    if endpoints
        .iter()
        .all(|endpoint| defaults[usize::from(endpoint.is_ipv6())].is_none())
    {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "no Windows underlay for bootstrap DNS",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_egress_refresh_and_retirement_remain_session_local() {
        let v4 = NonZeroU32::new(10).unwrap();
        let v6 = NonZeroU32::new(11).unwrap();
        let loopback = NonZeroU32::new(1).unwrap();
        let tun = NonZeroU32::new(20).unwrap();
        let endpoint = "192.0.2.53:53".parse().unwrap();
        let policy = WindowsSocketPolicy::new(
            [Some(v4), None],
            [Some(loopback), Some(loopback)],
            vec!["198.51.100.0/24".parse().unwrap()],
            vec![endpoint],
        )
        .unwrap();
        let sibling = WindowsSocketPolicy::new(
            [Some(tun), Some(v6)],
            [Some(loopback), Some(loopback)],
            Vec::new(),
            vec![endpoint],
        )
        .unwrap();
        assert_eq!(
            policy.bootstrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        policy.set_bootstrap(&resolver).unwrap();
        assert!(Arc::ptr_eq(&policy.bootstrap().unwrap(), &resolver));
        policy.set_tunnel(tun);
        assert_eq!(policy.socket_index(None, false, false).unwrap(), v4);
        assert_eq!(policy.socket_index(None, true, false).unwrap(), loopback);
        assert_eq!(policy.socket_index(None, false, true).unwrap(), loopback);
        assert!(policy.socket_index(Some(tun), false, false).is_err());
        assert_eq!(sibling.socket_index(Some(tun), false, false).unwrap(), tun);
        let subnet = "::ffff:198.51.100.9".parse().unwrap();
        assert!(policy.check_dns_endpoint(subnet).is_err());
        assert!(sibling.check_outbound_address(subnet).is_ok());

        assert_eq!(
            policy.update_defaults([None, Some(v6)]).unwrap_err().kind(),
            io::ErrorKind::NetworkUnreachable
        );
        assert_eq!(policy.socket_index(None, true, false).unwrap(), v6);
        policy.retire();
        assert_eq!(
            policy.socket_index(None, true, false).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            policy.bootstrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(sibling.socket_index(None, false, false).unwrap(), tun);
    }
}
