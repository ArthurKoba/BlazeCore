use std::{
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    sync::Arc,
};

use ipnetwork::IpNetwork;

use crate::resolver::Resolver;

struct Policy {
    defaults: [Option<NonZeroU32>; 2],
    loopback: [Option<NonZeroU32>; 2],
    tunnel: Option<NonZeroU32>,
    networks: Vec<IpNetwork>,
    bootstrap: Arc<dyn Resolver>,
    bootstrap_endpoints: Vec<SocketAddr>,
}

static POLICY: parking_lot::RwLock<Option<Policy>> = parking_lot::RwLock::new(None);

pub(crate) struct SocketPolicy(());

impl SocketPolicy {
    pub(crate) fn install(
        defaults: [Option<NonZeroU32>; 2],
        loopback: [Option<NonZeroU32>; 2],
        networks: Vec<IpNetwork>,
        bootstrap: Arc<dyn Resolver>,
        bootstrap_endpoints: Vec<SocketAddr>,
    ) -> io::Result<Self> {
        let mut policy = POLICY.write();
        if policy.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "managed socket policy is already installed",
            ));
        }
        validate_upstreams(defaults, &bootstrap_endpoints)?;
        *policy = Some(Policy {
            defaults,
            loopback,
            tunnel: None,
            networks,
            bootstrap,
            bootstrap_endpoints,
        });
        Ok(Self(()))
    }

    pub(crate) fn set_tunnel(&self, index: NonZeroU32) {
        POLICY
            .write()
            .as_mut()
            .expect("running socket policy")
            .tunnel = Some(index);
    }

    pub(crate) fn update_defaults(&self, interfaces: [Option<NonZeroU32>; 2]) -> io::Result<()> {
        let mut lock = POLICY.write();
        let policy = lock.as_mut().expect("running socket policy");
        policy.defaults = interfaces;
        validate_upstreams(policy.defaults, &policy.bootstrap_endpoints)
    }
}

impl Drop for SocketPolicy {
    fn drop(&mut self) {
        let policy = POLICY.write().take();
        drop(policy);
    }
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

pub(crate) fn socket_index(
    explicit: Option<NonZeroU32>,
    ipv6: bool,
    local: bool,
) -> io::Result<Option<NonZeroU32>> {
    let lock = POLICY.read();
    let Some(policy) = lock.as_ref() else {
        return Ok(explicit);
    };
    let family = usize::from(ipv6);
    let index = match (explicit, local) {
        (Some(index), _) => Some(index),
        (None, true) => policy.loopback[family],
        (None, false) => policy.defaults[family].or(policy.loopback[family]),
    };
    match index {
        Some(index) if Some(index) == policy.tunnel => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "managed egress cannot bind to the TUN interface",
        )),
        Some(index) => Ok(Some(index)),
        None => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no Windows egress interface for this address family",
        )),
    }
}

pub(super) fn bootstrap() -> Option<Arc<dyn Resolver>> {
    POLICY
        .read()
        .as_ref()
        .map(|policy| policy.bootstrap.clone())
}

pub(super) fn bootstrap_endpoints() -> Option<Vec<SocketAddr>> {
    POLICY
        .read()
        .as_ref()
        .map(|policy| policy.bootstrap_endpoints.clone())
}

pub(super) fn check_dns_endpoint(address: IpAddr) -> io::Result<()> {
    let active = POLICY.read().is_some();
    if active {
        let address = address.to_canonical();
        if address.is_loopback() || address.is_unspecified() || address.is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed DNS requires a nonlocal upstream",
            ));
        }
        check_outbound_address(address)?;
    }
    Ok(())
}

pub(super) fn check_outbound_address(address: IpAddr) -> io::Result<()> {
    if POLICY.read().as_ref().is_some_and(|policy| {
        policy
            .networks
            .iter()
            .any(|network| network.contains(address.to_canonical()))
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "managed TUN subnet cannot be an outbound target",
        ));
    }
    Ok(())
}
