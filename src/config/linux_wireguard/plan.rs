use ipnetwork::IpNetwork;
use serde::Serialize;
use std::{io, net::SocketAddr};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::address::is_unicast_ip;
use crate::config::{
    GlobalLimits,
    wireguard::{WireguardBackendPolicy, WireguardDeviceConfig, WireguardKey, invalid},
};

use super::{LinuxWireguardConfig, LinuxWireguardInitialState, Protocol};

#[cfg(feature = "amneziawg")]
#[derive(Clone)]
pub(crate) struct AmneziaProfile {
    pub(crate) settings: crate::config::amnezia::NativeAwgProfile,
    pub(crate) protection: Option<zeroize::Zeroizing<[u8; 32]>>,
}

const MAX_PREFIXES: usize = 256;

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Scope {
    pub(crate) device_name: String,
    pub(crate) device_alias: String,
    pub(crate) backend: WireguardBackendPolicy,
    pub(crate) protocol: Protocol,
    pub(crate) initial_state: LinuxWireguardInitialState,
    pub(crate) listen_port: u16,
    pub(crate) mtu: u16,
    pub(crate) addresses: Vec<IpNetwork>,
    pub(crate) routes: Vec<IpNetwork>,
    pub(crate) underlay_device: String,
    pub(crate) underlay_prefix: IpNetwork,
    pub(crate) underlay_mark: u32,
    pub(crate) underlay_table: u32,
}

#[derive(Clone)]
pub(crate) struct Peer {
    pub(crate) public_key: WireguardKey,
    pub(crate) preshared_key: Option<WireguardKey>,
    pub(crate) endpoint: SocketAddr,
    pub(crate) keepalive: u32,
    pub(crate) allowed_ips: Vec<IpNetwork>,
}

#[derive(Clone)]
pub(crate) struct LinuxWireguardPlan {
    pub(crate) scope: Scope,
    pub(crate) private_key: WireguardKey,
    pub(crate) public_key: WireguardKey,
    pub(crate) peer: Peer,
    #[cfg(feature = "amneziawg")]
    pub(crate) amnezia: Option<AmneziaProfile>,
}

impl LinuxWireguardPlan {
    pub(crate) fn same_settings(&self, other: &Self) -> bool {
        self.scope == other.scope
            && self.private_key.0 == other.private_key.0
            && self.peer.public_key.0 == other.peer.public_key.0
            && self.peer.preshared_key.as_ref().map(|key| &key.0)
                == other.peer.preshared_key.as_ref().map(|key| &key.0)
            && self.peer.endpoint == other.peer.endpoint
            && self.peer.keepalive == other.peer.keepalive
            && self.peer.allowed_ips == other.peer.allowed_ips
            && self.same_profile(other)
    }

    fn same_profile(&self, _other: &Self) -> bool {
        #[cfg(feature = "amneziawg")]
        return match (&self.amnezia, &_other.amnezia) {
            (Some(current), Some(proposed)) => {
                current.settings == proposed.settings
                    && current.protection.as_deref() == proposed.protection.as_deref()
            }
            (None, None) => true,
            _ => false,
        };
        #[cfg(not(feature = "amneziawg"))]
        true
    }

    pub(crate) fn check_flow(&self, device: &WireguardDeviceConfig) -> io::Result<()> {
        if device
            .listen
            .is_some_and(|listen| listen.port() == self.scope.listen_port)
        {
            return Err(invalid(
                "Linux WireGuard listen port conflicts with a portable endpoint",
            ));
        }
        let public = PublicKey::from(&StaticSecret::from(device.private_key.0));
        if public.as_bytes() == &self.public_key.0
            && device
                .peers
                .iter()
                .any(|peer| peer.public_key.0 == self.peer.public_key.0)
        {
            return Err(invalid(
                "Linux WireGuard peer identity conflicts with a portable endpoint",
            ));
        }
        Ok(())
    }
}

pub(crate) fn compile(
    mut source: LinuxWireguardConfig,
    limits: GlobalLimits,
) -> io::Result<LinuxWireguardPlan> {
    if [
        limits.max_connections,
        limits.max_connections_per_ip,
        limits.max_streams,
        limits.max_streams_per_connection,
        limits.max_udp_destinations,
    ]
    .into_iter()
    .any(|value| value.is_some())
    {
        return Err(invalid(
            "Linux WireGuard does not support global flow admission limits",
        ));
    }
    validate_owner(&source)?;
    let endpoint = source
        .peer
        .endpoint
        .as_deref()
        .and_then(|endpoint| endpoint.parse::<SocketAddr>().ok())
        .filter(|endpoint| {
            endpoint.port() != 0
                && endpoint.ip().to_canonical() == endpoint.ip()
                && is_unicast_ip(endpoint.ip())
                && source.underlay_prefix.contains(endpoint.ip())
        })
        .ok_or_else(|| {
            invalid("Linux WireGuard requires a literal peer within the underlay prefix")
        })?;
    let allowed_ips = peer_prefixes(&source)?;
    normalize_scope(&mut source, &allowed_ips)?;
    validate_plain_profile(&source)?;
    let protocol = if source.amnezia.is_some() {
        Protocol::Amneziawg
    } else {
        Protocol::Wireguard
    };
    #[cfg(not(feature = "amneziawg"))]
    if protocol == Protocol::Amneziawg {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native Linux AmneziaWG profile support is not built",
        ));
    }
    let keepalive = u32::from(source.peer.persistent_keepalive);
    #[cfg(feature = "amneziawg")]
    let amnezia = compile_amnezia(&source)?;
    #[cfg(feature = "amneziawg")]
    let keepalive = amnezia
        .as_ref()
        .map_or(keepalive, |profile| profile.settings.keepalive);
    let public_key =
        WireguardKey(PublicKey::from(&StaticSecret::from(source.private_key.0)).to_bytes());
    Ok(LinuxWireguardPlan {
        scope: Scope {
            device_name: source.device_name,
            device_alias: source.device_alias,
            backend: source.backend,
            protocol,
            initial_state: source.initial_state,
            listen_port: source.listen_port,
            mtu: source.mtu,
            addresses: source.addresses,
            routes: source.routes,
            underlay_device: source.underlay_device,
            underlay_prefix: source.underlay_prefix,
            underlay_mark: source.underlay_mark,
            underlay_table: source.underlay_table,
        },
        private_key: source.private_key,
        public_key,
        peer: Peer {
            public_key: source.peer.public_key,
            preshared_key: source.peer.pre_shared_key.filter(|key| key.0 != [0; 32]),
            endpoint,
            allowed_ips,
            keepalive,
        },
        #[cfg(feature = "amneziawg")]
        amnezia,
    })
}

#[cfg(feature = "amneziawg")]
fn compile_amnezia(source: &LinuxWireguardConfig) -> io::Result<Option<AmneziaProfile>> {
    source
        .amnezia
        .as_ref()
        .map(|profile| {
            Ok(AmneziaProfile {
                settings: profile
                    .native_awg_profile(source.mtu, source.peer.persistent_keepalive)?,
                protection: profile
                    .native_header_protection()
                    .copied()
                    .map(zeroize::Zeroizing::new),
            })
        })
        .transpose()
}

fn validate_owner(source: &LinuxWireguardConfig) -> io::Result<()> {
    if !matches!(
        source.backend,
        WireguardBackendPolicy::RequireNative | WireguardBackendPolicy::PreferNative
    ) {
        return Err(invalid(
            "Linux WireGuard requires an explicit native backend policy",
        ));
    }
    if !valid_link_name(&source.device_name)
        || !valid_link_name(&source.underlay_device)
        || source.device_name == source.underlay_device
    {
        return Err(invalid(
            "Linux WireGuard requires distinct device and underlay interface names",
        ));
    }
    if source.device_alias.is_empty()
        || source.device_alias.len() >= 256
        || !source
            .device_alias
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
    {
        return Err(invalid(
            "Linux WireGuard requires a valid operator interface alias",
        ));
    }
    if source.listen_port == 0 || source.private_key.0 == [0; 32] {
        return Err(invalid(
            "Linux WireGuard requires a fixed listen port and a nonzero private key",
        ));
    }
    if source.underlay_mark == 0
        || source.underlay_mark & crate::config::tun::LinuxTunOptions::default().mark_mask != 0
        || matches!(source.underlay_table, 0 | 253..=255)
    {
        return Err(invalid(
            "Linux WireGuard requires a separate underlay mark and table",
        ));
    }
    Ok(())
}

fn valid_link_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.len() < libc::IFNAMSIZ
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn peer_prefixes(source: &LinuxWireguardConfig) -> io::Result<Vec<IpNetwork>> {
    if source.peer.allowed_ips.is_empty() || source.peer.allowed_ips.len() > MAX_PREFIXES {
        return Err(invalid(
            "Linux WireGuard requires a bounded nonempty peer prefix list",
        ));
    }
    let mut prefixes = source
        .peer
        .allowed_ips
        .iter()
        .map(|value| {
            value
                .parse::<IpNetwork>()
                .map_err(|_| invalid("invalid Linux WireGuard peer prefix"))
                .and_then(canonical_network)
        })
        .collect::<io::Result<Vec<_>>>()?;
    prefixes.sort();
    prefixes.dedup();
    Ok(prefixes)
}

fn normalize_scope(source: &mut LinuxWireguardConfig, allowed: &[IpNetwork]) -> io::Result<()> {
    if source.routes.is_empty() || source.routes.len() > MAX_PREFIXES {
        return Err(invalid(
            "Linux WireGuard requires a bounded nonempty route list",
        ));
    }
    source.underlay_prefix = canonical_network(source.underlay_prefix)?;
    if allowed
        .iter()
        .any(|prefix| overlaps(*prefix, source.underlay_prefix))
    {
        return Err(invalid(
            "Linux WireGuard peer prefixes overlap the underlay",
        ));
    }
    for route in &mut source.routes {
        *route = canonical_network(*route)?;
        if overlaps(*route, source.underlay_prefix)
            || !allowed.iter().any(|prefix| contains(*prefix, *route))
        {
            return Err(invalid(
                "Linux WireGuard route exceeds the peer scope or captures the underlay",
            ));
        }
    }
    if source
        .addresses
        .iter()
        .any(|address| address.ip().is_loopback() || overlaps(*address, source.underlay_prefix))
    {
        return Err(invalid(
            "Linux WireGuard interface addresses overlap the underlay",
        ));
    }
    source.addresses.sort();
    source.routes.sort();
    source.routes.dedup();
    Ok(())
}

fn canonical_network(prefix: IpNetwork) -> io::Result<IpNetwork> {
    if prefix.prefix() == 0 || prefix.ip().to_canonical() != prefix.ip() {
        return Err(invalid(
            "Linux WireGuard requires non-wildcard canonical prefixes",
        ));
    }
    IpNetwork::new(prefix.network(), prefix.prefix())
        .map_err(|_| invalid("invalid Linux WireGuard network prefix"))
}

fn overlaps(a: IpNetwork, b: IpNetwork) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}

fn contains(outer: IpNetwork, inner: IpNetwork) -> bool {
    outer.prefix() <= inner.prefix() && outer.contains(inner.network())
}

fn validate_plain_profile(source: &LinuxWireguardConfig) -> io::Result<()> {
    let device = WireguardDeviceConfig {
        id: String::new(),
        backend: source.backend,
        private_key: source.private_key.clone(),
        addresses: source.addresses.iter().map(ToString::to_string).collect(),
        peers: vec![source.peer.clone()],
        listen: None,
        bind_interface: None,
        peer_client_chain: None,
        mtu: source.mtu,
        inbound: None,
        resource_limits: Default::default(),
        amnezia: None,
    };
    device.validate_plain_native_settings()
}

#[cfg(test)]
mod tests;
