use std::{io, net::SocketAddr};

use ipnetwork::IpNetwork;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::address::is_unicast_ip;
use crate::config::{
    GlobalLimits,
    wireguard::{WireguardBackendPolicy, WireguardDeviceConfig, invalid},
};

use super::WindowsWireguardConfig;

const MAX_NETWORKS: usize = 256;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct WindowsWireguardPlan {
    pub(crate) backend: WireguardBackendPolicy,
    pub(crate) adapter_name: String,
    pub(crate) adapter_guid: Uuid,
    pub(crate) underlay_guid: Uuid,
    pub(crate) underlay_prefix: IpNetwork,
    pub(crate) mtu: u16,
    pub(crate) addresses: Vec<IpNetwork>,
    pub(crate) routes: Vec<IpNetwork>,
    pub(crate) listen_port: u16,
    pub(crate) public_key: [u8; 32],
    pub(crate) peer_key: [u8; 32],
    pub(crate) endpoint: SocketAddr,
    pub(crate) allowed_ips: Vec<IpNetwork>,
    pub(crate) keepalive: u16,
}

impl WindowsWireguardPlan {
    pub(crate) fn check_flow(&self, device: &WireguardDeviceConfig) -> io::Result<()> {
        let public = PublicKey::from(&StaticSecret::from(device.private_key.0));
        if device
            .listen
            .is_some_and(|listen| listen.port() == self.listen_port)
            || (public.as_bytes() == &self.public_key
                && device
                    .peers
                    .iter()
                    .any(|peer| peer.public_key.0 == self.peer_key))
        {
            return Err(invalid(
                "Windows WireGuardNT conflicts with a portable endpoint",
            ));
        }
        Ok(())
    }
}

pub(crate) fn compile(
    mut config: WindowsWireguardConfig,
    limits: GlobalLimits,
) -> io::Result<WindowsWireguardPlan> {
    check_preset(&config, limits)?;
    let adapter_guid = guid(&config.adapter_guid)?;
    let underlay_guid = guid(&config.underlay_guid)?;
    if adapter_guid == underlay_guid {
        return Err(invalid(
            "Windows WireGuardNT requires a distinct underlay interface",
        ));
    }
    let endpoint = literal_endpoint(&config)?;
    validate_scope(&mut config)?;
    Ok(WindowsWireguardPlan {
        backend: config.backend,
        adapter_name: config.adapter_name,
        adapter_guid,
        underlay_guid,
        underlay_prefix: config.underlay_prefix,
        mtu: config.mtu,
        addresses: config.addresses,
        routes: config.routes,
        listen_port: config.listen_port,
        public_key: config.public_key.0,
        peer_key: config.peer.public_key.0,
        endpoint,
        allowed_ips: config.peer.allowed_ips,
        keepalive: config.peer.persistent_keepalive,
    })
}

fn check_preset(config: &WindowsWireguardConfig, limits: GlobalLimits) -> io::Result<()> {
    if !matches!(
        config.backend,
        WireguardBackendPolicy::RequireNative | WireguardBackendPolicy::PreferNative
    ) {
        return Err(invalid(
            "Windows WireGuardNT requires an explicit native backend policy",
        ));
    }
    if config.adapter_name.trim().is_empty()
        || config.adapter_name.encode_utf16().count() >= 128
        || config.adapter_name.chars().any(char::is_control)
        || config.listen_port == 0
        || !(1280..=1420).contains(&config.mtu)
        || config.public_key.0 == [0; 32]
        || config.peer.public_key.0 == [0; 32]
        || config.public_key.0 == config.peer.public_key.0
    {
        return Err(invalid("invalid Windows WireGuardNT adapter settings"));
    }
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
            "Windows WireGuardNT does not support global flow admission limits",
        ));
    }
    Ok(())
}

fn guid(value: &str) -> io::Result<Uuid> {
    Uuid::parse_str(value)
        .ok()
        .filter(|guid| !guid.is_nil())
        .ok_or_else(|| invalid("invalid Windows WireGuardNT interface GUID"))
}

fn literal_endpoint(config: &WindowsWireguardConfig) -> io::Result<SocketAddr> {
    config.peer.endpoint.parse::<SocketAddr>().ok()
        .filter(|endpoint| {
            endpoint.port() != 0
                && endpoint.ip().to_canonical() == endpoint.ip()
                && !endpoint.ip().is_loopback()
                && is_unicast_ip(endpoint.ip())
                && config.underlay_prefix.contains(endpoint.ip())
                && !matches!(endpoint, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
        })
        .ok_or_else(|| invalid("Windows WireGuardNT requires a literal peer within the underlay prefix"))
}

fn validate_scope(config: &mut WindowsWireguardConfig) -> io::Result<()> {
    if config.addresses.is_empty()
        || config.addresses.len() > 2
        || config.addresses.iter().any(|address| {
            address.ip().to_canonical() != address.ip()
                || address.ip().is_loopback()
                || !is_unicast_ip(address.ip())
                || overlaps(*address, config.underlay_prefix)
        })
        || config
            .addresses
            .iter()
            .filter(|address| address.is_ipv4())
            .count()
            > 1
        || config
            .addresses
            .iter()
            .filter(|address| address.is_ipv6())
            .count()
            > 1
    {
        return Err(invalid(
            "Windows WireGuardNT requires one local address per active IP family",
        ));
    }
    if !canonical(config.underlay_prefix) {
        return Err(invalid("invalid Windows WireGuardNT underlay prefix"));
    }
    canonicalize(&mut config.peer.allowed_ips, config.underlay_prefix)?;
    canonicalize(&mut config.routes, config.underlay_prefix)?;
    if config.routes.iter().any(|route| {
        !config
            .peer
            .allowed_ips
            .iter()
            .any(|allowed| allowed.prefix() <= route.prefix() && allowed.contains(route.network()))
            || !config
                .addresses
                .iter()
                .any(|address| address.is_ipv4() == route.is_ipv4())
    }) {
        return Err(invalid(
            "Windows WireGuardNT routes exceed the configured peer scope",
        ));
    }
    config.addresses.sort_unstable();
    Ok(())
}

fn canonicalize(networks: &mut [IpNetwork], underlay: IpNetwork) -> io::Result<()> {
    if networks.is_empty()
        || networks.len() > MAX_NETWORKS
        || networks
            .iter()
            .any(|prefix| !canonical(*prefix) || overlaps(*prefix, underlay))
    {
        return Err(invalid("invalid Windows WireGuardNT protected prefixes"));
    }
    networks.sort_unstable();
    if networks.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid("duplicate Windows WireGuardNT protected prefix"));
    }
    Ok(())
}

fn canonical(prefix: IpNetwork) -> bool {
    prefix.prefix() != 0
        && prefix.ip() == prefix.network()
        && prefix.ip().to_canonical() == prefix.ip()
}

fn overlaps(a: IpNetwork, b: IpNetwork) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}
