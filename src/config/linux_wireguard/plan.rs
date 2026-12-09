use ipnetwork::IpNetwork;
use serde::Serialize;
use std::{collections::BTreeSet, io, net::SocketAddr};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::address::is_unicast_ip;
use crate::config::{
    GlobalLimits,
    wireguard::{WireguardBackendPolicy, WireguardDeviceConfig, WireguardKey, invalid},
};

use super::{
    LinuxWireguardConfig, LinuxWireguardInitialState, LinuxWireguardInterfaceConfig,
    LinuxWireguardPacketBridge, LinuxWireguardRole, LinuxWireguardUnderlayRoute, Protocol,
};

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
    pub(crate) underlay_routes: Vec<LinuxWireguardUnderlayRoute>,
    pub(crate) protected_table: u32,
    pub(crate) protected_routes: Vec<ProtectedRoute>,
    pub(crate) source_routes: Vec<SourceRoute>,
    pub(crate) local_source_devices: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) packet_bridge: Option<LinuxWireguardPacketBridge>,
    pub(crate) role: LinuxWireguardRole,
    pub(crate) forwarding: bool,
    pub(crate) underlay_mark: u32,
    pub(crate) underlay_table: u32,
}

impl Scope {
    pub(crate) fn bridge_return_sites<'a>(
        &'a self,
        bridge: &'a str,
        ipv4: bool,
    ) -> impl Iterator<Item = IpNetwork> + 'a {
        self.source_routes.iter().filter_map(move |source| {
            (source.device_name != bridge
                && source.prefix.prefix() != 0
                && source.prefix.is_ipv4() == ipv4
                && has_bridge_return_route(self, source, source.prefix))
            .then_some(source.prefix)
        })
    }
}

#[derive(Clone)]
pub(crate) struct Peer {
    pub(crate) public_key: WireguardKey,
    pub(crate) preshared_key: Option<WireguardKey>,
    pub(crate) endpoint: Option<SocketAddr>,
    pub(crate) keepalive: u32,
    pub(crate) allowed_ips: Vec<IpNetwork>,
}

#[derive(Clone)]
pub(crate) struct LinuxWireguardInterfacePlan {
    pub(crate) scope: Scope,
    pub(crate) private_key: WireguardKey,
    pub(crate) public_key: WireguardKey,
    pub(crate) peers: Vec<Peer>,
    #[cfg(feature = "amneziawg")]
    pub(crate) amnezia: Option<AmneziaProfile>,
}

impl LinuxWireguardInterfacePlan {
    pub(crate) fn same_settings(&self, other: &Self) -> bool {
        self.scope == other.scope
            && self.private_key.0 == other.private_key.0
            && self.peers.len() == other.peers.len()
            && self.peers.iter().zip(&other.peers).all(|(a, b)| {
                a.public_key.0 == b.public_key.0
                    && a.preshared_key.as_ref().map(|key| &key.0)
                        == b.preshared_key.as_ref().map(|key| &key.0)
                    && a.endpoint == b.endpoint
                    && a.keepalive == b.keepalive
                    && a.allowed_ips == b.allowed_ips
            })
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
            && device.peers.iter().any(|peer| {
                self.peers
                    .iter()
                    .any(|native| native.public_key.0 == peer.public_key.0)
            })
        {
            return Err(invalid(
                "Linux WireGuard peer identity conflicts with a portable endpoint",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ProtectedRoute {
    pub(crate) prefix: IpNetwork,
    pub(crate) device_name: String,
    pub(crate) gateway: Option<std::net::IpAddr>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) output_only: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SourceRoute {
    pub(crate) prefix: IpNetwork,
    pub(crate) device_name: String,
}

#[derive(Clone)]
pub(crate) struct LinuxWireguardPlan {
    pub(crate) interfaces: Vec<LinuxWireguardInterfacePlan>,
}

impl LinuxWireguardPlan {
    pub(crate) fn packet_bridge_name(&self) -> Option<&str> {
        self.interfaces[0]
            .scope
            .packet_bridge
            .as_ref()
            .map(|bridge| bridge.device_name.as_str())
    }

    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    pub(crate) fn transport_routes_to_bridge(&self, address: std::net::IpAddr) -> bool {
        let scope = &self.interfaces[0].scope;
        let Some(bridge) = &scope.packet_bridge else {
            return false;
        };
        if address.is_loopback() {
            return false;
        }
        scope
            .protected_routes
            .iter()
            .filter(|route| route.prefix.contains(address))
            .max_by_key(|route| route.prefix.prefix())
            .is_some_and(|route| {
                route.prefix.prefix() == 0 && route.device_name == bridge.device_name
            })
    }

    pub(crate) fn bind_packet_bridge(
        &self,
        configs: &mut [crate::config::ResolvedConfig],
    ) -> io::Result<()> {
        use crate::config::{ResolvedConfig, tun::TunStack};
        let scope = &self.interfaces[0].scope;
        let Some(bridge) = &scope.packet_bridge else {
            return Ok(());
        };
        let mut matched = configs.iter_mut().filter_map(|config| match config {
            ResolvedConfig::TunServer(tun)
                if tun.device_name.as_ref() == Some(&bridge.device_name) =>
            {
                Some(tun)
            }
            _ => None,
        });
        let tun = matched.next().ok_or_else(|| {
            invalid("Linux WireGuard packet bridge requires a matching raw IP TUN")
        })?;
        if matched.next().is_some()
            || tun.stack != TunStack::RawIp
            || tun.auto_route
            || tun.packet_information.unwrap_or(false)
            || tun.mtu != bridge.mtu
        {
            return Err(invalid(
                "Linux WireGuard packet bridge requires one matching raw-IP TUN without packet framing and with the declared MTU",
            ));
        }
        validate_packet_tun_sources(scope, &bridge.device_name, &tun.source_prefixes)?;
        tun.linux_packet_bridge = true;
        Ok(())
    }

    pub(crate) fn same_settings(&self, other: &Self) -> bool {
        self.interfaces.len() == other.interfaces.len()
            && self
                .interfaces
                .iter()
                .zip(&other.interfaces)
                .all(|(a, b)| a.same_settings(b))
    }
    pub(crate) fn check_flow(&self, device: &WireguardDeviceConfig) -> io::Result<()> {
        for interface in &self.interfaces {
            interface.check_flow(device)?;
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
    if source.interfaces.is_empty()
        || source.interfaces.len() > 16
        || source.local_routes.len() > MAX_PREFIXES
        || source.local_sources.len() > MAX_PREFIXES
        || matches!(source.protected_table, 0 | 253..=255)
    {
        return Err(invalid(
            "Linux WireGuard requires bounded interfaces and a private protected table",
        ));
    }
    source
        .interfaces
        .sort_by(|a, b| a.device_name.cmp(&b.device_name));
    let mut routes = Vec::new();
    for interface in &source.interfaces {
        for prefix in &interface.routes {
            routes.push(ProtectedRoute {
                prefix: canonical_network(*prefix)?,
                device_name: interface.device_name.clone(),
                gateway: None,
                output_only: false,
            });
        }
    }
    for local in source.local_routes {
        if !valid_link_name(&local.device_name)
            || source
                .interfaces
                .iter()
                .any(|i| i.device_name == local.device_name)
        {
            return Err(invalid("invalid Linux WireGuard local route device"));
        }
        validate_gateway(local.prefix, local.gateway)?;
        routes.push(ProtectedRoute {
            prefix: canonical_network(local.prefix)?,
            device_name: local.device_name,
            gateway: local.gateway,
            output_only: local.output_only,
        });
    }
    routes.sort_by_key(|r| r.prefix);
    if routes.windows(2).any(|p| p[0].prefix == p[1].prefix) {
        return Err(invalid(
            "ambiguous Linux WireGuard protected route ownership",
        ));
    }
    let mut interfaces = Vec::new();
    for interface in source.interfaces {
        interfaces.push(compile_interface(
            interface,
            source.protected_table,
            &routes,
        )?);
    }
    let (source_routes, local_source_devices) = compile_sources(source.local_sources, &interfaces)?;
    for interface in &mut interfaces {
        interface.scope.source_routes = source_routes.clone();
        interface.scope.local_source_devices = local_source_devices.clone();
        interface.scope.packet_bridge = source.packet_bridge.clone();
    }
    validate_generation(&interfaces, source.protected_table)?;
    validate_packet_bridge(&interfaces)?;
    Ok(LinuxWireguardPlan { interfaces })
}

fn validate_packet_bridge(interfaces: &[LinuxWireguardInterfacePlan]) -> io::Result<()> {
    let scope = &interfaces[0].scope;
    let Some(bridge) = &scope.packet_bridge else {
        return Ok(());
    };
    let name = &bridge.device_name;
    if !valid_link_name(name)
        || bridge.mtu < 576
        || interfaces
            .iter()
            .any(|i| i.scope.device_name == *name || i.scope.underlay_device == *name)
    {
        return Err(invalid(
            "invalid Linux WireGuard packet bridge interface or MTU",
        ));
    }
    let routes: Vec<_> = scope
        .protected_routes
        .iter()
        .filter(|route| route.device_name == *name)
        .collect();
    let sources: Vec<_> = scope
        .source_routes
        .iter()
        .filter(|route| route.device_name == *name)
        .map(|route| route.prefix)
        .collect();
    if routes.is_empty()
        || routes.len() != sources.len()
        || routes.iter().any(|route| {
            route.gateway.is_some()
                || route.output_only
                || !sources.contains(&route.prefix)
                || !bridge_route_has_source_scope(scope, name, route.prefix)
        })
    {
        return Err(invalid(
            "Linux WireGuard packet bridge requires matching on-link routes and source prefixes",
        ));
    }
    Ok(())
}

fn bridge_route_has_source_scope(scope: &Scope, bridge: &str, prefix: IpNetwork) -> bool {
    if prefix.prefix() == 0 {
        return scope
            .bridge_return_sites(bridge, prefix.is_ipv4())
            .next()
            .is_some();
    }
    !scope
        .source_routes
        .iter()
        .any(|source| source.device_name != bridge && overlaps(source.prefix, prefix))
}

fn validate_packet_tun_sources(
    scope: &Scope,
    bridge: &str,
    sources: &[IpNetwork],
) -> io::Result<()> {
    if sources.is_empty()
        || sources.iter().any(|prefix| {
            !scope.source_routes.iter().any(|authority| {
                authority.device_name != bridge
                    && contains(authority.prefix, *prefix)
                    && has_bridge_return_route(scope, authority, *prefix)
            })
        })
    {
        return Err(invalid(
            "packet bridge TUN source_prefixes require a native source authority and an unambiguous protected return route",
        ));
    }
    if scope.protected_routes.iter().any(|route| {
        route.device_name == bridge
            && route.prefix.prefix() == 0
            && !sources
                .iter()
                .any(|site| site.is_ipv4() == route.prefix.is_ipv4())
    }) {
        return Err(invalid(
            "each packet bridge default route requires native site sources in its address family",
        ));
    }
    Ok(())
}

fn has_bridge_return_route(scope: &Scope, authority: &SourceRoute, prefix: IpNetwork) -> bool {
    let Some(route) = scope
        .protected_routes
        .iter()
        .filter(|route| contains(route.prefix, prefix))
        .max_by_key(|route| route.prefix.prefix())
    else {
        return false;
    };
    !route.output_only
        && route.device_name == authority.device_name
        && !scope.protected_routes.iter().any(|more_specific| {
            contains(prefix, more_specific.prefix)
                && (more_specific.output_only || more_specific.device_name != route.device_name)
        })
}

fn validate_generation(interfaces: &[LinuxWireguardInterfacePlan], table: u32) -> io::Result<()> {
    let prefixes = interfaces[0].scope.source_routes.len()
        + interfaces[0].scope.protected_routes.len()
        + interfaces
            .iter()
            .map(|i| {
                i.scope.underlay_routes.len()
                    + i.peers.iter().map(|p| p.allowed_ips.len()).sum::<usize>()
            })
            .sum::<usize>();
    if prefixes > 1024 {
        return Err(invalid(
            "native WireGuard generation prefix budget exceeded",
        ));
    }
    let mut names = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut ports = BTreeSet::new();
    let mut tables = BTreeSet::from([table]);
    let mut marks = BTreeSet::new();
    for interface in interfaces {
        let s = &interface.scope;
        if !names.insert(&s.device_name)
            || !keys.insert(interface.public_key.0)
            || !ports.insert(s.listen_port)
            || !tables.insert(s.underlay_table)
            || !marks.insert(s.underlay_mark)
        {
            return Err(invalid(
                "duplicate Linux WireGuard interface, key, listen socket, table or mark",
            ));
        }
    }
    Ok(())
}

fn compile_sources(
    local: Vec<super::LinuxWireguardLocalSource>,
    interfaces: &[LinuxWireguardInterfacePlan],
) -> io::Result<(Vec<SourceRoute>, Vec<String>)> {
    let mut sources = Vec::new();
    let mut devices = BTreeSet::new();
    for interface in interfaces
        .iter()
        .filter(|i| i.scope.role == LinuxWireguardRole::Server)
    {
        for peer in &interface.peers {
            for prefix in &peer.allowed_ips {
                sources.push(SourceRoute {
                    prefix: *prefix,
                    device_name: interface.scope.device_name.clone(),
                });
            }
        }
    }
    for source in local {
        validate_local_source(&source, interfaces)?;
        devices.insert(source.device_name.clone());
        for prefix in source.prefixes {
            sources.push(SourceRoute {
                prefix: canonical_network(prefix)?,
                device_name: source.device_name.clone(),
            });
        }
    }
    sources.sort_by(|a, b| {
        a.prefix
            .cmp(&b.prefix)
            .then_with(|| a.device_name.cmp(&b.device_name))
    });
    if sources
        .windows(2)
        .any(|p| p[0].prefix == p[1].prefix && p[0].device_name != p[1].device_name)
    {
        return Err(invalid("ambiguous native ingress source-prefix ownership"));
    }
    sources.dedup();
    Ok((sources, devices.into_iter().collect()))
}
fn validate_local_source(
    source: &super::LinuxWireguardLocalSource,
    interfaces: &[LinuxWireguardInterfacePlan],
) -> io::Result<()> {
    if !valid_link_name(&source.device_name)
        || source.prefixes.is_empty()
        || source.prefixes.len() > MAX_PREFIXES
        || interfaces
            .iter()
            .any(|i| i.scope.device_name == source.device_name)
    {
        return Err(invalid("invalid native local source scope"));
    }
    for prefix in &source.prefixes {
        let prefix = canonical_network(*prefix)?;
        if !interfaces[0].scope.protected_routes.iter().any(|route| {
            !route.output_only
                && route.device_name == source.device_name
                && contains(route.prefix, prefix)
        }) {
            return Err(invalid(
                "native local source requires a corresponding egress route on its interface",
            ));
        }
    }
    Ok(())
}

fn compile_interface(
    mut source: LinuxWireguardInterfaceConfig,
    protected_table: u32,
    protected_routes: &[ProtectedRoute],
) -> io::Result<LinuxWireguardInterfacePlan> {
    validate_owner(&source)?;
    if source.peers.is_empty() || source.peers.len() > 64 {
        return Err(invalid(
            "Linux WireGuard requires a bounded nonempty peer set",
        ));
    }
    let mut peers = source
        .peers
        .iter()
        .map(|peer| compile_peer(&source, peer))
        .collect::<io::Result<Vec<_>>>()?;
    peers.sort_by_key(|p| p.public_key.0);
    validate_peers(&peers, &source.private_key)?;
    let allowed: Vec<_> = peers
        .iter()
        .flat_map(|p| p.allowed_ips.iter().copied())
        .collect();
    normalize_scope(&mut source, &allowed)?;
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
    #[cfg(feature = "amneziawg")]
    let amnezia = compile_amnezia(&source)?;
    let public_key =
        WireguardKey(PublicKey::from(&StaticSecret::from(source.private_key.0)).to_bytes());
    Ok(LinuxWireguardInterfacePlan {
        scope: Scope {
            device_name: source.device_name.clone(),
            device_alias: source.device_alias,
            backend: source.backend,
            protocol,
            initial_state: source.initial_state,
            listen_port: source.listen_port,
            mtu: source.mtu,
            addresses: source.addresses,
            routes: source.routes,
            underlay_device: source.underlay_device,
            underlay_routes: source.underlay_routes,
            protected_table,
            protected_routes: protected_routes.to_vec(),
            source_routes: Vec::new(),
            local_source_devices: Vec::new(),
            packet_bridge: None,
            role: source.role,
            forwarding: source.role == LinuxWireguardRole::Server
                || protected_routes
                    .iter()
                    .any(|r| r.device_name != source.device_name),
            underlay_mark: source.underlay_mark,
            underlay_table: source.underlay_table,
        },
        private_key: source.private_key,
        public_key,
        peers,
        #[cfg(feature = "amneziawg")]
        amnezia,
    })
}

fn compile_peer(
    source: &LinuxWireguardInterfaceConfig,
    peer: &crate::config::wireguard::WireguardPeer,
) -> io::Result<Peer> {
    let endpoint = peer
        .endpoint
        .as_deref()
        .map(|s| {
            s.parse::<SocketAddr>()
                .map_err(|_| invalid("invalid literal Linux WireGuard endpoint"))
        })
        .transpose()?;
    if endpoint.is_none() && source.role != LinuxWireguardRole::Server {
        return Err(invalid("native client requires an endpoint"));
    }
    if endpoint.is_some_and(|e| !valid_endpoint(e, &source.underlay_routes)) {
        return Err(invalid(
            "Linux WireGuard endpoint exceeds its underlay policy",
        ));
    }
    let allowed_ips = peer_prefixes(peer)?;
    if source.role == LinuxWireguardRole::Server && allowed_ips.iter().any(|p| p.prefix() == 0) {
        return Err(invalid(
            "native server site ownership cannot be a default prefix",
        ));
    }
    let keepalive = u32::from(peer.persistent_keepalive);
    #[cfg(feature = "amneziawg")]
    let keepalive = source
        .amnezia
        .as_ref()
        .map(|p| {
            p.native_awg_profile(source.mtu, peer.persistent_keepalive)
                .map(|p| p.keepalive)
        })
        .transpose()?
        .unwrap_or(keepalive);
    Ok(Peer {
        public_key: peer.public_key.clone(),
        preshared_key: peer.pre_shared_key.clone().filter(|k| k.0 != [0; 32]),
        endpoint,
        keepalive,
        allowed_ips,
    })
}

#[cfg(feature = "amneziawg")]
fn compile_amnezia(source: &LinuxWireguardInterfaceConfig) -> io::Result<Option<AmneziaProfile>> {
    source
        .amnezia
        .as_ref()
        .map(|profile| {
            Ok(AmneziaProfile {
                settings: profile.native_awg_profile(source.mtu, 0)?,
                protection: profile
                    .native_header_protection()
                    .copied()
                    .map(zeroize::Zeroizing::new),
            })
        })
        .transpose()
}

fn validate_owner(source: &LinuxWireguardInterfaceConfig) -> io::Result<()> {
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

fn peer_prefixes(peer: &crate::config::wireguard::WireguardPeer) -> io::Result<Vec<IpNetwork>> {
    if peer.allowed_ips.is_empty() || peer.allowed_ips.len() > MAX_PREFIXES {
        return Err(invalid(
            "Linux WireGuard requires a bounded nonempty peer prefix list",
        ));
    }
    let mut prefixes = peer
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

fn normalize_scope(
    source: &mut LinuxWireguardInterfaceConfig,
    allowed: &[IpNetwork],
) -> io::Result<()> {
    if source.routes.is_empty() || source.routes.len() > MAX_PREFIXES {
        return Err(invalid(
            "Linux WireGuard requires a bounded nonempty route list",
        ));
    }
    if source.underlay_routes.is_empty() || source.underlay_routes.len() > MAX_PREFIXES {
        return Err(invalid("native WireGuard requires bounded underlay routes"));
    }
    for route in &mut source.underlay_routes {
        route.prefix = canonical_network(route.prefix)?;
        validate_gateway(route.prefix, route.gateway)?;
    }
    source.underlay_routes.sort_by_key(|r| r.prefix);
    if source
        .underlay_routes
        .windows(2)
        .any(|r| r[0].prefix == r[1].prefix)
    {
        return Err(invalid("duplicate native underlay route"));
    }
    for route in &mut source.routes {
        *route = canonical_network(*route)?;
        if !allowed.iter().any(|prefix| contains(*prefix, *route)) {
            return Err(invalid(
                "Linux WireGuard route exceeds the peer scope or captures the underlay",
            ));
        }
    }
    if source
        .addresses
        .iter()
        .any(|address| address.ip().is_loopback() || !is_unicast_ip(address.ip()))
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
    if prefix.ip().to_canonical() != prefix.ip() {
        return Err(invalid(
            "Linux WireGuard requires non-wildcard canonical prefixes",
        ));
    }
    IpNetwork::new(prefix.network(), prefix.prefix())
        .map_err(|_| invalid("invalid Linux WireGuard network prefix"))
}

pub(super) fn overlaps(a: IpNetwork, b: IpNetwork) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}

fn contains(outer: IpNetwork, inner: IpNetwork) -> bool {
    outer.prefix() <= inner.prefix() && outer.contains(inner.network())
}

pub(crate) fn valid_endpoint(endpoint: SocketAddr, routes: &[LinuxWireguardUnderlayRoute]) -> bool {
    endpoint.port() != 0
        && endpoint.ip().to_canonical() == endpoint.ip()
        && is_unicast_ip(endpoint.ip())
        && !matches!(endpoint, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
        && routes.iter().any(|r| r.prefix.contains(endpoint.ip()))
}
fn validate_gateway(prefix: IpNetwork, gateway: Option<std::net::IpAddr>) -> io::Result<()> {
    if gateway.is_some_and(|g| {
        g.is_ipv4() != prefix.is_ipv4() || !is_unicast_ip(g) || g.to_canonical() != g
    }) {
        return Err(invalid("invalid native WireGuard route gateway"));
    }
    Ok(())
}
fn validate_peers(peers: &[Peer], key: &WireguardKey) -> io::Result<()> {
    let public = PublicKey::from(&StaticSecret::from(key.0)).to_bytes();
    let mut seen = Vec::new();
    let mut keys = BTreeSet::new();
    if peers.iter().map(|p| p.allowed_ips.len()).sum::<usize>() > 512 {
        return Err(invalid("native interface total prefix bound exceeded"));
    }
    for peer in peers {
        if peer.public_key.0 == [0; 32]
            || peer.public_key.0 == public
            || !keys.insert(peer.public_key.0)
        {
            return Err(invalid("invalid or duplicate native peer key"));
        }
        for prefix in &peer.allowed_ips {
            if seen.iter().any(|p| overlaps(*p, *prefix)) {
                return Err(invalid("native device peer source prefixes overlap"));
            }
            seen.push(*prefix);
        }
    }
    Ok(())
}

fn validate_plain_profile(source: &LinuxWireguardInterfaceConfig) -> io::Result<()> {
    let device = WireguardDeviceConfig {
        id: String::new(),
        traffic: Default::default(),
        backend: source.backend,
        private_key: source.private_key.clone(),
        addresses: source.addresses.iter().map(ToString::to_string).collect(),
        peers: source.peers.clone(),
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
