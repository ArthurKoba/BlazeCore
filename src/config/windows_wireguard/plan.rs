use std::{io, net::SocketAddr};

use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::address::is_unicast_ip;
use crate::config::{
    GlobalLimits,
    wireguard::{WireguardBackendPolicy, WireguardDeviceConfig, invalid},
};

use super::{WindowsWireguardConfig, WindowsWireguardInterfaceConfig, WindowsWireguardRole};

const MAX_NETWORKS: usize = 256;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowsWireguardInterfacePlan {
    pub(crate) role: WindowsWireguardRole,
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
    pub(crate) peers: Vec<WindowsWireguardPeerPlan>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowsWireguardPeerPlan {
    pub(crate) public_key: [u8; 32],
    pub(crate) endpoint: SocketAddr,
    pub(crate) allowed_ips: Vec<IpNetwork>,
    pub(crate) keepalive: u16,
}

impl WindowsWireguardInterfacePlan {
    pub(crate) fn check_flow(&self, device: &WireguardDeviceConfig) -> io::Result<()> {
        let public = PublicKey::from(&StaticSecret::from(device.private_key.0));
        if device
            .listen
            .is_some_and(|listen| listen.port() == self.listen_port)
            || (public.as_bytes() == &self.public_key
                && device.peers.iter().any(|peer| {
                    self.peers
                        .iter()
                        .any(|native| peer.public_key.0 == native.public_key)
                }))
        {
            return Err(invalid(
                "Windows WireGuardNT conflicts with a portable endpoint",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowsWireguardPlan {
    pub(crate) interfaces: Vec<WindowsWireguardInterfacePlan>,
    pub(crate) forwarding: Vec<super::WindowsWireguardForwardRule>,
}
impl WindowsWireguardPlan {
    pub(crate) fn check_flow(&self, device: &WireguardDeviceConfig) -> io::Result<()> {
        for interface in &self.interfaces {
            interface.check_flow(device)?;
        }
        Ok(())
    }
}
pub(crate) fn compile(
    mut config: WindowsWireguardConfig,
    limits: GlobalLimits,
) -> io::Result<WindowsWireguardPlan> {
    if config.interfaces.is_empty() || config.interfaces.len() > 16 {
        return Err(invalid(
            "WireGuardNT requires a bounded nonempty interface collection",
        ));
    }
    config
        .interfaces
        .sort_by(|a, b| a.adapter_guid.cmp(&b.adapter_guid));
    let mut interfaces: Vec<WindowsWireguardInterfacePlan> = Vec::new();
    for interface in config.interfaces {
        let plan = compile_interface(interface, limits)?;
        if interfaces.iter().any(|i| {
            i.adapter_guid == plan.adapter_guid
                || i.adapter_name == plan.adapter_name
                || i.listen_port == plan.listen_port
                || i.public_key == plan.public_key
        }) {
            return Err(invalid(
                "duplicate WireGuardNT adapter, key or listen socket",
            ));
        }
        if interfaces
            .iter()
            .any(|i| i.routes.iter().any(|r| plan.routes.contains(r)))
        {
            return Err(invalid("ambiguous WireGuardNT protected route ownership"));
        }
        interfaces.push(plan);
    }
    interfaces.sort_by_key(|i| i.adapter_guid);
    canonical_forwarding(&mut config.forwarding)?;
    validate_forwarding(&config.forwarding, &interfaces)?;
    Ok(WindowsWireguardPlan {
        interfaces,
        forwarding: config.forwarding,
    })
}
fn compile_interface(
    mut config: WindowsWireguardInterfaceConfig,
    limits: GlobalLimits,
) -> io::Result<WindowsWireguardInterfacePlan> {
    check_preset(&config, limits)?;
    let adapter_guid = guid(&config.adapter_guid)?;
    let underlay_guid = guid(&config.underlay_guid)?;
    if adapter_guid == underlay_guid {
        return Err(invalid(
            "Windows WireGuardNT requires a distinct underlay interface",
        ));
    }
    validate_scope(&mut config)?;
    let peers = config
        .peers
        .iter()
        .map(|peer| {
            Ok(WindowsWireguardPeerPlan {
                public_key: peer.public_key.0,
                endpoint: literal_endpoint(peer.endpoint.as_deref(), config.underlay_prefix)?,
                allowed_ips: peer.allowed_ips.clone(),
                keepalive: peer.persistent_keepalive,
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    Ok(WindowsWireguardInterfacePlan {
        role: config.role,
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
        peers,
    })
}

fn check_preset(config: &WindowsWireguardInterfaceConfig, limits: GlobalLimits) -> io::Result<()> {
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
        || config.peers.is_empty()
        || config.peers.len() > 64
        || config
            .peers
            .iter()
            .any(|p| p.public_key.0 == [0; 32] || p.public_key.0 == config.public_key.0)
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

fn literal_endpoint(endpoint: Option<&str>, _underlay: IpNetwork) -> io::Result<SocketAddr> {
    endpoint.and_then(|s| s.parse::<SocketAddr>().ok()).filter(|endpoint| endpoint.port() != 0 && endpoint.ip().to_canonical() == endpoint.ip() && !endpoint.ip().is_loopback() && is_unicast_ip(endpoint.ip())  && !matches!(endpoint,SocketAddr::V6(v6) if v6.scope_id()!=0 || v6.flowinfo()!=0))
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported,"WireGuardNT requires fixed literal endpoints with verified underlay host routes; learned endpoint binding is unavailable"))
}

fn validate_scope(config: &mut WindowsWireguardInterfaceConfig) -> io::Result<()> {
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
    let mut keys = std::collections::BTreeSet::new();
    let mut prefixes = Vec::new();
    for peer in &mut config.peers {
        canonicalize(&mut peer.allowed_ips, config.underlay_prefix)?;
        if !keys.insert(peer.public_key.0) || peer.allowed_ips.iter().any(|p| prefixes.contains(p))
        {
            return Err(invalid(
                "WireGuardNT peer source ownership overlaps or key is repeated",
            ));
        }
        prefixes.extend_from_slice(&peer.allowed_ips);
    }
    config.peers.sort_by_key(|p| p.public_key.0);
    canonicalize(&mut config.routes, config.underlay_prefix)?;
    if config.routes.iter().any(|route| {
        !prefixes
            .iter()
            .any(|p| p.prefix() <= route.prefix() && p.contains(route.network()))
            || !config
                .addresses
                .iter()
                .any(|a| a.is_ipv4() == route.is_ipv4())
    }) {
        return Err(invalid("WireGuardNT routes exceed peer scope"));
    }
    config.addresses.sort_unstable();
    Ok(())
}

fn canonicalize(networks: &mut [IpNetwork], _underlay: IpNetwork) -> io::Result<()> {
    if networks.is_empty()
        || networks.len() > MAX_NETWORKS
        || networks.iter().any(|prefix| !canonical(*prefix))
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
    prefix.ip() == prefix.network() && prefix.ip().to_canonical() == prefix.ip()
}

fn overlaps(a: IpNetwork, b: IpNetwork) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}

fn canonical_forwarding(rules: &mut [super::WindowsWireguardForwardRule]) -> io::Result<()> {
    for rule in rules.iter_mut() {
        rule.ingress_guid = guid(&rule.ingress_guid)?.to_string();
        rule.egress_guid = guid(&rule.egress_guid)?.to_string();
    }
    rules.sort_by(|a, b| {
        (&a.ingress_guid, a.source, &a.egress_guid, a.destination).cmp(&(
            &b.ingress_guid,
            b.source,
            &b.egress_guid,
            b.destination,
        ))
    });
    Ok(())
}
fn validate_forwarding(
    rules: &[super::WindowsWireguardForwardRule],
    interfaces: &[WindowsWireguardInterfacePlan],
) -> io::Result<()> {
    if rules.len() > 256 {
        return Err(invalid("too many WireGuardNT forwarding rules"));
    }
    for (index, rule) in rules.iter().enumerate() {
        let ingress = guid(&rule.ingress_guid)?;
        let egress = guid(&rule.egress_guid)?;
        if !canonical(rule.source)
            || !canonical(rule.destination)
            || rule.source.is_ipv4() != rule.destination.is_ipv4()
            || rules[..index].contains(rule)
        {
            return Err(invalid("invalid or duplicate WireGuardNT forwarding rule"));
        }
        if rules[..index]
            .iter()
            .any(|r| r.destination == rule.destination && r.egress_guid != rule.egress_guid)
        {
            return Err(invalid("ambiguous site destination ownership"));
        }
        if !interfaces.iter().any(|i| {
            i.role == WindowsWireguardRole::Server
                && (i.adapter_guid == ingress || i.adapter_guid == egress)
        }) {
            return Err(invalid(
                "forwarding rule needs a server WireGuardNT interface",
            ));
        }
        check_forward_ingress(rule, ingress, interfaces)?;
        check_forward_egress(rule, egress, interfaces)?;
    }
    Ok(())
}
fn check_forward_ingress(
    rule: &super::WindowsWireguardForwardRule,
    ingress: Uuid,
    interfaces: &[WindowsWireguardInterfacePlan],
) -> io::Result<()> {
    if let Some(i) = interfaces.iter().find(|i| i.adapter_guid == ingress)
        && !i
            .peers
            .iter()
            .flat_map(|p| &p.allowed_ips)
            .any(|p| p.prefix() <= rule.source.prefix() && p.contains(rule.source.network()))
    {
        return Err(invalid(
            "forwarding source is outside the tunnel peer scope",
        ));
    }
    Ok(())
}
fn check_forward_egress(
    rule: &super::WindowsWireguardForwardRule,
    egress: Uuid,
    interfaces: &[WindowsWireguardInterfacePlan],
) -> io::Result<()> {
    if interfaces
        .iter()
        .any(|i| i.adapter_guid != egress && i.routes.contains(&rule.destination))
    {
        return Err(invalid(
            "forwarding rule conflicts with authoritative destination ownership",
        ));
    }
    if let Some(i) = interfaces.iter().find(|i| i.adapter_guid == egress) {
        if !i.routes.iter().any(|p| {
            p.prefix() <= rule.destination.prefix() && p.contains(rule.destination.network())
        }) {
            return Err(invalid(
                "forwarding destination is outside the tunnel route scope",
            ));
        }
    } else if rule.destination.prefix() == 0 {
        return Err(invalid(
            "a physical forwarding egress cannot own a default route",
        ));
    }
    Ok(())
}

impl WindowsWireguardPlan {
    pub(crate) fn validate_ipc(self) -> io::Result<Self> {
        use super::{
            WindowsWireguardConfig, WindowsWireguardInterfaceConfig, WindowsWireguardPeer,
        };
        use crate::config::wireguard::WireguardKey;
        let config = WindowsWireguardConfig {
            interfaces: self
                .interfaces
                .iter()
                .map(|i| WindowsWireguardInterfaceConfig {
                    role: i.role,
                    backend: i.backend,
                    adapter_name: i.adapter_name.clone(),
                    adapter_guid: i.adapter_guid.to_string(),
                    underlay_guid: i.underlay_guid.to_string(),
                    underlay_prefix: i.underlay_prefix,
                    mtu: i.mtu,
                    addresses: i.addresses.clone(),
                    routes: i.routes.clone(),
                    listen_port: i.listen_port,
                    public_key: WireguardKey(i.public_key),
                    peers: i
                        .peers
                        .iter()
                        .map(|p| WindowsWireguardPeer {
                            public_key: WireguardKey(p.public_key),
                            endpoint: Some(p.endpoint.to_string()),
                            allowed_ips: p.allowed_ips.clone(),
                            persistent_keepalive: p.keepalive,
                        })
                        .collect(),
                })
                .collect(),
            forwarding: self.forwarding.clone(),
        };
        let canonical = compile(config, GlobalLimits::default())?;
        if canonical != self {
            return Err(invalid("noncanonical WireGuardNT IPC plan"));
        }
        Ok(canonical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::windows_wireguard::{WindowsWireguardForwardRule, WindowsWireguardPeer};
    use crate::config::wireguard::WireguardKey;
    fn config() -> WindowsWireguardConfig {
        WindowsWireguardConfig {
            interfaces: vec![WindowsWireguardInterfaceConfig {
                role: WindowsWireguardRole::Server,
                backend: WireguardBackendPolicy::RequireNative,
                adapter_name: "NativeTest".into(),
                adapter_guid: "acb2a1ff-5091-4973-9794-573598b3721e".into(),
                underlay_guid: "bcb2a1ff-5091-4973-9794-573598b3721e".into(),
                underlay_prefix: "192.0.2.0/24".parse().unwrap(),
                mtu: 1280,
                addresses: vec!["10.255.0.1/32".parse().unwrap()],
                routes: vec!["0.0.0.0/0".parse().unwrap()],
                listen_port: 51820,
                public_key: WireguardKey([1; 32]),
                peers: vec![WindowsWireguardPeer {
                    public_key: WireguardKey([2; 32]),
                    endpoint: Some("203.0.113.1:51820".into()),
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    persistent_keepalive: 25,
                }],
            }],
            forwarding: vec![],
        }
    }
    #[test]
    fn default_upstream_and_specific_city_source_are_valid_lpm() {
        let mut c = config();
        c.interfaces[0].peers.push(WindowsWireguardPeer {
            public_key: WireguardKey([3; 32]),
            endpoint: Some("203.0.113.2:51820".into()),
            allowed_ips: vec!["10.2.0.0/16".parse().unwrap()],
            persistent_keepalive: 25,
        });
        c.interfaces[0].routes.push("10.2.0.0/16".parse().unwrap());
        let plan = compile(c, GlobalLimits::default()).unwrap();
        assert!(plan.clone().validate_ipc().is_ok());
    }
    #[test]
    fn duplicate_peer_prefix_and_missing_endpoint_fail_before_os_mutation() {
        let mut c = config();
        let mut peer = c.interfaces[0].peers[0].clone();
        peer.public_key = WireguardKey([3; 32]);
        c.interfaces[0].peers.push(peer);
        assert!(compile(c, GlobalLimits::default()).is_err());
        let mut c = config();
        c.interfaces[0].peers[0].endpoint = None;
        assert_eq!(
            compile(c, GlobalLimits::default()).err().unwrap().kind(),
            io::ErrorKind::Unsupported
        );
    }
    #[test]
    fn physical_default_forwarding_egress_and_uncompiled_ipc_are_rejected() {
        let mut c = config();
        c.forwarding.push(WindowsWireguardForwardRule {
            ingress_guid: c.interfaces[0].adapter_guid.clone(),
            source: "10.2.0.0/16".parse().unwrap(),
            egress_guid: c.interfaces[0].underlay_guid.clone(),
            destination: "0.0.0.0/0".parse().unwrap(),
        });
        assert!(compile(c, GlobalLimits::default()).is_err());
        let mut plan = compile(config(), GlobalLimits::default()).unwrap();
        plan.interfaces[0].listen_port = 0;
        assert!(plan.validate_ipc().is_err());
    }
}
