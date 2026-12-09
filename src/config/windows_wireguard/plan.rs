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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) packet_bridge: Option<super::WindowsWireguardPacketBridge>,
}
impl WindowsWireguardPlan {
    pub(crate) fn bind_packet_bridge(
        &self,
        configs: &mut [crate::config::ResolvedConfig],
    ) -> io::Result<()> {
        use crate::config::{ResolvedConfig, tun::TunStack};

        let Some(bridge) = &self.packet_bridge else {
            return Ok(());
        };
        let mut matches = configs.iter_mut().filter_map(|config| match config {
            ResolvedConfig::TunServer(tun)
                if tun.device_name.as_ref() == Some(&bridge.device_name) =>
            {
                Some(tun)
            }
            _ => None,
        });
        let tun = matches
            .next()
            .ok_or_else(|| invalid("WireGuardNT packet bridge requires a matching raw IP TUN"))?;
        if matches.next().is_some()
            || tun.stack != TunStack::RawIp
            || tun.auto_route
            || tun.mtu != bridge.mtu
        {
            return Err(invalid(
                "WireGuardNT packet bridge requires one unmanaged raw IP TUN at the declared MTU",
            ));
        }
        validate_bridge_sources(&self.forwarding, &bridge.adapter_guid, &tun.source_prefixes)?;
        tun.windows_packet_bridge = Some(guid(&bridge.adapter_guid)?);
        Ok(())
    }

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
    if let Some(bridge) = &mut config.packet_bridge {
        validate_packet_bridge(bridge, &config.forwarding, &interfaces)?;
    }
    let bridge = config
        .packet_bridge
        .as_ref()
        .map(|bridge| bridge.adapter_guid.as_str());
    validate_forwarding(&config.forwarding, &interfaces, bridge)?;
    Ok(WindowsWireguardPlan {
        interfaces,
        forwarding: config.forwarding,
        packet_bridge: config.packet_bridge,
    })
}

fn validate_packet_bridge(
    bridge: &mut super::WindowsWireguardPacketBridge,
    rules: &[super::WindowsWireguardForwardRule],
    interfaces: &[WindowsWireguardInterfacePlan],
) -> io::Result<()> {
    let adapter = guid(&bridge.adapter_guid)?;
    if bridge.device_name.trim().is_empty()
        || bridge.device_name.contains('\0')
        || bridge.device_name.encode_utf16().count() >= 256
        || bridge.mtu < 1280
        || interfaces.iter().any(|i| {
            adapter == i.adapter_guid
                || adapter == i.underlay_guid
                || bridge.device_name.eq_ignore_ascii_case(&i.adapter_name)
        })
    {
        return Err(invalid(
            "invalid WireGuardNT packet bridge Wintun adapter or MTU",
        ));
    }
    bridge.adapter_guid = adapter.to_string();
    if !rules.iter().any(|r| r.ingress_guid == bridge.adapter_guid)
        || !rules.iter().any(|r| r.egress_guid == bridge.adapter_guid)
    {
        return Err(invalid(
            "WireGuardNT packet bridge needs forwarding scopes in both directions",
        ));
    }
    validate_bridge_defaults(&bridge.adapter_guid, rules)
}

fn validate_bridge_defaults(
    bridge: &str,
    rules: &[super::WindowsWireguardForwardRule],
) -> io::Result<()> {
    if rules.iter().any(|rule| {
        rule.ingress_guid == bridge && rule.source.prefix() == 0 && rule.destination.prefix() == 0
    }) {
        return Err(invalid(
            "Wintun default replies require a bounded native destination",
        ));
    }
    for outgoing in rules
        .iter()
        .filter(|rule| rule.egress_guid == bridge && rule.destination.prefix() == 0)
    {
        if outgoing.source.prefix() == 0
            || !rules.iter().any(|reply| {
                reply.ingress_guid == bridge
                    && reply.egress_guid == outgoing.ingress_guid
                    && reply.source == outgoing.destination
                    && contains(reply.destination, outgoing.source)
            })
        {
            return Err(invalid(
                "a Wintun default route requires a bounded native site and a reverse forwarding rule",
            ));
        }
    }
    Ok(())
}

fn validate_bridge_sources(
    rules: &[super::WindowsWireguardForwardRule],
    bridge: &str,
    sources: &[IpNetwork],
) -> io::Result<()> {
    if sources.is_empty()
        || sources.iter().any(|source| {
            !rules
                .iter()
                .any(|rule| rule.egress_guid == bridge && contains(rule.source, *source))
                || !rules
                    .iter()
                    .any(|rule| rule.ingress_guid == bridge && contains(rule.destination, *source))
        })
    {
        return Err(invalid(
            "WireGuardNT packet bridge TUN source_prefixes need forwarding authority and a return route",
        ));
    }
    if rules.iter().any(|rule| {
        rule.egress_guid == bridge
            && rule.destination.prefix() == 0
            && !sources.iter().any(|source| contains(rule.source, *source))
    }) {
        return Err(invalid(
            "each Wintun default route requires corresponding TUN source_prefixes",
        ));
    }
    Ok(())
}

fn contains(outer: IpNetwork, inner: IpNetwork) -> bool {
    outer.prefix() <= inner.prefix() && outer.contains(inner.network())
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
    bridge: Option<&str>,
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
        check_forward_egress(rule, egress, interfaces, bridge)?;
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
    bridge: Option<&str>,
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
    } else if rule.destination.prefix() == 0 && bridge != Some(rule.egress_guid.as_str()) {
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
            packet_bridge: self.packet_bridge.clone(),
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
            packet_bridge: None,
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
    fn packet_bridge_requires_routes_both_ways_and_round_trips_ipc() {
        let mut config = config();
        let native = config.interfaces[0].adapter_guid.clone();
        let wintun = "ccb2a1ff-5091-4973-9794-573598b3721e".to_owned();
        config.packet_bridge = Some(super::super::WindowsWireguardPacketBridge {
            device_name: "Blaze Packet".into(),
            adapter_guid: wintun.clone(),
            mtu: 1408,
        });
        let source = "10.1.0.0/24".parse().unwrap();
        let destination = "10.2.0.0/24".parse().unwrap();
        config.forwarding.push(WindowsWireguardForwardRule {
            ingress_guid: native.clone(),
            source,
            egress_guid: wintun.clone(),
            destination,
        });
        assert!(compile(config.clone(), GlobalLimits::default()).is_err());
        config.forwarding.push(WindowsWireguardForwardRule {
            ingress_guid: wintun,
            source: destination,
            egress_guid: native,
            destination: source,
        });
        let plan = compile(config, GlobalLimits::default())
            .unwrap()
            .validate_ipc()
            .unwrap();
        let bridge = plan.packet_bridge.unwrap();
        validate_bridge_sources(&plan.forwarding, &bridge.adapter_guid, &[source]).unwrap();
        assert!(
            validate_bridge_sources(&plan.forwarding, &bridge.adapter_guid, &[destination])
                .is_err()
        );
    }

    #[test]
    fn packet_bridge_default_requires_a_scoped_reverse_route() {
        let mut preset = config();
        let native = preset.interfaces[0].adapter_guid.clone();
        let wintun = "ccb2a1ff-5091-4973-9794-573598b3721e".to_owned();
        let site = "10.1.0.0/24".parse().unwrap();
        let any = "0.0.0.0/0".parse().unwrap();
        preset.interfaces[0].routes = vec![site];
        preset.interfaces[0].peers[0].allowed_ips = vec![site];
        preset.packet_bridge = Some(super::super::WindowsWireguardPacketBridge {
            device_name: "Blaze Packet".into(),
            adapter_guid: wintun.clone(),
            mtu: 1408,
        });
        preset.forwarding = vec![
            WindowsWireguardForwardRule {
                ingress_guid: native.clone(),
                source: site,
                egress_guid: wintun.clone(),
                destination: any,
            },
            WindowsWireguardForwardRule {
                ingress_guid: wintun.clone(),
                source: any,
                egress_guid: native,
                destination: site,
            },
        ];
        let plan = compile(preset.clone(), GlobalLimits::default()).unwrap();
        validate_bridge_sources(&plan.forwarding, &wintun, &[site]).unwrap();
        let mut no_reply = preset.clone();
        no_reply.forwarding[1].source = "198.51.100.0/24".parse().unwrap();
        assert!(compile(no_reply, GlobalLimits::default()).is_err());
        preset.packet_bridge = None;
        assert!(compile(preset, GlobalLimits::default()).is_err());
    }

    #[cfg(feature = "wireguard")]
    #[tokio::test]
    async fn windows_packet_bridge_compiles_with_operator_owned_wintun_settings() {
        let mut native = config();
        let native_guid = native.interfaces[0].adapter_guid.clone();
        let bridge_guid = "ccb2a1ff-5091-4973-9794-573598b3721e";
        native.packet_bridge = Some(super::super::WindowsWireguardPacketBridge {
            device_name: "Blaze Packet".into(),
            adapter_guid: bridge_guid.into(),
            mtu: 1408,
        });
        let source = "10.1.0.0/24".parse().unwrap();
        let destination = "10.2.0.0/24".parse().unwrap();
        native.forwarding = vec![
            WindowsWireguardForwardRule {
                ingress_guid: native_guid.clone(),
                source,
                egress_guid: bridge_guid.into(),
                destination,
            },
            WindowsWireguardForwardRule {
                ingress_guid: bridge_guid.into(),
                source: destination,
                egress_guid: native_guid,
                destination: source,
            },
        ];
        let settings = serde_json::json!({ "global_settings": { "windows_wireguard": native } });
        let tun = serde_json::json!({
            "stack": "raw_ip",
            "device_name": "Blaze Packet",
            "mtu": 1408,
            "source_prefixes": ["10.1.0.0/24"],
            "rules": [{
                "masks": ["10.2.0.0/24"],
                "action": "allow",
                "client_chain": {
                    "address": "127.0.0.1:51821",
                    "protocol": {
                        "type": "wireguard",
                        "traffic": "raw_ip",
                        "backend": "require_userspace",
                        "private_key": WireguardKey([3; 32]),
                        "public_key": WireguardKey([4; 32]),
                        "addresses": ["10.3.0.1/32"],
                        "allowed_ips": ["10.2.0.0/24"],
                    },
                },
            }],
        });
        let mut input = serde_json::json!([settings, tun]);
        let configs = crate::config::load_config_str(&input.to_string()).unwrap();
        let compiled = crate::config::compile_configs(configs).await.unwrap();
        let [crate::config::ResolvedConfig::TunServer(tun)] = compiled.configs.as_slice() else {
            panic!("expected the borrowed TUN");
        };
        assert_eq!(tun.windows_packet_bridge, Some(guid(bridge_guid).unwrap()));
        assert!(tun.packet_port.is_some());

        input[1]["address"] = serde_json::json!("10.3.0.2");
        let configs = crate::config::load_config_str(&input.to_string()).unwrap();
        let error = crate::config::compile_configs(configs).await.err().unwrap();
        assert_eq!(
            error.to_string(),
            "a borrowed Wintun bridge uses the operator's interface settings",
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
