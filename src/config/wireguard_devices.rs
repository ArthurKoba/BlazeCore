use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddrV6;

use ipnetwork::IpNetwork;
use x25519_dalek::{PublicKey, StaticSecret};

use super::resolved_visit::visit_client;
use super::types::wireguard::{WireguardDeviceConfig, invalid};
use super::{
    ResolvedClientConfig, ResolvedClientHop, ResolvedClientProxyConfig, ResolvedConfig,
    ResolvedServerProxyConfig, ResolvedWireguardClientConfig, ValidatedConfigs,
};
use crate::address::{Address, NetLocation};
use crate::option_util::NoneOrOne;

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct ClientIdentity {
    endpoint: NetLocation,
    local_key: [u8; 32],
    remote_key: [u8; 32],
}

impl ClientIdentity {
    pub(super) fn new(endpoint: &NetLocation, config: &ResolvedWireguardClientConfig) -> Self {
        Self {
            endpoint: endpoint.clone(),
            local_key: PublicKey::from(&StaticSecret::from(config.private_key.0)).to_bytes(),
            remote_key: config.public_key.0,
        }
    }
}

#[derive(Default)]
struct ClientRegistry {
    identities: HashMap<ClientIdentity, usize>,
    devices: Vec<WireguardDeviceConfig>,
    settings: Vec<serde_yaml::Value>,
}

impl ClientRegistry {
    fn register(&mut self, client: &mut ResolvedClientConfig) -> io::Result<()> {
        normalize_client(client)?;
        if !client.protocol.is_wireguard() {
            return Ok(());
        }
        // Compares effective carrier socket defaults without rewriting ordinary clients.
        let mut settings = client.clone();
        // The leaf's placement chooses this device; only its carriers affect device identity.
        settings.control = None;
        let mut selection_paths = Vec::new();
        visit_client(&mut settings, &mut |carrier| {
            if let ResolvedClientProxyConfig::Wireguard(config) = &mut carrier.protocol
                && let Some(chain) = &mut config.peer_client_chain
            {
                normalize_round_robin_names(chain);
            }
            selection_paths.push(
                carrier
                    .control
                    .as_ref()
                    .map(crate::control::catalog::MemberOrigin::policy_path)
                    .unwrap_or_default(),
            );
            if carrier.bind_interface.is_unspecified() {
                carrier.bind_interface = NoneOrOne::None;
            }
            if carrier
                .tcp_settings
                .as_ref()
                .is_some_and(|tcp| tcp.no_delay)
            {
                carrier.tcp_settings = None;
            }
            Ok(())
        })?;
        // Serialization excludes generation-local IDs and prepared connectors.
        let settings = serde_yaml::to_value((settings, selection_paths))
            .map_err(|_| invalid("cannot compare WireGuard client settings"))?;
        let ResolvedClientProxyConfig::Wireguard(config) = &mut client.protocol else {
            unreachable!("checked WireGuard protocol")
        };
        let identity = ClientIdentity::new(&client.address, config);
        if let Some(&index) = self.identities.get(&identity) {
            if config.backend != self.devices[index].backend {
                return Err(invalid(
                    "conflicting WireGuard client backend policies for a shared endpoint",
                ));
            }
            if settings != self.settings[index] {
                return Err(invalid(format!(
                    "conflicting WireGuard client settings for {}; the same endpoint and key pair must use identical settings",
                    client.address,
                )));
            }
            config.endpoint_id = self.devices[index].id.clone();
            return Ok(());
        }

        let mut device =
            config.device(&client.address, client.bind_interface.clone().into_option());
        validate_carrier_mtu(&device)?;
        let index = self.devices.len();
        config.endpoint_id = format!("client-{index}");
        device.id = config.endpoint_id.clone();
        self.identities.insert(identity, index);
        self.devices.push(device);
        self.settings.push(settings);
        Ok(())
    }
}

fn normalize_round_robin_names(chain: &mut super::ResolvedClientChain) {
    for hop in chain.hops.iter_mut() {
        if let ResolvedClientHop::Choice(choice) = hop {
            if choice.group_type == super::GroupType::RoundRobin {
                choice.name.clear();
                choice.labels = (0..choice.members.len())
                    .map(|index| index.to_string())
                    .collect();
            }
            for member in &mut choice.members {
                normalize_round_robin_names(member);
            }
        }
    }
}

pub(super) fn normalize_client(client: &mut ResolvedClientConfig) -> io::Result<()> {
    let ResolvedClientProxyConfig::Wireguard(config) = &mut client.protocol else {
        return Ok(());
    };
    if client.bind_interface.is_unspecified() {
        client.bind_interface = NoneOrOne::None;
    }
    if let Address::Hostname(host) = client.address.address()
        && host.starts_with('[')
    {
        let endpoint: SocketAddrV6 = client
            .address
            .to_string()
            .parse()
            .map_err(|_| invalid("invalid scoped WireGuard peer endpoint"))?;
        client.address = NetLocation::from_str(&endpoint.to_string(), None)?;
    }
    let address = match client.address.address() {
        Address::Hostname(host) if !host.starts_with('[') => {
            crate::address::parse_address(&host.to_ascii_lowercase())?
        }
        Address::Ipv6(ip) if ip.to_ipv4_mapped().is_some() => {
            Address::Ipv4(ip.to_ipv4_mapped().unwrap())
        }
        address => address.clone(),
    };
    client.address = NetLocation::new(address, client.address.port());
    // X25519 ignores these scalar bits, so equivalent encodings share one identity.
    config.private_key.0[0] &= 248;
    config.private_key.0[31] &= 127;
    config.private_key.0[31] |= 64;
    if config
        .pre_shared_key
        .as_ref()
        .is_some_and(|key| key.0 == [0; 32])
    {
        config.pre_shared_key = None;
    }
    normalize_cidrs(&mut config.addresses, false)?;
    normalize_cidrs(&mut config.allowed_ips, true)?;
    config.resource_limits = super::types::wireguard::device_limits(&config.resource_limits);
    config.peer_client_chain = config.peer_client_chain.take().map(normalize_fixed_chain);
    Ok(())
}

fn normalize_fixed_chain(chain: super::ResolvedClientChain) -> super::ResolvedClientChain {
    let mut hops = Vec::new();
    for hop in chain.hops.into_vec() {
        match hop {
            ResolvedClientHop::Choice(mut choice) => {
                choice.members = choice
                    .members
                    .into_iter()
                    .map(normalize_fixed_chain)
                    .collect();
                // A fixed alias carries no scheduling policy; leaf origins retain selectors.
                if choice.group_type == super::GroupType::RoundRobin && choice.members.len() == 1 {
                    hops.extend(choice.members.remove(0).hops.into_vec());
                } else {
                    hops.push(ResolvedClientHop::Choice(choice));
                }
            }
            hop => hops.push(hop),
        }
    }
    super::ResolvedClientChain {
        hops: crate::option_util::OneOrSome::Some(hops),
    }
}

fn normalize_cidrs(prefixes: &mut Vec<String>, routes: bool) -> io::Result<()> {
    for prefix in prefixes.iter_mut() {
        let network: IpNetwork = prefix
            .parse()
            .map_err(|_| invalid("invalid WireGuard CIDR"))?;
        *prefix = if routes {
            IpNetwork::new(network.network(), network.prefix())
                .map_err(io::Error::other)?
                .to_string()
        } else {
            IpNetwork::from(network.ip()).to_string()
        };
    }
    prefixes.sort();
    prefixes.dedup();
    Ok(())
}

fn validate_carrier_mtu(device: &WireguardDeviceConfig) -> io::Result<()> {
    let Some(chain) = &device.peer_client_chain else {
        return Ok(());
    };
    let Some(profile) = &device.amnezia else {
        return validate_carrier_chain_mtu(chain, device.mtu);
    };
    let Some(carrier_mtu) = terminal_wireguard_carrier_mtu(chain) else {
        return Ok(());
    };
    let required = profile.required_datagram_size(device.mtu)? + awg_udp_overhead(device);
    validate_carrier_budget(carrier_mtu, required, "AmneziaWG")
}

fn awg_udp_overhead(device: &WireguardDeviceConfig) -> usize {
    let ipv4_only = device.peers.iter().all(|peer| {
        peer.endpoint
            .as_deref()
            .and_then(|endpoint| NetLocation::from_str(endpoint, None).ok())
            .and_then(|endpoint| endpoint.to_socket_addr_nonblocking())
            .is_some_and(|endpoint| endpoint.ip().to_canonical().is_ipv4())
    });
    // Hostnames and mixed families reserve room for the IPv6 header.
    if ipv4_only { 28 } else { 48 }
}

fn validate_carrier_chain_mtu(chain: &super::ResolvedClientChain, mtu: u16) -> io::Result<()> {
    let Some(carrier_mtu) = terminal_wireguard_carrier_mtu(chain) else {
        return Ok(());
    };
    // Retain the plain WireGuard bound for IPv6 UDP with alignment padding.
    validate_carrier_budget(
        carrier_mtu,
        usize::from(mtu.next_multiple_of(16)) + 80,
        "WireGuard",
    )
}

fn terminal_wireguard_carrier_mtu(chain: &super::ResolvedClientChain) -> Option<u16> {
    let mut hops = chain.hops.iter();
    match (hops.next(), hops.next()) {
        (Some(ResolvedClientHop::Choice(choice)), None) => choice
            .members
            .iter()
            .filter_map(terminal_wireguard_carrier_mtu)
            .min(),
        (Some(ResolvedClientHop::Single(client)), None) => match &client.protocol {
            ResolvedClientProxyConfig::Wireguard(carrier) => Some(carrier.mtu),
            _ => None,
        },
        // With a subsequent hop, the initial WG connector does not send the
        // requested datagram directly to the peer endpoint.
        _ => None,
    }
}

fn validate_carrier_budget(carrier_mtu: u16, required: usize, backend: &str) -> io::Result<()> {
    if usize::from(carrier_mtu) < required {
        return Err(invalid(format!(
            "{backend} peer_client_chain requires carrier MTU >= {required}"
        )));
    }
    Ok(())
}

pub(super) fn collect_devices(
    validated: &mut ValidatedConfigs,
    groups: &mut super::compiler::Groups,
    catalog: &mut Option<crate::control::catalog::CatalogDraft>,
) -> io::Result<()> {
    let mut clients = ClientRegistry::default();
    // Unused groups are validated for conflicts but do not start devices.
    groups.visit_named_clients(&mut |client| {
        super::resolved_visit::visit_client(client, &mut |client| clients.register(client))
    })?;
    validated.visit_clients(&mut |client| clients.register(client))?;
    if !validated.control.listeners.is_empty() {
        super::validate::refresh_catalog_clients(validated, groups, catalog)?;
    }
    let referenced_dns: HashSet<_> = validated
        .configs
        .iter()
        .filter_map(|config| match config {
            ResolvedConfig::Server(server) => server.dns.as_ref(),
            ResolvedConfig::TunServer(tun) => tun.dns.as_ref(),
        })
        .filter_map(|dns| dns.resolved_group())
        .collect();
    // WireGuard-routed DNS cannot be a bootstrap dependency; only listeners and TUNs activate it.
    validated.dns_groups.retain(|group| {
        referenced_dns.contains(group.name.as_str())
            || !group.specs.iter().any(|spec| {
                spec.client_chains
                    .iter()
                    .any(super::validate::chain_uses_wireguard)
            })
    });
    let mut used = HashSet::new();
    validated.visit_clients(&mut |client| {
        if let ResolvedClientProxyConfig::Wireguard(config) = &client.protocol {
            used.insert(config.endpoint_id.clone());
        }
        Ok(())
    })?;
    #[cfg(all(target_os = "linux", any(feature = "wireguard", feature = "amneziawg")))]
    if let Some(raw) = &validated.raw_tun
        && let Some(index) = clients.identities.get(&raw.identity)
        && used.contains(&clients.devices[*index].id)
    {
        return Err(raw_flow_conflict());
    }
    validated.wireguard_endpoints = clients
        .devices
        .into_iter()
        .filter(|device| used.contains(&device.id))
        .collect();
    let mut listeners = Vec::new();
    let mut binds = HashSet::new();
    for config in std::mem::take(&mut validated.configs) {
        if let ResolvedConfig::Server(server) = &config
            && let ResolvedServerProxyConfig::Wireguard(protocol) = &server.protocol
        {
            let mut device = protocol.device(server)?;
            if let Some(listen) = device.listen
                && !binds.insert(listen)
            {
                return Err(invalid(format!(
                    "duplicate WireGuard server listen address: {listen}"
                )));
            }
            validate_carrier_mtu(&device)?;
            device.id = protocol.server_id();
            validated.wireguard_endpoints.push(device);
        } else {
            listeners.push(config);
        }
    }
    validated.configs = listeners;
    Ok(())
}

#[cfg(all(target_os = "linux", any(feature = "wireguard", feature = "amneziawg")))]
fn raw_flow_conflict() -> io::Error {
    invalid("a raw IP WireGuard endpoint cannot also serve flow routes")
}

#[cfg(all(target_os = "linux", any(feature = "wireguard", feature = "amneziawg")))]
pub(super) fn reject_raw_catalog_conflicts(validated: &mut ValidatedConfigs) -> io::Result<()> {
    let (Some(raw), Some(catalog)) = (&validated.raw_tun, &mut validated.catalog) else {
        return Ok(());
    };
    for node in catalog.nodes.values_mut() {
        if let crate::control::catalog::CatalogNode::Leaf(client) = node {
            visit_client(client, &mut |client| {
                if client.protocol.is_wireguard() {
                    let mut normalized = client.clone();
                    normalize_client(&mut normalized)?;
                    if let ResolvedClientProxyConfig::Wireguard(profile) = &normalized.protocol
                        && ClientIdentity::new(&normalized.address, profile) == raw.identity
                    {
                        return Err(raw_flow_conflict());
                    }
                }
                Ok(())
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
