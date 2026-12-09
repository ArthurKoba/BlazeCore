use super::{Action, Plan, PortConfig, PortHandle, Rule, invalid};
use crate::config::{
    GroupType, ResolvedClientChain, ResolvedClientConfig, ResolvedClientHop,
    ResolvedClientProxyConfig, ResolvedConfig, ResolvedRuleActionConfig, ResolvedRuleConfig,
    ValidatedConfigs, tun::TunStack, wireguard::WireguardTraffic,
};
use blazecore_domain::packet_routing::{Kind, MAX_PORTS, MAX_PREFIXES, Port, Prefix, Table};
use ipnetwork::IpNetwork;
use std::{collections::HashMap, io, net::IpAddr, sync::Arc};

pub(crate) fn compile(validated: &mut ValidatedConfigs) -> io::Result<Option<Plan>> {
    let mut ports = Vec::new();
    let mut names = HashMap::new();
    let mut devices = Vec::new();
    for (device_index, device) in validated.wireguard_endpoints.iter().enumerate() {
        if device.traffic != WireguardTraffic::RawIp {
            continue;
        }
        let port = Port(ports.len());
        names.insert(device.id.clone(), port);
        let prefixes = device
            .peers
            .iter()
            .flat_map(|peer| &peer.allowed_ips)
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| invalid("invalid raw IP peer prefix"))
            })
            .collect::<io::Result<Vec<IpNetwork>>>()?;
        ports.push(PortConfig {
            name: device.id.clone(),
            kind: Kind::Tunnel,
            mtu: device.mtu,
            local: local_addresses(&device.addresses)?,
            sources: prefixes.clone(),
            destinations: prefixes,
            remote_sources: Vec::new(),
            rules: None,
            handle: PortHandle::new(),
        });
        devices.push((port, device_index));
    }
    for &(port, device_index) in &devices {
        let device = &validated.wireguard_endpoints[device_index];
        if let Some(inbound) = &device.inbound {
            if inbound.sniff || inbound.dns.is_some() {
                return Err(invalid(
                    "raw IP WireGuard does not support flow sniffing or DNS interception",
                ));
            }
            ports[port.0].rules = Some(rules(inbound.rules.iter(), &names)?);
        }
    }
    let mut ownership = Vec::new();
    for &(port, device_index) in &devices {
        if validated.wireguard_endpoints[device_index]
            .inbound
            .is_some()
        {
            add_owned(&mut ownership, port, &ports[port.0].sources)?;
        }
    }
    add_tuns(validated, &mut ports, &names, &mut ownership)?;
    if ports.is_empty() {
        return Ok(None);
    }
    if ports.len() > MAX_PORTS {
        return Err(invalid("raw IP port limit exceeded"));
    }
    if ports.iter().map(|port| port.sources.len()).sum::<usize>() > MAX_PREFIXES {
        return Err(invalid("raw IP source and egress prefix limit exceeded"));
    }
    let table = Table::new(ownership)
        .map_err(|_| invalid("raw IP sites have ambiguous ownership or exceed routing limits"))?;
    Ok(Some(Plan {
        ports,
        table,
        devices,
        forbidden: Vec::new(),
    }))
}

fn add_tuns(
    validated: &mut ValidatedConfigs,
    ports: &mut Vec<PortConfig>,
    names: &HashMap<String, Port>,
    ownership: &mut Vec<(Prefix, Port)>,
) -> io::Result<()> {
    for (index, config) in validated.configs.iter_mut().enumerate() {
        let ResolvedConfig::TunServer(tun) = config else {
            continue;
        };
        if !tun.stack.uses_packets() {
            continue;
        }
        let packet_rules = if tun.stack == TunStack::Hybrid {
            &tun.packet_rules
        } else {
            &tun.rules
        };
        let rules = rules(packet_rules.iter(), names)?;
        let sources = tun_sources(tun, ports, &rules)?;
        let local = tun_local(tun, ports, &rules);
        if tun.mtu < 576
            || (tun.mtu < 1280
                && (sources.iter().any(IpNetwork::is_ipv6)
                    || tun.raw_destinations.iter().any(IpNetwork::is_ipv6)
                    || local.iter().any(IpAddr::is_ipv6)))
        {
            return Err(invalid(
                "raw IP TUN MTU must be at least 576, or 1280 with IPv6",
            ));
        }
        let handle = PortHandle::new();
        tun.packet_port = Some(handle.clone());
        tun.settings.segmentation_offload = Some(false);
        let port = Port(ports.len());
        add_owned(ownership, port, &sources)?;
        ports.push(PortConfig {
            name: format!("tun-{index}"),
            kind: Kind::Host,
            mtu: tun.mtu,
            local,
            sources: sources.clone(),
            destinations: sources,
            remote_sources: tun.raw_destinations.clone(),
            rules: Some(rules),
            handle,
        });
    }
    Ok(())
}

fn tun_sources(
    tun: &crate::config::ResolvedTunConfig,
    ports: &[PortConfig],
    rules: &[Rule],
) -> io::Result<Vec<IpNetwork>> {
    let mut prefixes = tun.source_prefixes.clone();
    if prefixes.is_empty() {
        for rule in rules {
            if let Action::Port(port) = rule.action {
                for address in &ports[port.0].local {
                    let prefix = IpNetwork::from(*address);
                    if !prefixes.contains(&prefix) {
                        prefixes.push(prefix);
                    }
                }
            }
        }
    }
    if prefixes.is_empty() || prefixes.iter().any(|prefix| prefix.prefix() == 0) {
        return Err(invalid(
            "raw IP TUN requires bounded source_prefixes or a raw WireGuard client with local addresses",
        ));
    }
    if prefixes
        .iter()
        .any(|prefix| !super::packet::valid_address(prefix.ip()))
    {
        return Err(invalid(
            "raw IP TUN source_prefixes must use unicast addresses",
        ));
    }
    Ok(prefixes)
}

fn tun_local(
    tun: &crate::config::ResolvedTunConfig,
    ports: &[PortConfig],
    rules: &[Rule],
) -> Vec<IpAddr> {
    let mut local: Vec<_> = tun
        .addresses
        .iter()
        .map(IpNetwork::ip)
        .chain(tun.address)
        .collect();
    if local.is_empty() {
        for rule in rules {
            if let Action::Port(port) = rule.action {
                for address in &ports[port.0].local {
                    if !local.contains(address) {
                        local.push(*address);
                    }
                }
            }
        }
    }
    local
}

fn add_owned(
    entries: &mut Vec<(Prefix, Port)>,
    port: Port,
    prefixes: &[IpNetwork],
) -> io::Result<()> {
    if entries.len().saturating_add(prefixes.len()) > MAX_PREFIXES {
        return Err(invalid("raw IP site prefix limit exceeded"));
    }
    for prefix in prefixes {
        if super::packet::link_local(prefix.ip()) {
            continue;
        }
        entries.push((
            Prefix::new(prefix.ip(), prefix.prefix())
                .ok_or_else(|| invalid("invalid raw IP site prefix"))?,
            port,
        ));
    }
    Ok(())
}

fn local_addresses(addresses: &[String]) -> io::Result<Vec<IpAddr>> {
    addresses
        .iter()
        .map(|value| {
            value
                .parse::<IpNetwork>()
                .map(|prefix| prefix.ip())
                .map_err(|_| invalid("invalid raw IP local address"))
        })
        .collect()
}

fn rules<'a>(
    rules: impl Iterator<Item = &'a ResolvedRuleConfig>,
    names: &HashMap<String, Port>,
) -> io::Result<Vec<Rule>> {
    rules
        .map(|rule| {
            let predicate = rule
                .criteria
                .compiled
                .clone()
                .ok_or_else(|| invalid("raw IP rules must be compiled"))?;
            if !predicate.supports_address_only()
                || rule.criteria.anti_dpi.is_some()
                || rule.criteria.anti_dpi_auto.is_some()
            {
                return Err(invalid(
                    "raw IP rules must match IP addresses without flow profiles",
                ));
            }
            let action = match &rule.action {
                ResolvedRuleActionConfig::Block => Action::Block,
                ResolvedRuleActionConfig::Allow {
                    override_address: None,
                    client_chains,
                } => {
                    let mut chains = client_chains.iter();
                    match (chains.next(), chains.next()) {
                        (None, _) => Action::Fib,
                        (Some(chain), None) => route(chain, names)?,
                        _ => return Err(invalid("raw IP allow rules require one fixed route")),
                    }
                }
                _ => {
                    return Err(invalid(
                        "raw IP routing does not support destination overrides",
                    ));
                }
            };
            Ok(Rule {
                predicate: Arc::clone(&predicate),
                action,
            })
        })
        .collect()
}

fn route(chain: &ResolvedClientChain, names: &HashMap<String, Port>) -> io::Result<Action> {
    let client =
        fixed_leaf(chain).ok_or_else(|| invalid("raw IP routing requires one fixed leaf"))?;
    match &client.protocol {
        ResolvedClientProxyConfig::Direct { .. } => Ok(Action::Fib),
        ResolvedClientProxyConfig::Wireguard(profile)
            if profile.traffic == WireguardTraffic::RawIp =>
        {
            names
                .get(&profile.endpoint_id)
                .copied()
                .map(Action::Port)
                .ok_or_else(|| invalid("raw IP route refers to an unprepared WireGuard endpoint"))
        }
        _ => Err(invalid(
            "raw IP routes support direct site routing or a traffic: raw_ip WireGuard endpoint",
        )),
    }
}

fn fixed_leaf(chain: &ResolvedClientChain) -> Option<&ResolvedClientConfig> {
    let mut hops = chain.hops.iter();
    match (hops.next(), hops.next()) {
        (Some(ResolvedClientHop::Single(client)), None) => Some(client),
        (Some(ResolvedClientHop::Choice(choice)), None)
            if choice.group_type == GroupType::RoundRobin =>
        {
            let [member] = choice.members.as_slice() else {
                return None;
            };
            fixed_leaf(member)
        }
        _ => None,
    }
}
