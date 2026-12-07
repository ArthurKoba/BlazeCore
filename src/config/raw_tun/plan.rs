use ipnetwork::IpNetwork;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use crate::address::is_unicast_ip;
use crate::config::{
    GlobalLimits, GroupType, ResolvedClientChain, ResolvedClientConfig, ResolvedClientHop,
    ResolvedClientProxyConfig, ResolvedConfig, ResolvedRuleActionConfig, ResolvedTunConfig,
    tun::TunStack,
    wireguard::{WireguardBackendPlan, WireguardDeviceConfig, invalid},
    wireguard_devices::{ClientIdentity, normalize_client},
};
use crate::wireguard::raw_policy::{Action, RawIpPolicy, Rule};

#[derive(Clone)]
pub(crate) struct RawTunnelPlan {
    pub(crate) device: WireguardDeviceConfig,
    pub(crate) backend: WireguardBackendPlan,
    pub(crate) local: IpAddr,
    pub(crate) endpoint: SocketAddr,
    pub(crate) policy: RawIpPolicy,
    pub(in crate::config) identity: ClientIdentity,
}

pub(crate) fn prepare(
    configs: &[ResolvedConfig],
    limits: GlobalLimits,
) -> io::Result<Option<RawTunnelPlan>> {
    let mut raw = configs.iter().filter_map(|config| match config {
        ResolvedConfig::TunServer(tun) if tun.stack == TunStack::RawIp => Some(tun),
        _ => None,
    });
    let Some(tun) = raw.next() else {
        return Ok(None);
    };
    if raw.next().is_some() {
        return Err(invalid("only one stack: raw_ip TUN is supported"));
    }
    validate_generation(configs, limits)?;
    let (device, identity, endpoint, rules) = prepare_rules(tun)?;
    let [address] = device.addresses.as_slice() else {
        return Err(invalid(
            "stack: raw_ip requires one local WireGuard address",
        ));
    };
    let local = parse_network(address)?.ip();
    let prefixes = device.peers[0]
        .allowed_ips
        .iter()
        .map(|prefix| parse_network(prefix))
        .collect::<io::Result<Vec<_>>>()?;
    let policy = RawIpPolicy::new(local, prefixes, rules).map_err(|_| {
        invalid("stack: raw_ip requires a unicast local address and matching peer address family")
    })?;
    let backend = device.prepare_raw_backend()?;
    Ok(Some(RawTunnelPlan {
        device,
        backend,
        local,
        endpoint,
        policy,
        identity,
    }))
}

fn validate_generation(configs: &[ResolvedConfig], limits: GlobalLimits) -> io::Result<()> {
    if configs.iter().any(|config| {
        matches!(config, ResolvedConfig::TunServer(tun)
            if tun.stack == TunStack::Flow)
    }) {
        return Err(invalid(
            "stack: raw_ip cannot coexist with another TUN listener",
        ));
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
            "stack: raw_ip does not support global flow admission limits",
        ));
    }
    Ok(())
}

fn prepare_rules(
    tun: &ResolvedTunConfig,
) -> io::Result<(WireguardDeviceConfig, ClientIdentity, SocketAddr, Vec<Rule>)> {
    let mut selected = None;
    let mut rules = Vec::new();
    for rule in tun.rules.iter() {
        if rule.criteria.anti_dpi.is_some() || rule.criteria.anti_dpi_auto.is_some() {
            return Err(invalid("stack: raw_ip does not support flow profiles"));
        }
        let predicate = rule
            .criteria
            .compiled
            .as_ref()
            .ok_or_else(|| invalid("stack: raw_ip requires compiled rules"))?;
        let action = match &rule.action {
            ResolvedRuleActionConfig::Block => Action::Block,
            ResolvedRuleActionConfig::Allow {
                override_address: None,
                client_chains,
            } => {
                let mut chains = client_chains.iter();
                let chain = chains
                    .next()
                    .filter(|_| chains.next().is_none())
                    .ok_or_else(|| {
                        invalid("stack: raw_ip requires one WireGuard route per allow rule")
                    })?;
                let (device, identity, endpoint) = raw_device(chain, tun.mtu)?;
                select_device(&mut selected, device, identity, endpoint)?;
                Action::Allow
            }
            ResolvedRuleActionConfig::Allow { .. } => {
                return Err(invalid(
                    "stack: raw_ip does not support destination overrides",
                ));
            }
        };
        rules.push(
            Rule::new(Arc::clone(predicate), action)
                .ok_or_else(|| invalid("stack: raw_ip rules must match only IP addresses"))?,
        );
    }
    let (device, identity, endpoint, _) = selected.ok_or_else(|| {
        invalid("stack: raw_ip requires an explicit allow rule selecting WireGuard")
    })?;
    Ok((device, identity, endpoint, rules))
}

type PlannedDevice = (
    WireguardDeviceConfig,
    ClientIdentity,
    SocketAddr,
    serde_yaml::Value,
);

fn select_device(
    selected: &mut Option<PlannedDevice>,
    device: WireguardDeviceConfig,
    identity: ClientIdentity,
    endpoint: SocketAddr,
) -> io::Result<()> {
    let settings = serde_yaml::to_value(&device)
        .map_err(|_| invalid("cannot compare raw WireGuard endpoint settings"))?;
    if let Some((_, active, _, current_settings)) = selected {
        if identity != *active || settings != *current_settings {
            return Err(invalid(
                "stack: raw_ip allow rules must select the same WireGuard endpoint",
            ));
        }
    } else {
        *selected = Some((device, identity, endpoint, settings));
    }
    Ok(())
}

fn raw_device(
    chain: &ResolvedClientChain,
    mtu: u16,
) -> io::Result<(WireguardDeviceConfig, ClientIdentity, SocketAddr)> {
    let mut client = fixed_leaf(chain)
        .ok_or_else(|| invalid("stack: raw_ip requires one fixed WireGuard leaf"))?
        .clone();
    let ResolvedClientProxyConfig::Wireguard(profile) = &client.protocol else {
        return Err(invalid("stack: raw_ip requires a WireGuard route"));
    };
    if profile.peer_client_chain.is_some()
        || super::has_flow_limits(&profile.resource_limits, 32 * 1024)
    {
        return Err(invalid(
            "stack: raw_ip does not support proxy carriers or WireGuard flow limits",
        ));
    }
    normalize_client(&mut client)?;
    let ResolvedClientProxyConfig::Wireguard(profile) = &client.protocol else {
        unreachable!("normalizing a WireGuard leaf preserves its protocol");
    };
    let address = client
        .address
        .to_socket_addr_nonblocking()
        .filter(|address| address.port() != 0 && is_unicast_ip(address.ip()));
    let interface = client
        .bind_interface
        .into_option()
        .filter(|name| !name.is_empty());
    let (Some(endpoint), Some(interface)) = (address, interface) else {
        return Err(invalid(
            "stack: raw_ip requires a literal peer endpoint and a separate bind_interface",
        ));
    };
    if mtu != profile.mtu {
        return Err(invalid("stack: raw_ip TUN and WireGuard MTUs must match"));
    }
    let identity = ClientIdentity::new(&client.address, profile);
    let mut device = profile.device(&client.address, Some(interface));
    device.id = "raw-ip".to_owned();
    Ok((device, identity, endpoint))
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

fn parse_network(value: &str) -> io::Result<IpNetwork> {
    value
        .parse()
        .map_err(|_| invalid("invalid raw WireGuard CIDR"))
}

#[cfg(all(test, feature = "wireguard"))]
mod tests;
