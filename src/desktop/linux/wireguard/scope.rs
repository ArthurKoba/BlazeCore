//! Observe an operator's interface, addresses and routes through rtnetlink.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
};

use futures::TryStreamExt;
use ipnetwork::IpNetwork;
use rtnetlink::{
    Handle, LinkUnspec, RouteMessageBuilder,
    packet_route::{
        AddressFamily,
        address::{AddressAttribute, AddressMessage},
        link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkLayerType, LinkMessage},
        route::{RouteAddress, RouteAttribute, RouteMessage, RouteType},
    },
};
use serde::{Deserialize, Serialize};

use crate::config::linux_wireguard::{LinuxWireguardInterfacePlan, Protocol};

use super::super::{routes, spec::invalid};

pub(super) const MAIN_TABLE: u32 = 254;
pub(super) const LOCAL_TABLE: u32 = 255;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub(super) index: NonZeroU32,
    pub(super) name: String,
    pub(super) alias: String,
    #[serde(default)]
    pub(super) protocol: Protocol,
}

pub(super) struct Interface {
    pub(super) identity: Identity,
    pub(super) up: bool,
    mtu: u32,
}

pub(super) async fn interface(
    handle: &Handle,
    name: &str,
    alias: &str,
    protocol: Protocol,
) -> io::Result<Interface> {
    let link = routes::link(handle, name).await?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "operator WireGuard interface is missing",
        )
    })?;
    let index = NonZeroU32::new(link.header.index)
        .ok_or_else(|| invalid("invalid operator WireGuard interface index"))?;
    if !routes::owned_link(&link, index.get(), name, alias) || !is_tunnel(&link, protocol) {
        return Err(invalid(
            "operator WireGuard interface identity does not match",
        ));
    }
    let mtu = link
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::Mtu(mtu) => Some(*mtu),
            _ => None,
        })
        .ok_or_else(|| invalid("operator WireGuard interface has no observable MTU"))?;
    Ok(Interface {
        identity: Identity {
            index,
            name: name.to_owned(),
            alias: alias.to_owned(),
            protocol,
        },
        up: link.header.flags.contains(LinkFlags::Up),
        mtu,
    })
}

fn is_tunnel(link: &LinkMessage, protocol: Protocol) -> bool {
    let kind = match protocol {
        Protocol::Wireguard => InfoKind::Wireguard,
        Protocol::Amneziawg => InfoKind::Other(protocol.family().to_owned()),
    };
    link.attributes.iter().any(|attribute| {
        matches!(attribute, LinkAttribute::LinkInfo(info) if info.iter().any(|info| matches!(info, LinkInfo::Kind(found) if found == &kind)))
    })
}

pub(super) async fn validate(
    handle: &Handle,
    plan: &LinuxWireguardInterfacePlan,
    interface: &Interface,
) -> io::Result<()> {
    let scope = &plan.scope;
    if interface.mtu != u32::from(scope.mtu) {
        return Err(invalid("operator WireGuard interface MTU does not match"));
    }
    let index = interface.identity.index.get();
    if addresses(handle, index).await? != scope.addresses {
        return Err(invalid(
            "operator WireGuard interface addresses do not match",
        ));
    }
    let underlay = routes::link(handle, &scope.underlay_device)
        .await?
        .ok_or_else(|| invalid("operator WireGuard underlay interface is missing"))?;
    if underlay.header.index == index || !underlay.header.flags.contains(LinkFlags::Up) {
        return Err(invalid(
            "operator WireGuard requires a separate active underlay",
        ));
    }
    super::guard::validate(handle, plan, underlay.header.index).await?;
    for peer in &plan.peers {
        if let Some(endpoint) = peer.endpoint {
            check_underlay(
                handle,
                endpoint.ip(),
                underlay.header.index,
                scope.underlay_mark,
            )
            .await?;
        }
    }
    verify_forwarding(plan)
}

async fn addresses(handle: &Handle, index: u32) -> io::Result<Vec<IpNetwork>> {
    let mut replies = handle
        .address()
        .get()
        .set_link_index_filter(index)
        .execute();
    let mut addresses = Vec::new();
    while let Some(reply) = routes::request(replies.try_next()).await? {
        if reply.header.index != index || addresses.len() == 2 {
            return Err(invalid("unexpected operator WireGuard interface address"));
        }
        addresses.push(address(&reply)?);
    }
    addresses.sort();
    Ok(addresses)
}

fn address(reply: &AddressMessage) -> io::Result<IpNetwork> {
    let mut address = None;
    let mut local = None;
    for attribute in &reply.attributes {
        match attribute {
            AddressAttribute::Address(value) => address = Some(*value),
            AddressAttribute::Local(value) => local = Some(*value),
            _ => {}
        }
    }
    let ip = match (address, local) {
        (Some(address), Some(local)) if address != local => None,
        (address, local) => address.or(local),
    }
    .ok_or_else(|| invalid("operator WireGuard address is not a local unicast address"))?;
    IpNetwork::new(ip, reply.header.prefix_len)
        .map_err(|_| invalid("invalid operator WireGuard interface address"))
}

pub(super) fn route_table(reply: &RouteMessage) -> u32 {
    reply
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or(u32::from(reply.header.table))
}

pub(super) fn destination(reply: &RouteMessage) -> io::Result<IpNetwork> {
    let destination = reply
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Destination(RouteAddress::Inet(value)) => Some(IpAddr::V4(*value)),
            RouteAttribute::Destination(RouteAddress::Inet6(value)) => Some(IpAddr::V6(*value)),
            _ => None,
        })
        .or({
            if reply.header.destination_prefix_length == 0 {
                match reply.header.address_family {
                    AddressFamily::Inet => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    AddressFamily::Inet6 => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                    _ => None,
                }
            } else {
                None
            }
        })
        .ok_or_else(|| invalid("operator WireGuard route requires a canonical destination"))?;
    IpNetwork::new(destination, reply.header.destination_prefix_length)
        .map_err(|_| invalid("invalid operator WireGuard route prefix"))
}

async fn check_underlay(
    handle: &Handle,
    endpoint: IpAddr,
    index: u32,
    mark: u32,
) -> io::Result<()> {
    let mut query = match endpoint {
        IpAddr::V4(endpoint) => RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(endpoint, 32)
            .build(),
        IpAddr::V6(endpoint) => RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(endpoint, 128)
            .build(),
    };
    query.attributes.push(RouteAttribute::Mark(mark));
    let mut replies = handle.route().get(query).execute();
    let route = routes::request(replies.try_next())
        .await?
        .ok_or_else(|| invalid("operator WireGuard peer has no underlay route"))?;
    if route.header.kind != RouteType::Unicast && route.header.kind != RouteType::Local
        || !route.attributes.contains(&RouteAttribute::Oif(index))
        || route
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, RouteAttribute::MultiPath(_)))
    {
        return Err(invalid(
            "operator WireGuard peer route does not use the specified underlay",
        ));
    }
    Ok(())
}

pub(super) async fn timeout_routes<T>(work: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(std::time::Duration::from_secs(10), work)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "operator WireGuard route inspection timed out",
            )
        })?
}

pub(super) async fn set_link_up(handle: &Handle, index: NonZeroU32, up: bool) -> io::Result<()> {
    let link = LinkUnspec::new_with_index(index.get());
    let request = if up { link.up() } else { link.down() };
    routes::request(handle.link().set(request.build()).execute()).await
}

fn verify_forwarding(plan: &LinuxWireguardInterfacePlan) -> io::Result<()> {
    if !plan.scope.forwarding {
        return Ok(());
    }
    for (ipv4, family, global) in [
        (true, "ipv4", "/proc/sys/net/ipv4/ip_forward"),
        (false, "ipv6", "/proc/sys/net/ipv6/conf/all/forwarding"),
    ] {
        if !plan
            .scope
            .protected_routes
            .iter()
            .any(|p| p.prefix.is_ipv4() == ipv4)
        {
            continue;
        }
        if std::fs::read_to_string(global)?.trim() != "1" {
            return Err(invalid(
                "native WireGuard server requires enabled OS forwarding",
            ));
        }
        for route in &plan.scope.protected_routes {
            if route.prefix.is_ipv4() != ipv4 {
                continue;
            }
            let path = format!(
                "/proc/sys/net/{family}/conf/{}/forwarding",
                route.device_name
            );
            if std::fs::read_to_string(path)?.trim() != "1" {
                return Err(invalid(
                    "native WireGuard routing requires forwarding on every involved interface",
                ));
            }
        }
    }
    Ok(())
}

pub(super) async fn route_devices(
    handle: &Handle,
    plan: &crate::config::linux_wireguard::LinuxWireguardPlan,
    active: bool,
) -> io::Result<std::collections::BTreeMap<String, u32>> {
    let mut identities = std::collections::BTreeMap::new();
    let names: std::collections::BTreeSet<_> = plan
        .interfaces
        .iter()
        .map(|i| &i.scope.underlay_device)
        .chain(
            plan.interfaces[0]
                .scope
                .protected_routes
                .iter()
                .map(|r| &r.device_name),
        )
        .collect();
    for name in names {
        let link = routes::link(handle, name)
            .await?
            .ok_or_else(|| invalid("native route device is missing"))?;
        if !link.header.flags.contains(LinkFlags::Up)
            && (active || !plan.interfaces.iter().any(|i| i.scope.device_name == *name))
        {
            return Err(invalid("native route device must be active"));
        }
        if let Some(bridge) = &plan.interfaces[0].scope.packet_bridge
            && bridge.device_name == *name
        {
            validate_bridge_link(&link, bridge.mtu)?;
        }
        identities.insert(name.clone(), link.header.index);
    }
    Ok(identities)
}

fn validate_bridge_link(link: &LinkMessage, mtu: u16) -> io::Result<()> {
    let tun = link.attributes.iter().any(|attr| {
        matches!(attr, LinkAttribute::LinkInfo(info)
        if info.iter().any(|entry| matches!(entry, LinkInfo::Kind(InfoKind::Tun))))
    });
    let mtu_matches = link
        .attributes
        .iter()
        .any(|attr| matches!(attr, LinkAttribute::Mtu(value) if *value == u32::from(mtu)));
    if !tun || link.header.link_layer_type != LinkLayerType::None || !mtu_matches {
        return Err(invalid(
            "native packet bridge requires the declared L3 TUN and MTU",
        ));
    }
    Ok(())
}

/// Observable socket identity; Linux procfs does not expose a WG socket's creating_net.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SocketEvidence {
    pub(super) ipv6: bool,
    pub(super) local: String,
    pub(super) remote: String,
    pub(super) state: String,
    pub(super) uid: u32,
    pub(super) inode: u64,
}
pub(super) type SocketPair = [SocketEvidence; 2];
pub(super) fn socket_namespace(port: u16, up: bool) -> io::Result<()> {
    if up {
        socket_pair(port).map(|_| ())
    } else if socket_evidence(port)?.is_empty() {
        Ok(())
    } else {
        Err(invalid("native listen port has a foreign UDP binding"))
    }
}
pub(super) fn socket_pair(port: u16) -> io::Result<SocketPair> {
    let evidence = socket_evidence(port)?;
    if let [v4, v6] = evidence.as_slice()
        && !v4.ipv6
        && v6.ipv6
        && expected_socket(v4)
        && expected_socket(v6)
    {
        return Ok([v4.clone(), v6.clone()]);
    }
    Err(invalid(
        "native WireGuard UDP sockets are not uniquely bound in this network namespace",
    ))
}
pub(super) fn socket_evidence(port: u16) -> io::Result<Vec<SocketEvidence>> {
    let mut matched = Vec::new();
    for (path, ipv6) in [("/proc/net/udp", false), ("/proc/net/udp6", true)] {
        let inventory = socket_inventory(path)?;
        collect_sockets(&inventory, port, ipv6, &mut matched)?;
    }
    Ok(matched)
}
fn collect_sockets(
    inventory: &str,
    port: u16,
    ipv6: bool,
    matched: &mut Vec<SocketEvidence>,
) -> io::Result<()> {
    for (count, row) in inventory.lines().skip(1).enumerate() {
        if count >= 4096 {
            return Err(invalid("native UDP socket inventory exceeds its bound"));
        }
        if socket_port(row) != Some(port) {
            continue;
        }
        let fields: Vec<_> = row.split_whitespace().collect();
        if fields.len() < 10 {
            return Err(invalid("invalid native UDP socket inventory"));
        }
        matched.push(SocketEvidence {
            ipv6,
            local: fields[1].into(),
            remote: fields[2].into(),
            state: fields[3].into(),
            uid: fields[7]
                .parse()
                .map_err(|_| invalid("invalid native UDP socket UID"))?,
            inode: fields[9]
                .parse()
                .map_err(|_| invalid("invalid native UDP socket inode"))?,
        });
    }
    Ok(())
}
pub(super) fn expected_socket(socket: &SocketEvidence) -> bool {
    let zero = "0".repeat(if socket.ipv6 { 32 } else { 8 });
    socket
        .local
        .split_once(':')
        .is_some_and(|(address, _)| address == zero)
        && socket.remote == format!("{zero}:0000")
        && socket.state == "07"
        && socket.inode != 0
}

fn socket_inventory(path: &str) -> io::Result<String> {
    use std::io::Read;
    const LIMIT: u64 = 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(invalid("native UDP socket inventory exceeds its bound"));
    }
    String::from_utf8(bytes).map_err(|_| invalid("invalid native UDP socket inventory"))
}

fn socket_port(row: &str) -> Option<u16> {
    row.split_whitespace()
        .nth(1)?
        .split_once(':')
        .and_then(|(_, port)| u16::from_str_radix(port, 16).ok())
}
#[cfg(test)]
mod socket_tests {
    use super::*;
    #[test]
    fn current_namespace_socket_inventory_rejects_connected_or_bound_address() {
        let row = "0: 00000000:CA6C 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 12345 2 pointer 0";
        assert_eq!(socket_port(row), Some(51820));
        let mut sockets = Vec::new();
        collect_sockets(&format!("header\n{row}"), 51820, false, &mut sockets).unwrap();
        assert!(expected_socket(&sockets[0]));
        let mut sockets = Vec::new();
        collect_sockets(
            &format!("header\n{}", row.replace("00000000:CA6C", "0100007F:CA6C")),
            51820,
            false,
            &mut sockets,
        )
        .unwrap();
        assert!(!expected_socket(&sockets[0]));
        assert_eq!(sockets[0].uid, 0);
        assert_eq!(sockets[0].inode, 12345);
    }
}
