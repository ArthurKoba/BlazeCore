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
        link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkMessage},
        route::{
            RouteAddress, RouteAttribute, RouteCacheInfo, RouteFlags, RouteMessage, RouteProtocol,
            RouteType,
        },
    },
};
use serde::{Deserialize, Serialize};

use crate::config::linux_wireguard::{LinuxWireguardPlan, Protocol};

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
    plan: &LinuxWireguardPlan,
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
    if routes_for(handle, interface, &scope.routes, &scope.addresses).await? != scope.routes {
        return Err(invalid("operator WireGuard interface routes do not match"));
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
    check_underlay(
        handle,
        plan.peer.endpoint.ip(),
        underlay.header.index,
        scope.underlay_mark,
    )
    .await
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

async fn routes_for(
    handle: &Handle,
    interface: &Interface,
    protected: &[IpNetwork],
    addresses: &[IpNetwork],
) -> io::Result<Vec<IpNetwork>> {
    let mut matched = Vec::new();
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        timeout_routes(inspect_routes(
            handle,
            family,
            interface,
            protected,
            addresses,
            &mut matched,
        ))
        .await?;
    }
    matched.sort();
    Ok(matched)
}

async fn inspect_routes(
    handle: &Handle,
    family: AddressFamily,
    interface: &Interface,
    protected: &[IpNetwork],
    addresses: &[IpNetwork],
    matched: &mut Vec<IpNetwork>,
) -> io::Result<()> {
    let mut query = RouteMessage::default();
    query.header.address_family = family;
    let protected_family = protected
        .iter()
        .any(|route| route.is_ipv4() == (family == AddressFamily::Inet));
    let mut replies = handle.route().get(query).execute();
    let mut inspected = 0;
    while let Some(reply) = replies.try_next().await.map_err(io::Error::other)? {
        inspected += 1;
        if inspected > 4096 {
            return Err(invalid(
                "operator WireGuard route inspection exceeded its limit",
            ));
        }
        if protected_family && reply.header.address_family == family {
            check_protected_route(&reply, interface, protected, addresses)?;
        }
        if let Some(prefix) = interface_route(&reply, interface.identity.index.get())? {
            if matched.len() == protected.len() {
                return Err(invalid("unexpected extra operator WireGuard route"));
            }
            matched.push(prefix);
        }
    }
    Ok(())
}

fn check_protected_route(
    route: &RouteMessage,
    interface: &Interface,
    protected: &[IpNetwork],
    addresses: &[IpNetwork],
) -> io::Result<()> {
    match route_table(route) {
        MAIN_TABLE if route.header.destination_prefix_length != 0 => {
            let prefix = protected_destination(route)?;
            if protected.iter().any(|protected| {
                prefix.prefix() >= protected.prefix() && protected.contains(prefix.network())
            }) && !(protected.contains(&prefix)
                && route.header.kind == RouteType::Unicast
                && direct_protected_route(route, interface))
            {
                return Err(invalid(
                    "main table has a competing protected WireGuard route",
                ));
            }
        }
        LOCAL_TABLE => {
            let prefix = local_destination(route)?;
            if protected.iter().any(|protected| {
                protected.contains(prefix.network()) || prefix.contains(protected.network())
            }) && !expected_local_route(route, interface, prefix, addresses)
            {
                return Err(invalid("local table overlaps a protected WireGuard route"));
            }
        }
        _ => {}
    }
    Ok(())
}

fn local_destination(route: &RouteMessage) -> io::Result<IpNetwork> {
    if route.header.destination_prefix_length != 0 {
        return protected_destination(route);
    }
    let address = match route.header.address_family {
        AddressFamily::Inet => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        AddressFamily::Inet6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        _ => return Err(invalid("invalid WireGuard local route family")),
    };
    IpNetwork::new(address, 0).map_err(|_| invalid("invalid WireGuard local route prefix"))
}

fn protected_destination(route: &RouteMessage) -> io::Result<IpNetwork> {
    let prefix = destination(route)?;
    if prefix.is_ipv4() != (route.header.address_family == AddressFamily::Inet) {
        return Err(invalid(
            "protected WireGuard route has an invalid destination family",
        ));
    }
    Ok(prefix)
}

fn expected_local_route(
    route: &RouteMessage,
    interface: &Interface,
    prefix: IpNetwork,
    addresses: &[IpNetwork],
) -> bool {
    let width = if prefix.is_ipv4() { 32 } else { 128 };
    route.header.kind == RouteType::Local
        && route.header.protocol == RouteProtocol::Kernel
        && prefix.prefix() == width
        && addresses.iter().any(|address| address.ip() == prefix.ip())
        && direct_protected_route(route, interface)
}

fn direct_protected_route(route: &RouteMessage, interface: &Interface) -> bool {
    let allowed_flags = if interface.up {
        RouteFlags::empty()
    } else {
        // The operator's down preset can report this flag until activation.
        RouteFlags::Linkdown
    };
    let index = interface.identity.index.get();
    route.header.source_prefix_length == 0
        && route.header.tos == 0
        && !route.header.flags.intersects(!allowed_flags)
        && route.attributes.contains(&RouteAttribute::Oif(index))
        && route.attributes.iter().all(|attribute| match attribute {
            RouteAttribute::Oif(actual) => *actual == index,
            RouteAttribute::Destination(_)
            | RouteAttribute::Table(_)
            | RouteAttribute::Priority(_)
            | RouteAttribute::PrefSource(_)
            | RouteAttribute::Preference(_)
            | RouteAttribute::Metrics(_)
            | RouteAttribute::CacheInfo(RouteCacheInfo {
                expires: 0,
                error: 0,
                ..
            }) => true,
            _ => false,
        })
}

fn interface_route(reply: &RouteMessage, index: u32) -> io::Result<Option<IpNetwork>> {
    if reply.attributes.iter().any(|attribute| match attribute {
        RouteAttribute::NhId(_) => true,
        RouteAttribute::MultiPath(paths) => paths.iter().any(|path| path.interface_index == index),
        _ => false,
    }) {
        return Err(invalid(
            "operator WireGuard cannot verify indirect tunnel routes",
        ));
    }
    if !reply.attributes.contains(&RouteAttribute::Oif(index)) {
        return Ok(None);
    }
    let table = route_table(reply);
    if is_kernel_local_route(reply, table) {
        return Ok(None);
    }
    if table != MAIN_TABLE
        || reply.header.kind != RouteType::Unicast
        || reply.header.source_prefix_length != 0
        || reply.header.tos != 0
        || has_route_override(reply)
    {
        return Err(invalid("unsupported route on operator WireGuard interface"));
    }
    destination(reply).map(Some)
}

fn is_kernel_local_route(reply: &RouteMessage, table: u32) -> bool {
    if table != LOCAL_TABLE || reply.header.protocol != RouteProtocol::Kernel {
        return false;
    }
    match reply.header.kind {
        RouteType::Local | RouteType::Broadcast => true,
        // IPv6 installs this entry when the link comes up, even without addresses.
        RouteType::Multicast => {
            reply.header.address_family == AddressFamily::Inet6
                && reply.header.destination_prefix_length == 8
                && reply.header.source_prefix_length == 0
                && reply.header.tos == 0
                && reply
                    .attributes
                    .contains(&RouteAttribute::Destination(RouteAddress::Inet6(
                        Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
                    )))
                && !has_route_override(reply)
        }
        _ => false,
    }
}

fn has_route_override(reply: &RouteMessage) -> bool {
    reply.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            RouteAttribute::Gateway(_)
                | RouteAttribute::Via(_)
                | RouteAttribute::MultiPath(_)
                | RouteAttribute::Encap(_)
                | RouteAttribute::EncapType(_)
        )
    })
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
        .ok_or_else(|| invalid("operator WireGuard route requires a specific destination"))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use rtnetlink::packet_route::route::RouteMetric;

    fn operator() -> Interface {
        Interface {
            identity: Identity {
                index: NonZeroU32::new(4).unwrap(),
                name: "test-wg".into(),
                alias: "test-operator".into(),
                protocol: Protocol::Wireguard,
            },
            up: true,
            mtu: 1408,
        }
    }

    fn route(prefix: IpNetwork, table: u32, kind: RouteType, index: u32) -> RouteMessage {
        let mut reply = RouteMessage::default();
        let (family, address) = match prefix.network() {
            IpAddr::V4(address) => (AddressFamily::Inet, RouteAddress::Inet(address)),
            IpAddr::V6(address) => (AddressFamily::Inet6, RouteAddress::Inet6(address)),
        };
        reply.header.address_family = family;
        reply.header.destination_prefix_length = prefix.prefix();
        reply.header.kind = kind;
        reply.attributes = vec![
            RouteAttribute::Table(table),
            RouteAttribute::Oif(index),
            RouteAttribute::Destination(address),
        ];
        reply
    }

    #[test]
    fn protected_main_routes_reject_equal_or_more_specific_competitors() {
        let interface = operator();
        for (protected, specific, broad, unrelated) in [
            (
                "192.0.2.0/24",
                "192.0.2.8/32",
                "0.0.0.0/0",
                "198.51.100.0/24",
            ),
            (
                "2001:db8:1::/64",
                "2001:db8:1::8/128",
                "::/0",
                "2001:db8:2::/64",
            ),
        ] {
            let protected = protected.parse().unwrap();
            let checks = [protected];
            let check =
                |route: &RouteMessage| check_protected_route(route, &interface, &checks, &[]);
            let mut direct = route(protected, MAIN_TABLE, RouteType::Unicast, 4);
            direct
                .attributes
                .push(RouteAttribute::Metrics(vec![RouteMetric::Mtu(1380)]));
            assert!(check(&direct).is_ok());

            direct.attributes[1] = RouteAttribute::Oif(7);
            direct.attributes.push(RouteAttribute::Priority(9999));
            assert!(check(&direct).is_err());
            assert!(
                check(&route(
                    specific.parse().unwrap(),
                    MAIN_TABLE,
                    RouteType::Throw,
                    0
                ))
                .is_err()
            );
            for prefix in [broad, unrelated] {
                assert!(
                    check(&route(
                        prefix.parse().unwrap(),
                        MAIN_TABLE,
                        RouteType::Unicast,
                        7
                    ))
                    .is_ok()
                );
            }
        }
    }

    #[test]
    fn protected_local_routes_accept_only_the_expected_operator_host() {
        let interface = operator();
        for (protected, local, other) in [
            ("192.0.2.0/24", "192.0.2.2/32", "192.0.2.4/32"),
            ("2001:db8:1::/64", "2001:db8:1::2/128", "2001:db8:1::4/128"),
        ] {
            let protected = [protected.parse().unwrap()];
            let local = local.parse().unwrap();
            let addresses = [local];
            let check = |route: &RouteMessage| {
                check_protected_route(route, &interface, &protected, &addresses)
            };
            let mut own = route(local, LOCAL_TABLE, RouteType::Local, 4);
            own.header.protocol = RouteProtocol::Kernel;
            assert!(check(&own).is_ok());
            own.attributes[1] = RouteAttribute::Oif(7);
            assert!(check(&own).is_err());
            own.attributes[1] = RouteAttribute::Oif(4);
            own.header.kind = RouteType::Broadcast;
            assert!(check(&own).is_err());
            let mut foreign = route(other.parse().unwrap(), LOCAL_TABLE, RouteType::Local, 4);
            foreign.header.protocol = RouteProtocol::Kernel;
            assert!(check(&foreign).is_err());
        }
    }

    #[test]
    fn interface_route_ignores_only_kernel_ipv6_multicast_prefix() {
        let mut reply = RouteMessage::default();
        reply.header.address_family = AddressFamily::Inet6;
        reply.header.kind = RouteType::Multicast;
        reply.header.protocol = RouteProtocol::Kernel;
        reply.header.destination_prefix_length = 8;
        reply.attributes = vec![
            RouteAttribute::Oif(4),
            RouteAttribute::Destination(RouteAddress::Inet6("ff00::".parse().unwrap())),
            RouteAttribute::Priority(256),
            RouteAttribute::Table(255),
        ];
        assert!(interface_route(&reply, 4).unwrap().is_none());

        reply.header.destination_prefix_length = 16;
        assert!(interface_route(&reply, 4).is_err());
        reply.header.destination_prefix_length = 8;
        reply.header.protocol = RouteProtocol::Static;
        assert!(interface_route(&reply, 4).is_err());
        reply.header.protocol = RouteProtocol::Kernel;
        reply.attributes[3] = RouteAttribute::Table(254);
        assert!(interface_route(&reply, 4).is_err());
    }
}
