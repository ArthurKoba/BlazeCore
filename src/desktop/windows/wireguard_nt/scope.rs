//! Read back the borrowed adapter and its operator-provisioned route scope.

use std::{
    io,
    mem::offset_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::{self, NonNull},
};

use ipnetwork::IpNetwork;
use uuid::Uuid;
use windows_sys::{
    Win32::{
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, FreeMibTable, GetCurrentThreadCompartmentId,
                GetIfEntry2, GetIpInterfaceEntry, GetUnicastIpAddressTable, MIB_IF_ROW2,
                MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
                MIB_UNICASTIPADDRESS_TABLE,
            },
            Ndis::{IfOperStatusUp, NET_IF_COMPARTMENT_ID_PRIMARY, NET_LUID_LH},
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, IpPrefixOriginWellKnown, MIB_IPPROTO_LOCAL, SOCKADDR_INET,
        },
    },
    core::GUID,
};

use crate::config::windows_wireguard::WindowsWireguardInterfacePlan;

use super::super::routes::{RouteTable, check};

const MAX_TABLE_ROWS: usize = 4096;

pub(super) fn adapter_identity(plan: &WindowsWireguardInterfacePlan) -> io::Result<u64> {
    if unsafe { GetCurrentThreadCompartmentId() } != NET_IF_COMPARTMENT_ID_PRIMARY {
        return Err(invalid(
            "WireGuardNT requires the primary Windows network compartment",
        ));
    }
    let adapter = interface(plan.adapter_guid)?;
    let length = adapter
        .Alias
        .iter()
        .position(|character| *character == 0)
        .unwrap_or(adapter.Alias.len());
    if !plan
        .adapter_name
        .encode_utf16()
        .eq(adapter.Alias[..length].iter().copied())
    {
        return Err(invalid(
            "WireGuardNT interface alias does not match the operator preset",
        ));
    }
    Ok(unsafe { adapter.InterfaceLuid.Value })
}

fn interface(guid: Uuid) -> io::Result<MIB_IF_ROW2> {
    let mut luid = NET_LUID_LH::default();
    let expected = GUID::from_u128(guid.as_u128());
    check(unsafe { ConvertInterfaceGuidToLuid(&expected, &mut luid) })?;
    let mut interface = MIB_IF_ROW2 {
        InterfaceLuid: luid,
        ..Default::default()
    };
    check(unsafe { GetIfEntry2(&mut interface) })?;
    let actual = interface.InterfaceGuid;
    if (actual.data1, actual.data2, actual.data3, actual.data4)
        != (
            expected.data1,
            expected.data2,
            expected.data3,
            expected.data4,
        )
        || unsafe { interface.InterfaceLuid.Value } == 0
    {
        return Err(invalid("Windows interface GUID and LUID do not match"));
    }
    Ok(interface)
}

pub(super) fn verify(plan: &WindowsWireguardInterfacePlan, luid: u64) -> io::Result<()> {
    if adapter_identity(plan)? != luid {
        return Err(invalid("WireGuardNT adapter LUID changed"));
    }
    let underlay = interface(plan.underlay_guid)?;
    let underlay_luid = unsafe { underlay.InterfaceLuid.Value };
    if underlay.OperStatus != IfOperStatusUp || underlay_luid == luid {
        return Err(invalid(
            "WireGuardNT requires a distinct operational underlay interface",
        ));
    }
    let automatic_ipv4 = verify_addresses(plan, luid)?;
    let routes = RouteTable::read()?;
    let rows = routes.rows();
    if rows.len() > MAX_TABLE_ROWS {
        return Err(invalid(
            "Windows route table exceeds WireGuardNT scope limit",
        ));
    }
    verify_tunnel_routes(plan, rows, luid, &automatic_ipv4)?;
    // Per-packet/ALE WFP guards enforce route changes; polling is only readiness.
    for peer in &plan.peers {
        validate_outer_route(rows, peer.endpoint.ip(), underlay_luid)?;
    }
    Ok(())
}

fn verify_addresses(plan: &WindowsWireguardInterfacePlan, luid: u64) -> io::Result<Vec<IpNetwork>> {
    let table = AddressTable::read()?;
    let mut actual = Vec::new();
    let mut automatic_ipv4 = Vec::new();
    for row in table.rows()? {
        if unsafe { row.InterfaceLuid.Value } != luid {
            continue;
        }
        let address = ip(&row.Address)?;
        // Windows assigns an automatic IPv6 link-local address to the interface.
        if matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local()) {
            continue;
        }
        let network = IpNetwork::new(address, row.OnLinkPrefixLength)
            .map_err(|_| invalid("invalid WireGuardNT interface address prefix"))?;
        if is_automatic_ipv4_link_local(network, row) {
            automatic_ipv4.push(network);
        } else {
            actual.push(network);
        }
    }
    actual.sort_unstable();
    if actual != plan.addresses {
        return Err(invalid(
            "WireGuardNT interface addresses do not match the operator preset",
        ));
    }
    for family in [AF_INET, AF_INET6] {
        if !actual
            .iter()
            .any(|address| address.is_ipv4() == (family == AF_INET))
        {
            continue;
        }
        let row = ip_interface(luid, family)?;
        if row.NlMtu != u32::from(plan.mtu)
            || row.ForwardingEnabled
                != (plan.role == crate::config::windows_wireguard::WindowsWireguardRole::Server)
        {
            return Err(invalid(
                "WireGuardNT interface MTU or forwarding state does not match",
            ));
        }
    }
    Ok(automatic_ipv4)
}

fn is_automatic_ipv4_link_local(network: IpNetwork, row: &MIB_UNICASTIPADDRESS_ROW) -> bool {
    matches!(network, IpNetwork::V4(address) if address.prefix() == 16 && address.ip().is_link_local())
        && row.PrefixOrigin == IpPrefixOriginWellKnown
}

fn verify_tunnel_routes(
    plan: &WindowsWireguardInterfacePlan,
    rows: &[MIB_IPFORWARD_ROW2],
    luid: u64,
    automatic_ipv4: &[IpNetwork],
) -> io::Result<()> {
    let mut actual = Vec::new();
    for row in rows
        .iter()
        .filter(|row| unsafe { row.InterfaceLuid.Value } == luid)
    {
        let prefix = destination(row)?;
        if local_route(row, prefix, &plan.addresses, &plan.routes, automatic_ipv4) {
            continue;
        }
        if row.Publish
            || row.Loopback
            || row.ValidLifetime == 0
            || !ip(&row.NextHop)?.is_unspecified()
        {
            return Err(invalid("unsupported route on the WireGuardNT adapter"));
        }
        actual.push(prefix);
    }
    actual.sort_unstable();
    if actual != plan.routes {
        return Err(invalid(
            "WireGuardNT interface routes do not match the operator preset",
        ));
    }
    Ok(())
}

fn local_route(
    row: &MIB_IPFORWARD_ROW2,
    prefix: IpNetwork,
    addresses: &[IpNetwork],
    routes: &[IpNetwork],
    automatic_ipv4: &[IpNetwork],
) -> bool {
    if row.Protocol != MIB_IPPROTO_LOCAL {
        return false;
    }
    let ip = prefix.network();
    ip.is_multicast()
        || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
        || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
        || addresses.iter().chain(automatic_ipv4).any(|address| {
            ip == address.ip() && prefix.prefix() == if ip.is_ipv4() { 32 } else { 128 }
        })
        || automatic_ipv4
            .iter()
            .any(|address| ip == address.network() && prefix.prefix() == address.prefix())
        || directed_broadcast_route(prefix, addresses, routes, automatic_ipv4)
}

fn directed_broadcast_route(
    prefix: IpNetwork,
    addresses: &[IpNetwork],
    routes: &[IpNetwork],
    automatic_ipv4: &[IpNetwork],
) -> bool {
    let IpNetwork::V4(host) = prefix else {
        return false;
    };
    // Windows installs a Local /32 broadcast alongside each configured on-link IPv4 subnet.
    host.prefix() == 32
        && addresses
            .iter()
            .chain(routes)
            .chain(automatic_ipv4)
            .any(|network| {
                matches!(network, IpNetwork::V4(subnet)
                if subnet.prefix() < 31 && subnet.broadcast() == host.ip())
            })
}

fn validate_outer_route(
    rows: &[MIB_IPFORWARD_ROW2],
    endpoint: IpAddr,
    underlay: u64,
) -> io::Result<()> {
    let (family, width) = if endpoint.is_ipv4() {
        (AF_INET, 32)
    } else {
        (AF_INET6, 128)
    };
    let mut matched = false;
    for row in rows {
        if row.DestinationPrefix.PrefixLength != width
            || unsafe { row.DestinationPrefix.Prefix.si_family } != family
            || destination(row)?.network() != endpoint
        {
            continue;
        }
        // A second host route could compete under the driver's rules.
        if matched
            || unsafe { row.InterfaceLuid.Value } != underlay
            || row.Loopback
            || row.ValidLifetime == 0
        {
            return Err(invalid(
                "WireGuardNT peer requires one exact host route on the underlay",
            ));
        }
        matched = true;
    }
    if !matched {
        return Err(invalid(
            "WireGuardNT peer has no exact host route on the underlay",
        ));
    }
    Ok(())
}
fn ip_interface(luid: u64, family: u16) -> io::Result<MIB_IPINTERFACE_ROW> {
    let mut interface = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    };
    check(unsafe { GetIpInterfaceEntry(&mut interface) })?;
    Ok(interface)
}

fn destination(row: &MIB_IPFORWARD_ROW2) -> io::Result<IpNetwork> {
    let address = ip(&row.DestinationPrefix.Prefix)?;
    let prefix = IpNetwork::new(address, row.DestinationPrefix.PrefixLength)
        .map_err(|_| invalid("invalid Windows route prefix"))?;
    if address != prefix.network() {
        return Err(invalid("Windows returned a route with host bits"));
    }
    Ok(prefix)
}

fn ip(sockaddr: &SOCKADDR_INET) -> io::Result<IpAddr> {
    // The address family selects the active member of the Windows union.
    unsafe {
        match sockaddr.si_family {
            AF_INET => Ok(Ipv4Addr::from(sockaddr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Ok(Ipv6Addr::from(sockaddr.Ipv6.sin6_addr.u.Byte).into()),
            _ => Err(invalid("unexpected Windows route address family")),
        }
    }
}

struct AddressTable(NonNull<MIB_UNICASTIPADDRESS_TABLE>);

impl AddressTable {
    fn read() -> io::Result<Self> {
        let mut table = ptr::null_mut();
        check(unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) })?;
        NonNull::new(table)
            .map(Self)
            .ok_or_else(|| invalid("Windows returned no interface address table"))
    }

    fn rows(&self) -> io::Result<&[MIB_UNICASTIPADDRESS_ROW]> {
        // IP Helper owns the backing table and initializes exactly NumEntries rows.
        unsafe {
            let count = (*self.0.as_ptr()).NumEntries as usize;
            if count > MAX_TABLE_ROWS {
                return Err(invalid(
                    "Windows address table exceeds WireGuardNT scope limit",
                ));
            }
            let rows = self
                .0
                .as_ptr()
                .byte_add(offset_of!(MIB_UNICASTIPADDRESS_TABLE, Table))
                .cast::<MIB_UNICASTIPADDRESS_ROW>();
            Ok(std::slice::from_raw_parts(rows, count))
        }
    }
}

impl Drop for AddressTable {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn interface_luid(guid: Uuid) -> io::Result<u64> {
    Ok(unsafe { interface(guid)?.InterfaceLuid.Value })
}
pub(super) fn physical_luid(guid: Uuid) -> io::Result<u64> {
    let row = interface(guid)?;
    if row.OperStatus != IfOperStatusUp || !matches!(row.Type, 6 | 71 | 243 | 244) {
        return Err(invalid(
            "native guard underlay must be an operational Ethernet, Wi-Fi or WWAN interface",
        ));
    }
    Ok(unsafe { row.InterfaceLuid.Value })
}
pub(super) fn forwarding_interface(guid: Uuid, prefix: IpNetwork) -> io::Result<(u64, u32)> {
    let row = interface(guid)?;
    let luid = unsafe { row.InterfaceLuid.Value };
    let family = if prefix.is_ipv4() { AF_INET } else { AF_INET6 };
    if !ip_interface(luid, family)?.ForwardingEnabled {
        return Err(invalid("forwarding must be provisioned by the operator"));
    }
    Ok((luid, row.InterfaceIndex))
}

pub(super) fn verify_forwarding_route(
    rows: &[MIB_IPFORWARD_ROW2],
    prefix: IpNetwork,
    luid: u64,
) -> io::Result<()> {
    if rows.len() > MAX_TABLE_ROWS {
        return Err(invalid(
            "Windows route table exceeds WireGuardNT scope limit",
        ));
    }
    if rows.iter().any(|row| {
        (unsafe { row.InterfaceLuid.Value }) == luid
            && row.ValidLifetime != 0
            && destination(row).is_ok_and(|route| {
                route.prefix() <= prefix.prefix() && route.contains(prefix.network())
            })
    }) {
        return Ok(());
    }
    Err(invalid(
        "forwarding egress has no configured destination route",
    ))
}

pub(super) fn interface_index(guid: Uuid) -> io::Result<u32> {
    Ok(interface(guid)?.InterfaceIndex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn competing_host_route_is_rejected_even_with_different_metrics() {
        let endpoint = "192.0.2.2".parse().unwrap();
        let mut expected = MIB_IPFORWARD_ROW2 {
            InterfaceLuid: NET_LUID_LH { Value: 7 },
            NextHop: crate::tun::sockaddr(Ipv4Addr::UNSPECIFIED.into()),
            ValidLifetime: u32::MAX,
            ..Default::default()
        };
        expected.DestinationPrefix.Prefix = crate::tun::sockaddr(endpoint);
        expected.DestinationPrefix.PrefixLength = 32;
        let competing = MIB_IPFORWARD_ROW2 {
            InterfaceLuid: NET_LUID_LH { Value: 9 },
            Metric: 10,
            ..expected
        };
        assert!(validate_outer_route(&[expected], endpoint, 7).is_ok());
        let gateway = MIB_IPFORWARD_ROW2 {
            NextHop: crate::tun::sockaddr("192.0.2.1".parse().unwrap()),
            ..expected
        };
        assert!(validate_outer_route(&[gateway], endpoint, 7).is_ok());
        assert!(validate_outer_route(&[expected, competing], endpoint, 7).is_err());
        assert!(validate_outer_route(&[competing], endpoint, 7).is_err());
    }

    #[test]
    fn only_local_broadcast_routes_derived_from_configured_subnets_are_ignored() {
        let local = MIB_IPFORWARD_ROW2 {
            Protocol: MIB_IPPROTO_LOCAL,
            ..Default::default()
        };
        let routes = ["198.18.171.0/24".parse().unwrap()];
        let related = "198.18.171.255/32".parse().unwrap();
        let unrelated = "198.18.172.255/32".parse().unwrap();
        assert!(local_route(&local, related, &[], &routes, &[]));
        assert!(!local_route(&local, unrelated, &[], &routes, &[]));
        assert!(!local_route(
            &MIB_IPFORWARD_ROW2::default(),
            related,
            &[],
            &routes,
            &[],
        ));
    }

    #[test]
    fn only_automatic_ipv4_link_local_addresses_and_their_local_routes_are_ignored() {
        let address = "169.254.23.138/16".parse().unwrap();
        let locally_assigned = MIB_UNICASTIPADDRESS_ROW {
            PrefixOrigin: IpPrefixOriginWellKnown,
            ..Default::default()
        };
        assert!(is_automatic_ipv4_link_local(address, &locally_assigned));
        assert!(!is_automatic_ipv4_link_local(
            address,
            &MIB_UNICASTIPADDRESS_ROW::default()
        ));
        let local = MIB_IPFORWARD_ROW2 {
            Protocol: MIB_IPPROTO_LOCAL,
            ..Default::default()
        };
        for route in ["169.254.0.0/16", "169.254.23.138/32", "169.254.255.255/32"] {
            let route = route.parse().unwrap();
            assert!(local_route(&local, route, &[], &[], &[address]));
            assert!(!local_route(&local, route, &[], &[], &[]));
        }
    }

    #[test]
    fn forwarding_route_must_cover_the_site_on_its_configured_interface() {
        for (site, route) in [
            ("192.0.2.0/25", "192.0.2.0/24"),
            ("2001:db8:20::/64", "2001:db8:20::/56"),
        ] {
            let site: IpNetwork = site.parse().unwrap();
            let route: IpNetwork = route.parse().unwrap();
            let mut expected = MIB_IPFORWARD_ROW2 {
                InterfaceLuid: NET_LUID_LH { Value: 7 },
                ValidLifetime: u32::MAX,
                ..Default::default()
            };
            expected.DestinationPrefix.Prefix = crate::tun::sockaddr(route.network());
            expected.DestinationPrefix.PrefixLength = route.prefix();
            let foreign = MIB_IPFORWARD_ROW2 {
                InterfaceLuid: NET_LUID_LH { Value: 9 },
                ..expected
            };
            let expired = MIB_IPFORWARD_ROW2 {
                ValidLifetime: 0,
                ..expected
            };

            assert!(verify_forwarding_route(&[expected, foreign], site, 7).is_ok());
            assert!(verify_forwarding_route(&[foreign, expired], site, 7).is_err());
        }
    }
}
