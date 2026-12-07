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
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_LOCAL, SOCKADDR_INET},
    },
    core::GUID,
};

use crate::config::windows_wireguard::WindowsWireguardPlan;

use super::super::routes::{RouteTable, check};

const MAX_TABLE_ROWS: usize = 4096;

pub(super) fn adapter_identity(plan: &WindowsWireguardPlan) -> io::Result<u64> {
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

pub(super) fn verify(plan: &WindowsWireguardPlan, luid: u64) -> io::Result<()> {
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
    verify_addresses(plan, luid)?;
    let routes = RouteTable::read()?;
    let rows = routes.rows();
    if rows.len() > MAX_TABLE_ROWS {
        return Err(invalid(
            "Windows route table exceeds WireGuardNT scope limit",
        ));
    }
    verify_tunnel_routes(plan, rows, luid)?;
    reject_competing_routes(rows, luid, &plan.routes)?;
    validate_outer_route(rows, plan.endpoint.ip(), underlay_luid)
}

fn verify_addresses(plan: &WindowsWireguardPlan, luid: u64) -> io::Result<()> {
    let table = AddressTable::read()?;
    let mut actual = Vec::new();
    for row in table.rows()? {
        if unsafe { row.InterfaceLuid.Value } != luid {
            continue;
        }
        let address = ip(&row.Address)?;
        // Windows assigns an automatic IPv6 link-local address to the interface.
        if matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local()) {
            continue;
        }
        actual.push(
            IpNetwork::new(address, row.OnLinkPrefixLength)
                .map_err(|_| invalid("invalid WireGuardNT interface address prefix"))?,
        );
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
        if row.NlMtu != u32::from(plan.mtu) || row.ForwardingEnabled {
            return Err(invalid(
                "WireGuardNT interface MTU or forwarding state does not match",
            ));
        }
    }
    Ok(())
}

fn verify_tunnel_routes(
    plan: &WindowsWireguardPlan,
    rows: &[MIB_IPFORWARD_ROW2],
    luid: u64,
) -> io::Result<()> {
    let mut actual = Vec::new();
    for row in rows
        .iter()
        .filter(|row| unsafe { row.InterfaceLuid.Value } == luid)
    {
        let prefix = destination(row)?;
        if local_route(row, prefix, &plan.addresses) {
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

fn reject_competing_routes(
    rows: &[MIB_IPFORWARD_ROW2],
    tunnel: u64,
    protected: &[IpNetwork],
) -> io::Result<()> {
    for row in rows
        .iter()
        .filter(|row| unsafe { row.InterfaceLuid.Value } != tunnel)
    {
        let family = unsafe { row.DestinationPrefix.Prefix.si_family };
        let mut candidates = protected
            .iter()
            .filter(|network| {
                let expected_family = if network.is_ipv4() { AF_INET } else { AF_INET6 };
                family == expected_family && network.prefix() <= row.DestinationPrefix.PrefixLength
            })
            .peekable();
        if candidates.peek().is_none() {
            continue;
        }
        let address = destination(row)?.network();
        if candidates.any(|network| network.contains(address)) {
            return Err(invalid(
                "Windows has a competing protected WireGuardNT route",
            ));
        }
    }
    Ok(())
}

fn local_route(row: &MIB_IPFORWARD_ROW2, prefix: IpNetwork, addresses: &[IpNetwork]) -> bool {
    if row.Protocol != MIB_IPPROTO_LOCAL {
        return false;
    }
    let ip = prefix.network();
    ip.is_multicast()
        || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
        || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
        || addresses.iter().any(|address| {
            ip == address.ip() && prefix.prefix() == if ip.is_ipv4() { 32 } else { 128 }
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
            || !ip(&row.NextHop)?.is_unspecified()
        {
            return Err(invalid(
                "WireGuardNT peer requires one on-link host route on the underlay",
            ));
        }
        matched = true;
    }
    if !matched {
        return Err(invalid(
            "WireGuardNT peer has no on-link host route on the underlay",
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

#[cfg(test)]
mod tests {
    use super::*;

    fn route(prefix: &str, luid: u64) -> MIB_IPFORWARD_ROW2 {
        let prefix: IpNetwork = prefix.parse().unwrap();
        let mut row = MIB_IPFORWARD_ROW2 {
            InterfaceLuid: NET_LUID_LH { Value: luid },
            Metric: 500,
            ..Default::default()
        };
        row.DestinationPrefix.Prefix = crate::tun::sockaddr(prefix.network());
        row.DestinationPrefix.PrefixLength = prefix.prefix();
        row
    }

    #[test]
    fn equal_or_more_specific_protected_routes_on_other_interfaces_are_rejected() {
        for (protected, narrower, broader, disjoint) in [
            (
                "198.51.100.0/24",
                "198.51.100.5/32",
                "198.51.0.0/16",
                "198.51.101.0/24",
            ),
            ("fd77:1::/64", "fd77:1::5/128", "fd77::/16", "fd77:2::/64"),
        ] {
            let owned = route(protected, 7);
            let routes = [protected.parse().unwrap()];
            assert!(
                reject_competing_routes(
                    &[owned, route(broader, 9), route(disjoint, 9)],
                    7,
                    &routes
                )
                .is_ok()
            );
            for other in [protected, narrower] {
                let mut competing = route(other, 9);
                assert!(reject_competing_routes(&[owned, competing], 7, &routes).is_err());
                // A route that delivers locally also takes traffic out of the tunnel.
                competing.Loopback = true;
                competing.Protocol = MIB_IPPROTO_LOCAL;
                assert!(reject_competing_routes(&[owned, competing], 7, &routes).is_err());
            }
        }
    }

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
        assert!(validate_outer_route(&[expected, competing], endpoint, 7).is_err());
        assert!(validate_outer_route(&[competing], endpoint, 7).is_err());
    }
}
