use std::{io, net::IpAddr, num::NonZeroU32, ptr::NonNull};

use ipnetwork::IpNetwork;
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS,
    },
    NetworkManagement::{
        IpHelper::{
            CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetBestInterfaceEx,
            GetIpForwardEntry2, GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpForwardEntry,
            MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_NETMGMT},
};

use crate::tun::sockaddr;

#[derive(Default)]
pub(super) struct CaptureRoutes(Vec<Route>);

struct Route {
    row: MIB_IPFORWARD_ROW2,
    owned: bool,
}

impl CaptureRoutes {
    pub(super) fn install(&mut self, luid: NET_LUID_LH, prefixes: &[IpNetwork]) -> io::Result<()> {
        for prefix in prefixes {
            let row = route_row(luid, *prefix);
            match unsafe { CreateIpForwardEntry2(&row) } {
                ERROR_SUCCESS => self.0.push(Route { row, owned: true }),
                ERROR_OBJECT_ALREADY_EXISTS => {
                    // The address itself may already supply the connected route.
                    let mut existing = row;
                    check(unsafe { GetIpForwardEntry2(&mut existing) })?;
                    self.0.push(Route { row, owned: false });
                }
                error => return check(error),
            }
        }
        Ok(())
    }

    pub(super) fn exists(&self) -> io::Result<()> {
        for route in &self.0 {
            let mut row = route.row;
            check(unsafe { GetIpForwardEntry2(&mut row) })?;
            if route.owned && !same_route_settings(&route.row, &row) {
                return Err(io::Error::other("a Windows TUN capture route was modified"));
            }
        }
        Ok(())
    }

    pub(super) fn clear(&mut self) -> io::Result<()> {
        let mut first_error = None;
        for route in std::mem::take(&mut self.0).into_iter().rev() {
            if route.owned
                && let Err(error) = remove_owned_route(route.row)
            {
                first_error.get_or_insert(error);
                self.0.push(route);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl Drop for CaptureRoutes {
    fn drop(&mut self) {
        if let Err(error) = self.clear() {
            log::warn!("Failed to remove Windows TUN routes: {error}");
        }
    }
}

fn remove_owned_route(route: MIB_IPFORWARD_ROW2) -> io::Result<()> {
    let mut row = route;
    match unsafe { GetIpForwardEntry2(&mut row) } {
        ERROR_SUCCESS if same_route_settings(&route, &row) => {
            let result = unsafe { DeleteIpForwardEntry2(&route) };
            if !missing(result) {
                check(result)?;
            }
        }
        result if result != ERROR_SUCCESS && !missing(result) => return check(result),
        _ => {}
    }
    Ok(())
}

fn same_route_settings(left: &MIB_IPFORWARD_ROW2, right: &MIB_IPFORWARD_ROW2) -> bool {
    left.Metric == right.Metric && left.Protocol == right.Protocol
}

fn missing(status: u32) -> bool {
    matches!(status, ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND)
}

fn route_row(luid: NET_LUID_LH, prefix: IpNetwork) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix = sockaddr(prefix.network());
    row.DestinationPrefix.PrefixLength = prefix.prefix();
    row.NextHop = sockaddr(if prefix.is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    });
    row.SitePrefixLength = prefix.prefix();
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Metric = 0;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row.Loopback = false;
    row.AutoconfigureAddress = false;
    row.Publish = false;
    row.Immortal = true;
    row
}

pub(super) fn best_interface(address: IpAddr) -> io::Result<NonZeroU32> {
    let address = socket2::SockAddr::from(std::net::SocketAddr::new(address, 0));
    let mut index = 0;
    check(unsafe { GetBestInterfaceEx(address.as_ptr().cast(), &mut index) })?;
    NonZeroU32::new(index).ok_or_else(|| io::Error::other("Windows returned no route interface"))
}

pub(super) fn default_interfaces(
    excluded: Option<NonZeroU32>,
) -> io::Result<[Option<NonZeroU32>; 2]> {
    let table = RouteTable::read()?;
    let mut best = [None::<(u32, NonZeroU32)>; 2];
    for row in table.rows() {
        let Some((ipv6, index, metric)) = default_candidate(row, excluded) else {
            continue;
        };
        let slot = &mut best[usize::from(ipv6)];
        if slot.is_none_or(|previous| (metric, index) < previous) {
            *slot = Some((metric, index));
        }
    }
    Ok(best.map(|entry| entry.map(|(_, index)| index)))
}

fn default_candidate(
    route: &MIB_IPFORWARD_ROW2,
    excluded: Option<NonZeroU32>,
) -> Option<(bool, NonZeroU32, u32)> {
    let index = NonZeroU32::new(route.InterfaceIndex)?;
    if route.DestinationPrefix.PrefixLength != 0 || Some(index) == excluded {
        return None;
    }
    let family = unsafe { route.DestinationPrefix.Prefix.si_family };
    let ipv6 = match family {
        AF_INET => false,
        AF_INET6 => true,
        _ => return None,
    };
    let mut interface = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: route.InterfaceLuid,
        ..Default::default()
    };
    let result = unsafe { GetIpInterfaceEntry(&mut interface) };
    (result == ERROR_SUCCESS && interface.Connected && !interface.DisableDefaultRoutes).then_some((
        ipv6,
        index,
        route.Metric.saturating_add(interface.Metric),
    ))
}

pub(super) struct RouteTable(Option<NonNull<MIB_IPFORWARD_TABLE2>>);

impl RouteTable {
    pub(super) fn read() -> io::Result<Self> {
        let mut pointer = std::ptr::null_mut();
        let result = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut pointer) };
        if !missing(result) {
            check(result)?;
        }
        Ok(Self(NonNull::new(pointer)))
    }

    pub(super) fn rows(&self) -> &[MIB_IPFORWARD_ROW2] {
        let Some(table) = self.0 else { return &[] };
        // This API allocates a variable-length table with NumEntries initialized rows.
        unsafe {
            let count = (*table.as_ptr()).NumEntries as usize;
            let entries = table
                .as_ptr()
                .byte_add(std::mem::offset_of!(MIB_IPFORWARD_TABLE2, Table))
                .cast::<MIB_IPFORWARD_ROW2>();
            std::slice::from_raw_parts(entries, count)
        }
    }
}

impl Drop for RouteTable {
    fn drop(&mut self) {
        if let Some(table) = self.0 {
            unsafe { FreeMibTable(table.as_ptr().cast()) };
        }
    }
}

pub(super) fn check(result: u32) -> io::Result<()> {
    if result == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_rows_are_local_to_the_adapter_and_never_advertised() {
        for (prefix, family) in [("203.0.113.128/25", AF_INET), ("2001:db8::/64", AF_INET6)] {
            let network: IpNetwork = prefix.parse().unwrap();
            let row = route_row(NET_LUID_LH { Value: 42 }, network);
            assert_eq!(unsafe { row.InterfaceLuid.Value }, 42);
            assert_eq!(unsafe { row.DestinationPrefix.Prefix.si_family }, family);
            assert_eq!(unsafe { row.NextHop.si_family }, family);
            assert_eq!(row.DestinationPrefix.PrefixLength, network.prefix());
            assert!(!row.Loopback && !row.AutoconfigureAddress && !row.Publish);
            assert_eq!(row.Metric, 0);
        }
    }

    #[test]
    fn native_table_contains_loopback_and_excludes_the_requested_default() {
        let loopback = best_interface(std::net::Ipv4Addr::LOCALHOST.into()).unwrap();
        let table = RouteTable::read().unwrap();
        assert!(
            table
                .rows()
                .iter()
                .any(|entry| entry.InterfaceIndex == loopback.get())
        );
        let defaults = default_interfaces(None).unwrap();
        for index in defaults.into_iter().flatten() {
            let remaining = default_interfaces(Some(index)).unwrap();
            assert!(!remaining.contains(&Some(index)));
        }
    }
}
