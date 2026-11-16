use std::{io, net::IpAddr};

use windows_sys::{
    Win32::{
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS,
                DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
                GetIpInterfaceEntry, MIB_IPINTERFACE_ROW, SetIpInterfaceEntry,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{AF_INET, AF_INET6},
        System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
    },
    core::GUID,
};

use super::routes::check;

type SetDns = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;

pub(super) struct AdapterDns {
    set: SetDns,
    luid: NET_LUID_LH,
    guid: GUID,
    installed: [bool; 2],
}

impl AdapterDns {
    pub(super) fn new(luid: NET_LUID_LH) -> io::Result<Self> {
        // IP Helper is already linked by the route and interface calls.
        let name: Vec<u16> = "iphlpapi.dll".encode_utf16().chain([0]).collect();
        let module = unsafe { GetModuleHandleW(name.as_ptr()) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let export = unsafe { GetProcAddress(module, c"SetInterfaceDnsSettings".as_ptr().cast()) }
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Windows adapter DNS requires Windows 10 version 2004 or later",
                )
            })?;
        // The function uses the documented IP Helper ABI and the module remains loaded.
        let set = unsafe { std::mem::transmute::<_, SetDns>(export) };
        let mut guid = GUID::default();
        check(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) })?;
        Ok(Self {
            set,
            luid,
            guid,
            installed: [false; 2],
        })
    }

    pub(super) fn install(&mut self, servers: &[IpAddr]) -> io::Result<()> {
        for &ip in servers {
            let ipv6 = ip.is_ipv6();
            prefer_adapter(self.luid, ipv6)?;
            let mut address: Vec<u16> = ip.to_string().encode_utf16().chain([0]).collect();
            self.write(ipv6, &mut address)?;
            self.installed[usize::from(ipv6)] = true;
        }
        Ok(())
    }

    pub(super) fn clear(&mut self) -> io::Result<()> {
        let mut first = None;
        for ipv6 in [false, true] {
            let family = usize::from(ipv6);
            if self.installed[family] {
                match self.write(ipv6, &mut [0]) {
                    Ok(()) => self.installed[family] = false,
                    Err(error) => {
                        first.get_or_insert(error);
                    }
                }
            }
        }
        first.map_or(Ok(()), Err)
    }

    fn write(&self, ipv6: bool, nameserver: &mut [u16]) -> io::Result<()> {
        let flags = DNS_SETTING_NAMESERVER | if ipv6 { DNS_SETTING_IPV6 } else { 0 };
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(flags),
            NameServer: nameserver.as_mut_ptr(),
            ..Default::default()
        };
        check(unsafe { (self.set)(self.guid, &settings) })
    }
}

fn prefer_adapter(luid: NET_LUID_LH, ipv6: bool) -> io::Result<()> {
    let mut interface = MIB_IPINTERFACE_ROW {
        Family: if ipv6 { AF_INET6 } else { AF_INET },
        InterfaceLuid: luid,
        ..Default::default()
    };
    check(unsafe { GetIpInterfaceEntry(&mut interface) })?;
    interface.UseAutomaticMetric = false;
    interface.Metric = 1;
    check(unsafe { SetIpInterfaceEntry(&mut interface) })
}
