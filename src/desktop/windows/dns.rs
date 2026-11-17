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
        let set =
            unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, SetDns>(export) };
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

impl Drop for AdapterDns {
    fn drop(&mut self) {
        if let Err(error) = self.clear() {
            log::warn!("Failed to clear Windows TUN adapter DNS: {error}");
        }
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use windows_sys::Win32::Foundation::{ERROR_BUSY, ERROR_SUCCESS};

    use super::*;

    static WRITES: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

    unsafe extern "system" fn clear_servers(
        _: GUID,
        settings: *const DNS_INTERFACE_SETTINGS,
    ) -> u32 {
        let settings = unsafe { &*settings };
        let ipv6 = settings.Flags & u64::from(DNS_SETTING_IPV6) != 0;
        let attempt = WRITES[usize::from(ipv6)].fetch_add(1, Ordering::Relaxed);
        if !ipv6 && attempt == 0 {
            ERROR_BUSY
        } else {
            ERROR_SUCCESS
        }
    }

    #[test]
    fn dropping_the_adapter_dns_retries_only_the_family_that_failed_to_clear() {
        let mut dns = AdapterDns {
            set: clear_servers,
            luid: NET_LUID_LH::default(),
            guid: GUID::default(),
            installed: [true, true],
        };
        assert_eq!(
            dns.clear().unwrap_err().raw_os_error(),
            Some(ERROR_BUSY as i32)
        );
        assert_eq!(dns.installed, [true, false]);
        drop(dns);
        assert_eq!(WRITES[0].load(Ordering::Relaxed), 2);
        assert_eq!(WRITES[1].load(Ordering::Relaxed), 1);
    }
}
