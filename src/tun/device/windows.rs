use std::{
    io,
    net::IpAddr,
    num::NonZeroU16,
    os::windows::io::BorrowedHandle,
    path::Path,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use ipnetwork::IpNetwork;
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NOT_FOUND, ERROR_SUCCESS},
    NetworkManagement::IpHelper::{
        CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
    },
    Networking::WinSock::{
        AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IpDadStatePreferred,
        SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
    },
};
use wintun_bindings::{Adapter, Session};

use crate::{
    config::tun::TunRecord,
    ip_stack::{packet::PacketBuffer, packet_io::PacketIo, wake::WakeReceiver},
};

const RING_CAPACITY: u32 = 2 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceConfig {
    name: String,
    pub(crate) networks: Vec<IpNetwork>,
    mtu: u16,
    managed: bool,
    borrowed: Option<uuid::Uuid>,
}

impl DeviceConfig {
    pub(crate) fn for_service(networks: Vec<IpNetwork>, mtu: u16) -> io::Result<Self> {
        validate_device_networks(&networks)?;
        if !(1..=2).contains(&networks.len()) || !(1280..u16::MAX).contains(&mtu) {
            return Err(invalid("Invalid Windows service adapter addresses or MTU"));
        }
        Ok(Self {
            name: "BlazeCore Service".into(),
            networks,
            mtu,
            managed: true,
            borrowed: None,
        })
    }

    pub(crate) fn mtu(&self) -> u16 {
        self.mtu
    }

    pub(crate) fn new<R, D>(config: &TunRecord<R, D>) -> io::Result<Self> {
        if config.device_fd.is_some() || config.packet_information == Some(true) {
            return Err(invalid(
                "Wintun expects unframed packets and creates its own device",
            ));
        }
        if config.destination.is_some() {
            return Err(invalid("Windows TUN does not use the destination field"));
        }
        if config.segmentation_offload == Some(true) {
            return Err(invalid("Wintun does not support TCP segmentation offload"));
        }
        let name = config.device_name.as_deref().unwrap_or("BlazeCore");
        if name.trim().is_empty() || name.contains('\0') || name.encode_utf16().count() >= 256 {
            return Err(invalid("invalid Windows TUN device name"));
        }
        let networks = device_networks(config)?;
        if config.mtu < 1280 {
            return Err(invalid("Windows TUN MTU must be at least 1280"));
        }
        Ok(Self {
            name: name.into(),
            networks,
            mtu: config.mtu,
            managed: config.auto_route,
            borrowed: None,
        })
    }

    pub(crate) fn for_packet_bridge(
        config: &crate::config::ResolvedTunConfig,
        guid: uuid::Uuid,
    ) -> io::Result<Self> {
        if config.device_fd.is_some()
            || config.packet_information == Some(true)
            || config.destination.is_some()
            || config.address.is_some()
            || config.netmask.is_some()
            || config.has_managed_options()
        {
            return Err(invalid(
                "a borrowed Wintun bridge uses the operator's interface settings",
            ));
        }
        let name = config
            .device_name
            .clone()
            .ok_or_else(|| invalid("packet bridge requires a Wintun name"))?;
        Ok(Self {
            name,
            networks: Vec::new(),
            mtu: config.mtu,
            managed: false,
            borrowed: Some(guid),
        })
    }
}

fn device_networks<R, D>(config: &TunRecord<R, D>) -> io::Result<Vec<IpNetwork>> {
    let networks = if !config.addresses.is_empty() {
        if config.address.is_some() || config.netmask.is_some() {
            return Err(invalid(
                "Windows TUN cannot combine addresses with address or netmask",
            ));
        }
        config.addresses.clone()
    } else if config.auto_route {
        return Err(invalid(
            "Windows auto_route requires addresses in CIDR notation",
        ));
    } else {
        let address = config
            .address
            .ok_or_else(|| invalid("Windows TUN requires an address"))?;
        vec![network(address, config.netmask)?]
    };
    validate_device_networks(&networks)?;
    Ok(networks)
}

fn validate_device_networks(networks: &[IpNetwork]) -> io::Result<()> {
    let mut families = [false; 2];
    for network in networks {
        let address = network.ip();
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address != address.to_canonical()
        {
            return Err(invalid("Windows TUN requires a unicast interface address"));
        }
        if std::mem::replace(&mut families[usize::from(address.is_ipv6())], true) {
            return Err(invalid("Windows TUN accepts one address per IP family"));
        }
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn network(address: IpAddr, mask: Option<IpAddr>) -> io::Result<IpNetwork> {
    match mask {
        Some(mask) => IpNetwork::with_netmask(address, mask),
        None => IpNetwork::new(address, if address.is_ipv4() { 24 } else { 64 }),
    }
    .map_err(|_| invalid("invalid Windows TUN address or netmask"))
}

#[derive(Clone)]
pub(crate) struct WindowsPacketIo(Arc<Session>);

impl WindowsPacketIo {
    pub(crate) fn open(config: DeviceConfig) -> io::Result<Self> {
        let executable = std::env::current_exe()?;
        Self::open_with_driver(config, &executable.with_file_name("wintun.dll"))
    }

    #[cfg(test)]
    pub(crate) fn open_for_test(config: DeviceConfig) -> io::Result<Self> {
        Self::open_with_driver(config, &test_driver_path())
    }

    fn open_with_driver(config: DeviceConfig, dll: &Path) -> io::Result<Self> {
        if !dll.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "wintun.dll is required beside blazecore.exe",
            ));
        }
        // Use the packaged driver from the executable directory.
        let wintun = unsafe { wintun_bindings::load_from_path(dll) }?;
        if let Some(guid) = config.borrowed {
            let adapter = Adapter::open(&wintun, &config.name)?;
            verify_borrowed(&adapter, guid, config.mtu)?;
            return Ok(Self(adapter.start_session(RING_CAPACITY)?));
        }
        let adapter = Adapter::create(&wintun, &config.name, "BlazeCore", None)?;
        adapter.set_mtu(usize::from(config.mtu))?;
        let session = adapter.start_session(RING_CAPACITY)?;
        for network in config.networks {
            // In managed mode only the adapter address exists before the stack is ready.
            let network = if config.managed {
                IpNetwork::from(network.ip())
            } else {
                network
            };
            configure_address(&adapter, network)?;
        }
        Ok(Self(session))
    }

    pub(crate) fn interface_luid(
        &self,
    ) -> windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH {
        self.0.get_adapter().get_luid()
    }

    pub(crate) fn interface_index(&self) -> io::Result<u32> {
        Ok(self.0.get_adapter().get_adapter_index()?)
    }

    pub(crate) fn send(&self, bytes: &[u8]) -> io::Result<bool> {
        if bytes.is_empty() {
            return Ok(false);
        }
        let len = u16::try_from(bytes.len()).map_err(|_| invalid("Wintun packet is too large"))?;
        let mut packet = match self.0.allocate_send_packet(len) {
            Ok(packet) => packet,
            Err(error) => {
                let error = io::Error::from(error);
                if error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) {
                    return Ok(false);
                }
                return Err(error);
            }
        };
        packet.bytes_mut().copy_from_slice(bytes);
        self.0.send_packet(packet);
        Ok(true)
    }
}

fn verify_borrowed(adapter: &Adapter, guid: uuid::Uuid, mtu: u16) -> io::Result<()> {
    use windows_sys::{
        Win32::NetworkManagement::{IpHelper::ConvertInterfaceGuidToLuid, Ndis::NET_LUID_LH},
        core::GUID,
    };
    let expected = GUID::from_u128(guid.as_u128());
    let mut luid = NET_LUID_LH::default();
    let result = unsafe { ConvertInterfaceGuidToLuid(&expected, &mut luid) };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    if unsafe { luid.Value != adapter.get_luid().Value } || adapter.get_mtu()? != usize::from(mtu) {
        return Err(invalid(
            "Wintun bridge GUID or MTU does not match the operator preset",
        ));
    }
    Ok(())
}

impl PacketIo for WindowsPacketIo {
    fn receive(&mut self) -> io::Result<Option<PacketBuffer>> {
        Ok(self
            .0
            .try_receive()?
            .map(|packet| PacketBuffer::copy_from_slice(packet.bytes())))
    }

    fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        self.send(packet).map(|_| ())
    }

    fn send_stack(&self, packet: &mut [u8], _segment_size: Option<NonZeroU16>) -> io::Result<bool> {
        self.send(packet)
    }

    fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize> {
        None
    }

    fn wait(&self, wake: &WakeReceiver, delay: Option<Duration>) -> io::Result<bool> {
        let event = self.0.get_read_wait_event()?.0;
        if event.is_null() {
            return Err(io::Error::other("Wintun returned no read event"));
        }
        // The session owns its read event and outlives this wait.
        wake.wait_with(unsafe { BorrowedHandle::borrow_raw(event) }, delay)
    }
}

fn configure_address(adapter: &Adapter, network: IpNetwork) -> io::Result<()> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = adapter.get_luid();
    row.Address = sockaddr(network.ip());
    row.OnLinkPrefixLength = network.prefix();
    // Windows 10 and later can use this address while duplicate detection runs.
    row.DadState = IpDadStatePreferred;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match unsafe { CreateUnicastIpAddressEntry(&row) } {
            ERROR_SUCCESS => return Ok(()),
            ERROR_NOT_FOUND if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(25))
            }
            error => return Err(io::Error::from_raw_os_error(error as i32)),
        }
    }
}

pub(crate) fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_support::from_yaml;

    #[test]
    fn manual_tun_configuration_preserves_ipv4_and_ipv6_prefixes() {
        let cases = [
            (
                "address: 192.0.2.17\nnetmask: 255.255.255.240",
                "192.0.2.17/28",
            ),
            (
                "address: 2001:db8::17\nnetmask: 'ffff:ffff:ffff:ffff:ffff::'",
                "2001:db8::17/80",
            ),
            ("address: 2001:db8::17", "2001:db8::17/64"),
        ];
        for (yaml, expected) in cases {
            let config: crate::config::ResolvedTunConfig = from_yaml(yaml).unwrap();
            let config = DeviceConfig::new(&config).unwrap();
            assert_eq!(config.name, "BlazeCore");
            let network = config.networks[0];
            assert_eq!(network, expected.parse().unwrap());
            let address = sockaddr(network.ip());
            match network.ip() {
                IpAddr::V4(ip) => {
                    assert_eq!(unsafe { address.si_family }, AF_INET);
                    assert_eq!(
                        unsafe { address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes(),
                        ip.octets()
                    );
                }
                IpAddr::V6(ip) => {
                    assert_eq!(unsafe { address.si_family }, AF_INET6);
                    assert_eq!(unsafe { address.Ipv6.sin6_addr.u.Byte }, ip.octets());
                }
            }
        }
    }

    #[test]
    fn manual_tun_accepts_both_address_families_on_one_adapter() {
        let config: crate::config::ResolvedTunConfig =
            from_yaml("addresses: [192.0.2.17/28, '2001:db8::17/80']").unwrap();
        let device = DeviceConfig::new(&config).unwrap();
        assert!(!device.managed);
        assert_eq!(
            device.networks,
            [
                "192.0.2.17/28".parse::<IpNetwork>().unwrap(),
                "2001:db8::17/80".parse::<IpNetwork>().unwrap(),
            ]
        );
    }

    #[test]
    fn manual_tun_configuration_rejects_invalid_device_settings() {
        for invalid in [
            "device_fd: 12",
            "packet_information: true",
            "segmentation_offload: true",
            "device_name: ''",
            "destination: 192.0.2.1",
            "netmask: 'ffff:ffff:ffff:ffff::'",
            "netmask: 255.255.0.255",
            "addresses: ['2001:db8::17/80']",
            "mtu: 1000",
        ] {
            let config: crate::config::ResolvedTunConfig =
                from_yaml(&format!("address: 192.0.2.17\n{invalid}")).unwrap();
            assert_eq!(
                DeviceConfig::new(&config).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for address in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "::ffff:192.0.2.1"] {
            let config: crate::config::ResolvedTunConfig =
                from_yaml(&format!("address: '{address}'")).unwrap();
            assert_eq!(
                DeviceConfig::new(&config).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod acceptance;

#[cfg(test)]
fn test_driver_path() -> std::path::PathBuf {
    // Cargo puts its library test binary under the profile's deps subdirectory.
    std::env::current_exe()
        .unwrap()
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .join("wintun.dll")
}
