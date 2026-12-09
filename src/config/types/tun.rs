//! TUN device configuration types.
//!
//! TUN (network TUNnel) devices are virtual network interfaces that operate at
//! the IP layer (Layer 3). Unlike regular server configs that bind to a
//! TCP/UDP port, TUN servers receive raw IP packets from applications.
//!
//! # Platform Differences
//!
//! - **Linux**: Creates a new TUN device with the specified name and address.
//!   Requires root privileges or `CAP_NET_ADMIN` capability.
//!
//! - **Android**: Requires a file descriptor from `VpnService.Builder.establish()`.
//!   The VPN configuration (routes, DNS, etc.) is handled by the Android VpnService.
//!
//! - **iOS**: Requires a file descriptor from `NEPacketTunnelProvider.packetFlow`.
//!   Use `packet_information: true` if using the socket FD directly.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::option_util::NoneOrSome;

pub use crate::resources::PacketResourceLimits as TunResourceLimits;

use super::common::default_true;
use super::dns::DnsConfig;
use super::rules::RuleConfig;
use super::selection::ConfigSelection;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LinuxTunOptions {
    pub table: u32,
    pub rule_priority: u32,
    pub capture_mark: u32,
    pub bypass_mark: u32,
    pub mark_mask: u32,
}

impl Default for LinuxTunOptions {
    fn default() -> Self {
        Self {
            table: 12000,
            rule_priority: 12000,
            capture_mark: 0x20000000,
            bypass_mark: 0x40000000,
            mark_mask: 0x60000000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_admission_is_unlimited_by_default() {
        let limits: TunResourceLimits = serde_yaml::from_str("{}").unwrap();
        limits.validate().unwrap();
        assert_eq!(limits.tcp_buffer_size, 128 * 1024);
        assert_eq!(limits.tcp_connection_limit(), None);
        assert_eq!(limits.max_udp_sessions, None);
        assert_eq!(limits.max_udp_destinations, None);
        assert_eq!(limits.max_udp_destinations_per_session, None);
        assert_eq!(limits.max_udp_queued_bytes, None);
    }

    #[test]
    fn tun_buffer_default_applies_to_omitted_and_partial_limits() {
        for yaml in [
            "{}",
            "resource_limits: {}",
            "resource_limits: {max_tcp_connections: 9}",
        ] {
            let config: TunConfig = serde_yaml::from_str(yaml).unwrap();
            assert_eq!(config.resource_limits.tcp_buffer_size, 128 * 1024);
            config.resource_limits.validate().unwrap();
        }
        let config: TunConfig =
            serde_yaml::from_str("resource_limits: {tcp_memory_bytes: 131072}").unwrap();
        assert!(config.resource_limits.validate().is_err());
        let config: TunConfig = serde_yaml::from_str(
            "resource_limits: {tcp_buffer_size: 32768, tcp_memory_bytes: 131072}",
        )
        .unwrap();
        config.resource_limits.validate().unwrap();
        assert_eq!(config.resource_limits.tcp_buffer_size, 32 * 1024);
        assert_eq!(config.resource_limits.tcp_connection_limit(), Some(1));
    }
}

fn default_mtu() -> u16 {
    // Platform-specific MTU defaults based on sing-box research:
    // - iOS Network Extension: 4064 max (4096 - 32 byte UTUN_IF_HEADROOM_SIZE)
    //   Performance drops significantly above this value
    // - Android: 9000 (some devices report ENOBUFS with 65535)
    // - Other platforms: 1500 (standard Ethernet MTU)
    #[cfg(target_os = "ios")]
    return 4064;
    #[cfg(target_os = "android")]
    return 9000;
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    return 1500;
}

/// TUN device server configuration.
///
/// This is a top-level config type (not nested under ServerConfig) because TUN
/// devices are fundamentally different from TCP/UDP servers:
/// - No bind address (binds to a virtual network device, not a socket)
/// - No transport layer (receives raw IP packets)
/// - Platform-specific device creation (Linux name/address vs iOS/Android raw_fd)
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[serde(bound(deserialize = "R: Deserialize<'de>, D: Deserialize<'de>"))]
pub struct TunRecord<R, D> {
    #[serde(default, skip_serializing_if = "TunStack::is_flow")]
    pub stack: TunStack,
    /// Source networks owned by this raw-IP attachment, including LANs behind a router.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_prefixes: Vec<ipnetwork::IpNetwork>,
    /// Destinations classified into the raw packet plane on a hybrid attachment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_destinations: Vec<ipnetwork::IpNetwork>,
    /// Packet routing rules for the raw side of a hybrid attachment.
    #[serde(default, skip_serializing_if = "NoneOrSome::is_unspecified")]
    pub packet_rules: NoneOrSome<R>,
    #[serde(default, skip_serializing_if = "super::common::is_false")]
    pub auto_route: bool,
    #[serde(default, skip_serializing_if = "super::common::is_false")]
    pub auto_redirect: bool,
    /// Defaults to true in managed mode. False leaves host resolver settings untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_dns: Option<bool>,
    /// Dual-stack interface CIDRs for managed mode, separate from manual device configuration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<ipnetwork::IpNetwork>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_address: Vec<ipnetwork::IpNetwork>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_exclude_address: Vec<ipnetwork::IpNetwork>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap_dns: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<LinuxTunOptions>,
    /// Intercepts captured TCP/UDP DNS independently of synthetic addressing.
    /// Omitted follows the selected fake-IP policy for unmanaged TUNs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_hijack: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "super::common::is_false")]
    pub sniff: bool,
    /// Automatic for owned Linux devices. False disables TCPv4 transmit offload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segmentation_offload: Option<bool>,
    #[serde(default)]
    pub resource_limits: TunResourceLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_information: Option<bool>,
    /// TUN device name (Linux only, e.g., "tun0").
    /// Ignored on iOS/Android where the device is provided via device_fd.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,

    /// Raw file descriptor for the TUN device (iOS/Android).
    /// - **Android**: from `VpnService.Builder.establish()`
    /// - **iOS**: legacy descriptor-based embedding
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_fd: Option<i32>,

    /// TUN device IP address (e.g., "10.0.0.1").
    /// - **Linux**: Sets the device's IP address
    /// - **iOS/Android**: Informational only (address is set by VPN service)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,

    /// TUN device netmask (e.g., "255.255.255.0").
    /// - **Linux**: Sets the device's netmask
    /// - **iOS/Android**: Informational only
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netmask: Option<IpAddr>,

    /// TUN device destination/gateway (Linux only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<IpAddr>,

    /// MTU size for the TUN interface.
    /// Default: 1500
    #[serde(default = "default_mtu")]
    pub mtu: u16,

    /// Enable TCP connection handling.
    /// Default: true
    #[serde(default = "default_true")]
    pub tcp_enabled: bool,

    /// Enable UDP packet handling.
    /// Default: true
    #[serde(default = "default_true")]
    pub udp_enabled: bool,

    /// Enable ICMP (ping) handling.
    /// Note: ICMP requires TCP to be enabled as well.
    /// Default: true
    #[serde(default = "default_true")]
    pub icmp_enabled: bool,

    /// Routing rules for traffic coming through the TUN device.
    /// Default: Allow all traffic directly
    #[serde(
        alias = "rule",
        default,
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    pub rules: NoneOrSome<R>,

    /// DNS configuration for this TUN server (optional).
    /// Can reference a dns_group by name or specify inline DNS servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<D>,
}

pub type TunConfig = TunRecord<ConfigSelection<RuleConfig>, DnsConfig>;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TunStack {
    #[default]
    Flow,
    RawIp,
    Hybrid,
}

impl TunStack {
    fn is_flow(&self) -> bool {
        *self == Self::Flow
    }

    pub(crate) fn uses_flow(self) -> bool {
        self != Self::RawIp
    }

    pub(crate) fn uses_packets(self) -> bool {
        self != Self::Flow
    }

    pub(crate) fn validate_compiled_support(self) -> std::io::Result<()> {
        if cfg!(all(target_os = "linux", not(feature = "flow-stack"))) && self.uses_flow() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                if self == Self::Hybrid {
                    "TUN stack: hybrid requires the flow-stack Cargo feature"
                } else {
                    "TUN stack: flow requires the flow-stack Cargo feature"
                },
            ));
        }
        Ok(())
    }
}

impl<R, D> TunRecord<R, D> {
    pub(crate) fn auto_dns_enabled(&self) -> bool {
        self.auto_dns.unwrap_or(self.stack.uses_flow())
    }

    pub(crate) fn has_managed_options(&self) -> bool {
        !self.addresses.is_empty() || self.has_network_automation_options()
    }

    pub(crate) fn has_network_automation_options(&self) -> bool {
        self.auto_route
            || self.auto_redirect
            || self.auto_dns.is_some()
            || self.linux.is_some()
            || !self.bootstrap_dns.is_empty()
            || !self.route_address.is_empty()
            || !self.route_exclude_address.is_empty()
    }

    pub(crate) fn virtual_dns_addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.addresses
            .iter()
            .filter(|_| self.auto_route && (self.auto_dns_enabled() || self.auto_redirect))
            .filter_map(|network| next_ip_address(network.ip()))
    }
}

pub(crate) fn next_ip_address(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(ip) => u32::from(ip).checked_add(1).map(|ip| IpAddr::V4(ip.into())),
        IpAddr::V6(ip) => u128::from(ip)
            .checked_add(1)
            .map(|ip| IpAddr::V6(ip.into())),
    }
}
