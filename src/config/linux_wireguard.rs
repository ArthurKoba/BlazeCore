//! Configuration for a Linux WireGuard interface provisioned by its operator.

use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};

use super::{
    amnezia::{self, AmneziaConfig},
    wireguard::{WireguardBackendPolicy, WireguardKey, WireguardPeer},
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxWireguardInitialState {
    #[default]
    DownEmpty,
    UpKeyless,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxWireguardConfig {
    pub protected_table: u32,
    #[serde(default)]
    pub local_routes: Vec<LinuxWireguardLocalRoute>,
    #[serde(default)]
    pub local_sources: Vec<LinuxWireguardLocalSource>,
    #[serde(default)]
    pub packet_bridge: Option<LinuxWireguardPacketBridge>,
    pub interfaces: Vec<LinuxWireguardInterfaceConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxWireguardPacketBridge {
    pub device_name: String,
    pub mtu: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxWireguardRole {
    Client,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxWireguardUnderlayRoute {
    pub prefix: IpNetwork,
    #[serde(default)]
    pub gateway: Option<std::net::IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxWireguardLocalRoute {
    pub prefix: IpNetwork,
    pub device_name: String,
    #[serde(default)]
    pub gateway: Option<std::net::IpAddr>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub output_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxWireguardLocalSource {
    pub device_name: String,
    pub prefixes: Vec<IpNetwork>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxWireguardInterfaceConfig {
    pub role: LinuxWireguardRole,
    pub device_name: String,
    pub device_alias: String,
    pub backend: WireguardBackendPolicy,
    #[serde(default)]
    pub initial_state: LinuxWireguardInitialState,
    pub private_key: WireguardKey,
    pub listen_port: u16,
    pub mtu: u16,
    pub addresses: Vec<IpNetwork>,
    pub routes: Vec<IpNetwork>,
    pub underlay_device: String,
    pub underlay_routes: Vec<LinuxWireguardUnderlayRoute>,
    pub underlay_mark: u32,
    pub underlay_table: u32,
    pub peers: Vec<WireguardPeer>,
    #[serde(
        default,
        deserialize_with = "amnezia::deserialize_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub amnezia: Option<AmneziaConfig>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Protocol {
    #[default]
    Wireguard,
    Amneziawg,
}

#[cfg(target_os = "linux")]
impl Protocol {
    pub(crate) fn family(self) -> &'static str {
        match self {
            Self::Wireguard => "wireguard",
            Self::Amneziawg => "amneziawg",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Wireguard => "WireGuard",
            Self::Amneziawg => "AmneziaWG",
        }
    }

    pub(crate) fn tunnel_protocol(self) -> blazecore_domain::data_plane::TunnelProtocol {
        use blazecore_domain::data_plane::TunnelProtocol;
        match self {
            Self::Wireguard => TunnelProtocol::WireGuard,
            Self::Amneziawg => TunnelProtocol::AmneziaWgV3_1,
        }
    }
}

#[cfg(target_os = "linux")]
mod plan;
#[cfg(all(target_os = "linux", feature = "amneziawg"))]
pub(crate) use plan::AmneziaProfile;
#[cfg(target_os = "linux")]
pub(crate) use plan::{
    LinuxWireguardInterfacePlan, LinuxWireguardPlan, Peer, compile, valid_endpoint,
};
