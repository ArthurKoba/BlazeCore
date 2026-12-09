//! Configuration for an already provisioned WireGuardNT adapter.

use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};

use super::wireguard::{WireguardBackendPolicy, WireguardKey};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsWireguardConfig {
    pub interfaces: Vec<WindowsWireguardInterfaceConfig>,
    #[serde(default)]
    pub forwarding: Vec<WindowsWireguardForwardRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_bridge: Option<WindowsWireguardPacketBridge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsWireguardPacketBridge {
    pub device_name: String,
    pub adapter_guid: String,
    pub mtu: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsWireguardForwardRule {
    pub ingress_guid: String,
    pub source: IpNetwork,
    pub egress_guid: String,
    pub destination: IpNetwork,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsWireguardRole {
    Client,
    Server,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsWireguardInterfaceConfig {
    pub role: WindowsWireguardRole,
    pub backend: WireguardBackendPolicy,
    pub adapter_name: String,
    pub adapter_guid: String,
    pub underlay_guid: String,
    pub underlay_prefix: IpNetwork,
    pub mtu: u16,
    pub addresses: Vec<IpNetwork>,
    pub routes: Vec<IpNetwork>,
    pub listen_port: u16,
    pub public_key: WireguardKey,
    pub peers: Vec<WindowsWireguardPeer>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsWireguardPeer {
    pub public_key: WireguardKey,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<IpNetwork>,
    #[serde(default)]
    pub persistent_keepalive: u16,
}

#[cfg(windows)]
mod plan;
#[cfg(windows)]
pub(crate) use plan::{WindowsWireguardInterfacePlan, WindowsWireguardPlan, compile};
