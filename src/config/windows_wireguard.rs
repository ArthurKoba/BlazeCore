//! Configuration for an already provisioned WireGuardNT adapter.

use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};

use super::wireguard::{WireguardBackendPolicy, WireguardKey};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsWireguardConfig {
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
    pub peer: WindowsWireguardPeer,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsWireguardPeer {
    pub public_key: WireguardKey,
    pub endpoint: String,
    pub allowed_ips: Vec<IpNetwork>,
    #[serde(default)]
    pub persistent_keepalive: u16,
}

#[cfg(windows)]
mod plan;
#[cfg(windows)]
pub(crate) use plan::{WindowsWireguardPlan, compile};
