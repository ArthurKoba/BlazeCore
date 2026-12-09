//! Routing output of configuration compilation. These types are not input syntax.
//!
//! Source and resolved records are distinct despite sharing their settings layout.
//! ```compile_fail
//! use blazecore::config::{ClientConfig, resolved::ResolvedClientConfig};
//! let source: ClientConfig = ResolvedClientConfig::default();
//! ```
//!
//! Resolved output cannot be parsed as configuration.
//! ```compile_fail
//! use blazecore::config::resolved::ResolvedClientConfig;
//! let _: ResolvedClientConfig = serde_yaml::from_str("{}").unwrap();
//! ```
//!
//! Automatic profile rules cannot reintroduce unchecked settings after compilation.
//! ```compile_fail
//! use blazecore::config::{AutoProfileConfig, resolved::ResolvedRuleConfig};
//! fn replace_auto_profile(rule: &mut ResolvedRuleConfig, source: AutoProfileConfig) {
//!     rule.criteria.anti_dpi_auto = Some(Box::new(source));
//! }
//! ```
//!
//! Carrier routes cannot reintroduce source syntax through a resolved client.
//! ```compile_fail
//! use blazecore::config::{ClientChain, resolved::ResolvedWireguardClientConfig};
//! fn replace_carrier(client: &mut ResolvedWireguardClientConfig, source: ClientChain) {
//!     client.peer_client_chain = Some(source);
//! }
//! ```

//! Source routes cannot contain resolved choices.
//! ```compile_fail
//! use blazecore::config::{ClientChainHop, resolved::ResolvedClientChoice};
//! fn source(choice: ResolvedClientChoice) -> ClientChainHop {
//!     ClientChainHop::Choice(Box::new(choice))
//! }
//! ```
//!
//! Executable routes cannot contain source chains.
//! ```compile_fail
//! use blazecore::config::{ClientChain, resolved::ResolvedClientChain};
//! fn execute(_: ResolvedClientChain) {}
//! execute(ClientChain::default());
//! ```
//!
//! Valid counterparts verify imports and field access independently of the
//! rejection tests, which cannot match diagnostic codes on stable Rust.
//! ```no_run
//! use blazecore::config::{ClientChain, ClientChainHop, ClientConfig, ConfigSelection};
//! use blazecore::config::resolved::{
//!     ResolvedAutoProfileConfig, ResolvedClientChain, ResolvedClientChoice,
//!     ResolvedClientConfig, ResolvedClientHop, ResolvedRuleConfig,
//!     ResolvedWireguardClientConfig,
//! };
//! let _: ClientConfig = ClientConfig::default();
//! let _: ResolvedClientConfig = ResolvedClientConfig::default();
//! let _: ClientChain = ClientChain::default();
//! fn parse_source(yaml: &str) -> Result<ClientConfig, serde_yaml::Error> {
//!     serde_yaml::from_str(yaml)
//! }
//! fn replace_carrier(client: &mut ResolvedWireguardClientConfig, route: ResolvedClientChain) {
//!     client.peer_client_chain = Some(route);
//! }
//! fn replace_auto_profile(rule: &mut ResolvedRuleConfig, profile: ResolvedAutoProfileConfig) {
//!     rule.criteria.anti_dpi_auto = Some(Box::new(profile));
//! }
//! fn source(client: ClientConfig) -> ClientChainHop {
//!     ClientChainHop::Single(ConfigSelection::Config(client))
//! }
//! fn resolved(choice: ResolvedClientChoice) -> ResolvedClientHop {
//!     ResolvedClientHop::Choice(Box::new(choice))
//! }
//! fn execute(_: ResolvedClientChain) {}
//! execute(ResolvedClientChain::default());
//! ```

use serde::Serialize;

use super::GroupType;
use super::types::{client, rules, server, tun, wireguard, xhttp};
use crate::option_util::OneOrSome;

pub use super::outbound_selection::ResolvedAutoProfileConfig;
pub use client::ResolvedClientProxyConfig;
pub use server::ResolvedServerProxyConfig;

pub type ResolvedClientConfig = client::ClientRecord<ResolvedClientProxyConfig>;
pub type ResolvedTlsClientConfig = client::TlsClientRecord<ResolvedClientProxyConfig>;
pub type ResolvedWebsocketClientConfig = client::WebsocketClientRecord<ResolvedClientProxyConfig>;
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedXhttpClientConfig {
    #[serde(flatten)]
    pub(crate) settings: xhttp::XhttpClientRecord<ResolvedClientProxyConfig>,
    #[serde(skip)]
    pub(crate) browser: crate::xhttp::browser::Route,
}

impl std::ops::Deref for ResolvedXhttpClientConfig {
    type Target = xhttp::XhttpClientRecord<ResolvedClientProxyConfig>;

    fn deref(&self) -> &Self::Target {
        &self.settings
    }
}

impl std::ops::DerefMut for ResolvedXhttpClientConfig {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.settings
    }
}

pub type ResolvedXhttpServerConfig = xhttp::XhttpServerRecord<ResolvedServerProxyConfig>;
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedWireguardClientConfig {
    #[serde(flatten)]
    pub(crate) settings: wireguard::WireguardClientRecord<ResolvedClientChain>,
    #[serde(skip)]
    pub(crate) endpoint_id: String,
    #[serde(skip)]
    pub(crate) connector: Option<std::sync::Arc<dyn crate::tcp::socket_connector::SocketConnector>>,
}

impl std::ops::Deref for ResolvedWireguardClientConfig {
    type Target = wireguard::WireguardClientRecord<ResolvedClientChain>;
    fn deref(&self) -> &Self::Target {
        &self.settings
    }
}

impl std::ops::DerefMut for ResolvedWireguardClientConfig {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.settings
    }
}
pub type ResolvedWireguardServerConfig = wireguard::WireguardServerRecord<ResolvedClientChain>;

pub type ResolvedRuleConfig = rules::RuleRecord<ResolvedClientChain, ResolvedAutoProfileConfig>;
pub type ResolvedRuleActionConfig = rules::RuleActionRecord<ResolvedClientChain>;
pub type ResolvedServerConfig =
    server::ServerRecord<ResolvedServerProxyConfig, ResolvedRuleConfig, ResolvedDnsConfig>;
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedTunConfig {
    #[serde(flatten)]
    pub(crate) settings: tun::TunRecord<ResolvedRuleConfig, ResolvedDnsConfig>,
    #[serde(skip)]
    pub(crate) packet_port: Option<crate::packet_router::PortHandle>,
    #[cfg(target_os = "linux")]
    #[serde(skip)]
    pub(crate) linux_packet_bridge: bool,
    #[cfg(windows)]
    #[serde(skip)]
    pub(crate) windows_packet_bridge: Option<uuid::Uuid>,
}

impl std::ops::Deref for ResolvedTunConfig {
    type Target = tun::TunRecord<ResolvedRuleConfig, ResolvedDnsConfig>;
    fn deref(&self) -> &Self::Target {
        &self.settings
    }
}
impl std::ops::DerefMut for ResolvedTunConfig {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.settings
    }
}
pub type ResolvedTlsServerConfig =
    server::TlsServerRecord<ResolvedServerProxyConfig, ResolvedRuleConfig>;
pub type ResolvedWebsocketServerConfig =
    server::WebsocketServerRecord<ResolvedServerProxyConfig, ResolvedRuleConfig>;
pub type ResolvedRealityServerConfig =
    server::RealityServerRecord<ResolvedServerProxyConfig, ResolvedRuleConfig, ResolvedClientHop>;
pub type ResolvedShadowTlsServerConfig = server::ShadowTlsServerRecord<
    ResolvedServerProxyConfig,
    ResolvedRuleConfig,
    ResolvedShadowTlsServerHandshakeConfig,
>;
pub type ResolvedShadowTlsRemoteHandshake =
    server::ShadowTlsRemoteHandshakeRecord<ResolvedClientHop>;

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum ResolvedShadowTlsServerHandshakeConfig {
    Local(server::ShadowTlsLocalHandshake),
    Remote(ResolvedShadowTlsRemoteHandshake),
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum ResolvedConfig {
    Server(ResolvedServerConfig),
    TunServer(ResolvedTunConfig),
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedDnsConfig {
    pub group: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainPlan<C> {
    #[serde(rename = "chain")]
    pub(crate) hops: OneOrSome<HopPlan<C>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum HopPlan<C> {
    Single(C),
    Choice(Box<ChoicePlan<C>>),
}

#[derive(Debug, Clone, Serialize)]
pub struct ChoicePlan<C> {
    pub(crate) name: String,
    pub(crate) group_type: GroupType,
    pub(crate) labels: Vec<String>,
    pub(crate) members: Vec<ChainPlan<C>>,
}

pub type ResolvedClientChain = ChainPlan<ResolvedClientConfig>;
pub type ResolvedClientHop = HopPlan<ResolvedClientConfig>;
pub type ResolvedClientChoice = ChoicePlan<ResolvedClientConfig>;

impl Default for ResolvedClientConfig {
    fn default() -> Self {
        Self {
            name: None,
            control: None,
            bind_interface: crate::option_util::NoneOrOne::None,
            address: super::types::common::unspecified_address(),
            protocol: ResolvedClientProxyConfig::Direct {
                max_segment_size: None,
                receive_window_clamp: None,
                udp_dont_fragment: false,
                udp_allow_ipv4_fragmentation: false,
                udp_ipv4_option_padding_bytes: None,
                udp_hop_limit: None,
                udp_hop_limit_datagrams: None,
                tcp_hop_limit: None,
                tcp_user_timeout_ms: None,
                tcp_notsent_lowat_bytes: None,
                ip_family: None,
            },
            transport: super::Transport::default(),
            tcp_settings: None,
            quic_settings: None,
        }
    }
}

impl Default for ResolvedClientChain {
    fn default() -> Self {
        Self {
            hops: OneOrSome::One(HopPlan::Single(ResolvedClientConfig::default())),
        }
    }
}

impl Default for ResolvedRuleConfig {
    fn default() -> Self {
        Self {
            criteria: super::rules::RuleCriteria::default(),
            action: ResolvedRuleActionConfig::Allow {
                override_address: None,
                client_chains: crate::option_util::NoneOrSome::One(ResolvedClientChain::default()),
            },
        }
    }
}

impl ResolvedDnsConfig {
    pub fn resolved_group(&self) -> Option<&str> {
        self.group.as_deref()
    }
}

#[cfg(test)]
mod tests;

impl blazecore_domain::source_plan::PlanLeaf for ResolvedClientConfig {
    type Chain = ResolvedClientChain;
    fn embedded_metrics(&self) -> blazecore_domain::source_plan::LeafMetrics {
        blazecore_domain::source_plan::LeafMetrics::unit()
    }
    fn carrier(&self) -> Option<&Self::Chain> {
        match &self.protocol {
            ResolvedClientProxyConfig::Wireguard(config) => config.peer_client_chain.as_ref(),
            _ => None,
        }
    }
}
impl blazecore_domain::source_plan::PlanNode for ResolvedClientHop {
    type Leaf = ResolvedClientConfig;
    type Chain = ResolvedClientChain;
    fn leaf(&self) -> Option<&Self::Leaf> {
        match self {
            Self::Single(client) => Some(client),
            Self::Choice(_) => None,
        }
    }
    fn choice(&self) -> Option<(&[String], &[Self::Chain])> {
        match self {
            Self::Choice(choice) => Some((&choice.labels, &choice.members)),
            Self::Single(_) => None,
        }
    }
}
impl blazecore_domain::source_plan::PlanChain for ResolvedClientChain {
    type Leaf = ResolvedClientConfig;
    type Node = ResolvedClientHop;
    fn stages(&self) -> impl Iterator<Item = &Self::Node> {
        self.hops.iter()
    }
}
