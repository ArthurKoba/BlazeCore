use std::io;
use std::num::{NonZeroU8, NonZeroU16, NonZeroU32};
use std::sync::Arc;

use blazecore_domain::anti_dpi::{
    DatagramStrategy, OneShotRepeatBudget, ProtocolBranch, QuicReorderBudget, QuicRepeatBudget,
    RepeatDelay, RepeatPayloadLimit, Strategy, TcpProtocol, UdpProfiles, UnmatchedProtocol,
};
use serde::Serialize;

use super::catalog::RuleDescription;
use super::flows::{FlowContext, FlowRegistry};
use crate::anti_dpi::strategy_kind;
use crate::config::client_visit::sorted_targets;
use crate::config::{
    HopPlan, ResolvedConfig, ResolvedRuleActionConfig, ResolvedRuleConfig,
    ResolvedServerProxyConfig, ValidatedConfigs,
};
use crate::option_util::{NoneOrSome, OneOrSome};

#[derive(Serialize)]
pub(crate) struct RulesSnapshot<'a> {
    rules: &'a [serde_json::Value],
    #[serde(rename = "blazecoreGeneration")]
    generation: u64,
}

impl<'a> RulesSnapshot<'a> {
    pub(crate) fn new(rules: &'a [serde_json::Value], generation: u64) -> Self {
        Self { rules, generation }
    }
}

#[derive(Serialize)]
struct RuleMetadata<'a> {
    inbound: &'a str,
    scope: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    anti_dpi: Option<AntiDpiPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    direct: Option<DirectPlan>,
}

#[derive(Default, PartialEq, Serialize)]
struct DirectPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    max_segment_size: Option<NonZeroU16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receive_window_clamp: Option<NonZeroU16>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    udp_dont_fragment: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    udp_allow_ipv4_fragmentation: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_ipv4_option_padding_bytes: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_hop_limit: Option<NonZeroU8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_hop_limit_datagrams: Option<NonZeroU16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_hop_limit: Option<NonZeroU8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_user_timeout_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_notsent_lowat_bytes: Option<NonZeroU32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip_family: Option<&'static str>,
}

impl DirectPlan {
    fn for_rule(rule: &ResolvedRuleConfig) -> Option<Self> {
        let ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action else {
            return None;
        };
        let chain = match client_chains {
            NoneOrSome::One(chain) => chain,
            NoneOrSome::Some(chains) => match chains.as_slice() {
                [chain] => chain,
                _ => return None,
            },
            _ => return None,
        };
        let hop = match &chain.hops {
            OneOrSome::One(hop) => hop,
            OneOrSome::Some(hops) => match hops.as_slice() {
                [hop] => hop,
                _ => return None,
            },
        };
        let HopPlan::Single(client) = hop else {
            return None;
        };
        let protocol = &client.protocol;
        if !protocol.is_direct() {
            return None;
        }
        let plan = Self {
            max_segment_size: protocol.max_segment_size(),
            receive_window_clamp: protocol.receive_window_clamp(),
            udp_dont_fragment: protocol.udp_dont_fragment(),
            udp_allow_ipv4_fragmentation: protocol.udp_allow_ipv4_fragmentation(),
            udp_ipv4_option_padding_bytes: protocol
                .udp_ipv4_option_padding_bytes()
                .map(|padding| padding.as_bytes()),
            udp_hop_limit: protocol.udp_hop_limit(),
            udp_hop_limit_datagrams: protocol.udp_hop_limit_datagrams(),
            tcp_hop_limit: protocol.tcp_hop_limit(),
            tcp_user_timeout_ms: protocol
                .tcp_user_timeout_ms()
                .map(|timeout| timeout.as_millis()),
            tcp_notsent_lowat_bytes: protocol.tcp_notsent_lowat_bytes(),
            ip_family: protocol.direct_ip_family().map(|family| family.as_str()),
        };
        (plan != Self::default()).then_some(plan)
    }
}

#[derive(Serialize)]
struct AntiDpiPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_protocols: Option<TcpProtocolPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_protocols: Option<UdpProtocolPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_repeats: Option<UdpRepeatsPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_reorder_hold_ms: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_reorder_max_initial_datagrams: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_reorder_initial_order: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_reorder_inter_send_delay_ms: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_repeat_payload_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_inspection_timeout_ms: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_inspection_max_bytes: Option<u32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    tcp_reject_before_dial: bool,
}

#[derive(Serialize)]
struct TcpProtocolPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    tls: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unmatched: Option<UnmatchedProtocolPlan>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ProtocolBranchPlan {
    Profile(&'static str),
    Action { action: BranchAction },
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum BranchAction {
    Pass,
    Reject,
}

impl ProtocolBranchPlan {
    const PASS: Self = Self::Action {
        action: BranchAction::Pass,
    };
    const REJECT: Self = Self::Action {
        action: BranchAction::Reject,
    };

    fn tcp(profile: Option<&Strategy>, explicit_pass: bool, explicit_reject: bool) -> Option<Self> {
        if explicit_pass {
            Some(Self::PASS)
        } else if explicit_reject {
            Some(Self::REJECT)
        } else {
            profile.copied().map(strategy_kind).map(Self::Profile)
        }
    }

    fn udp(branch: ProtocolBranch<DatagramStrategy>) -> Self {
        match branch {
            ProtocolBranch::Profile(strategy) => {
                Self::Profile(strategy_kind(Strategy::Datagram(strategy)))
            }
            ProtocolBranch::Pass => Self::PASS,
            ProtocolBranch::Reject => Self::REJECT,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum UnmatchedProtocolPlan {
    Reject,
}

impl UnmatchedProtocolPlan {
    fn for_policy(policy: UnmatchedProtocol) -> Option<Self> {
        (policy == UnmatchedProtocol::Reject).then_some(Self::Reject)
    }
}

#[derive(Serialize)]
struct UdpProtocolPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    quic: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discord: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stun: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dtls: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unmatched: Option<UnmatchedProtocolPlan>,
}

#[derive(Default, Serialize)]
struct UdpRepeatsPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    quic: Option<UdpRepeatParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discord: Option<UdpRepeatParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stun: Option<UdpRepeatParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard: Option<UdpRepeatParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dtls: Option<UdpRepeatParameters>,
}

impl UdpRepeatsPlan {
    fn for_profiles(profiles: UdpProfiles) -> Option<Self> {
        let plan = match profiles {
            UdpProfiles::Fixed(strategy) => return Self::fixed(strategy),
            UdpProfiles::ByProtocol(protocols) => Self {
                quic: protocols
                    .quic()
                    .filter(|strategy| strategy.quic_repeat_budget().is_some())
                    .map(UdpRepeatParameters::for_strategy),
                discord: protocols.discord().map(UdpRepeatParameters::for_strategy),
                stun: protocols.stun().map(UdpRepeatParameters::for_strategy),
                wireguard: protocols.wireguard().map(UdpRepeatParameters::for_strategy),
                dtls: protocols.dtls().map(UdpRepeatParameters::for_strategy),
            },
        };
        (plan.quic.is_some()
            || plan.discord.is_some()
            || plan.stun.is_some()
            || plan.wireguard.is_some()
            || plan.dtls.is_some())
        .then_some(plan)
    }

    fn fixed(strategy: DatagramStrategy) -> Option<Self> {
        let parameters = || UdpRepeatParameters::for_strategy(strategy);
        let mut plan = Self::default();
        match strategy {
            DatagramStrategy::QuicInitialRepeat(_) => plan.quic = Some(parameters()),
            DatagramStrategy::QuicInitialReorder(_) => return None,
            DatagramStrategy::DiscordDiscoveryRepeat(_) => plan.discord = Some(parameters()),
            DatagramStrategy::StunBindingRepeat(_) => plan.stun = Some(parameters()),
            DatagramStrategy::WireguardInitiationRepeat(_) => plan.wireguard = Some(parameters()),
            DatagramStrategy::DtlsClientHelloRepeat(_) => plan.dtls = Some(parameters()),
            DatagramStrategy::UdpInitialRepeat(_) => {
                plan.quic = Some(parameters());
                plan.discord = Some(UdpRepeatParameters::legacy_discovery(strategy));
            }
        }
        Some(plan)
    }
}

#[derive(Serialize)]
struct UdpRepeatParameters {
    repeat_copies: u8,
    repeat_delay_ms: Option<u8>,
    repeat_window_ms: Option<u16>,
    max_repeat_payload_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repeat_hop_limit: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_initial_datagrams: Option<u8>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    repeat_after_cookie: bool,
}

impl UdpRepeatParameters {
    fn for_strategy(strategy: DatagramStrategy) -> Self {
        let quic = strategy.quic_repeat_budget();
        let one_shot = strategy.one_shot_budget();
        let dtls = match strategy {
            DatagramStrategy::DtlsClientHelloRepeat(budget) => Some(budget),
            _ => None,
        };
        Self {
            repeat_copies: strategy.repeat_copies().get(),
            repeat_delay_ms: strategy.repeat_delay().map(RepeatDelay::as_millis),
            repeat_hop_limit: strategy.repeat_hop_limit().map(std::num::NonZeroU8::get),
            repeat_window_ms: quic
                .map(QuicRepeatBudget::repeat_window_ms)
                .or_else(|| dtls.and_then(|budget| budget.effective_window_ms()))
                .or_else(|| one_shot.and_then(OneShotRepeatBudget::effective_window_ms)),
            max_repeat_payload_bytes: quic
                .and_then(QuicRepeatBudget::max_repeat_payload_bytes)
                .or_else(|| one_shot.and_then(OneShotRepeatBudget::max_repeat_payload_bytes))
                .map(RepeatPayloadLimit::as_bytes),
            max_initial_datagrams: quic.map(QuicRepeatBudget::max_initial_datagrams).or_else(
                || {
                    dtls.map(|budget| budget.max_initial_datagrams())
                        .filter(|&limit| limit > 1)
                },
            ),
            repeat_after_cookie: dtls.is_some_and(|budget| budget.repeat_after_cookie()),
        }
    }

    fn legacy_discovery(strategy: DatagramStrategy) -> Self {
        let repeat_delay_ms = strategy.repeat_delay().map(RepeatDelay::as_millis);
        Self {
            repeat_copies: strategy.repeat_copies().get(),
            repeat_delay_ms,
            repeat_hop_limit: strategy.repeat_hop_limit().map(std::num::NonZeroU8::get),
            repeat_window_ms: repeat_delay_ms.map(|_| QuicRepeatBudget::MAX_REPEAT_WINDOW_MS),
            max_repeat_payload_bytes: None,
            max_initial_datagrams: None,
            repeat_after_cookie: false,
        }
    }
}

impl AntiDpiPlan {
    fn for_rule(rule: &ResolvedRuleConfig) -> Option<Self> {
        let strategies = rule.criteria.anti_dpi.as_deref()?.strategies().ok()?;
        let udp_profiles = strategies.udp();
        let (udp, udp_protocols, udp_strategy) = match udp_profiles {
            Some(UdpProfiles::Fixed(strategy)) => (
                Some(strategy_kind(Strategy::Datagram(strategy))),
                None,
                Some(strategy),
            ),
            Some(UdpProfiles::ByProtocol(protocols)) => (
                None,
                Some(UdpProtocolPlan {
                    quic: protocols.quic_branch().map(ProtocolBranchPlan::udp),
                    discord: protocols.discord_branch().map(ProtocolBranchPlan::udp),
                    stun: protocols.stun_branch().map(ProtocolBranchPlan::udp),
                    wireguard: protocols.wireguard_branch().map(ProtocolBranchPlan::udp),
                    dtls: protocols.dtls_branch().map(ProtocolBranchPlan::udp),
                    unmatched: UnmatchedProtocolPlan::for_policy(protocols.unmatched()),
                }),
                protocols.quic(),
            ),
            None => (None, None, None),
        };
        let quic_reorder = match udp_strategy {
            Some(DatagramStrategy::QuicInitialReorder(budget)) => Some(budget),
            _ => None,
        };
        Some(Self {
            tcp: strategies
                .fixed()
                .copied()
                .filter(|strategy| !strategy.is_udp())
                .map(strategy_kind),
            tcp_protocols: strategies.tcp_protocols().map(|protocols| TcpProtocolPlan {
                tls: ProtocolBranchPlan::tcp(
                    protocols.tls,
                    protocols.explicit_pass == Some(TcpProtocol::Tls),
                    protocols.explicit_reject == Some(TcpProtocol::Tls),
                ),
                http: ProtocolBranchPlan::tcp(
                    protocols.http,
                    protocols.explicit_pass == Some(TcpProtocol::Http),
                    protocols.explicit_reject == Some(TcpProtocol::Http),
                ),
                unmatched: UnmatchedProtocolPlan::for_policy(protocols.unmatched),
            }),
            udp,
            udp_protocols,
            udp_repeats: udp_profiles.and_then(UdpRepeatsPlan::for_profiles),
            quic_reorder_hold_ms: quic_reorder.map(|budget| budget.hold_ms()),
            quic_reorder_max_initial_datagrams: quic_reorder
                .map(|budget| budget.max_initial_datagrams()),
            quic_reorder_initial_order: quic_reorder
                .as_ref()
                .and_then(QuicReorderBudget::initial_order)
                .map(<[u8]>::to_vec),
            quic_reorder_inter_send_delay_ms: quic_reorder
                .and_then(QuicReorderBudget::inter_send_delay_ms),
            max_repeat_payload_bytes: udp_strategy
                .and_then(DatagramStrategy::quic_repeat_budget)
                .and_then(|budget| budget.max_repeat_payload_bytes())
                .map(|limit| limit.as_bytes()),
            tcp_inspection_timeout_ms: strategies
                .configured_tcp_inspection_budget()
                .map(|budget| budget.as_millis()),
            tcp_inspection_max_bytes: strategies
                .configured_tcp_inspection_limit()
                .map(|limit| limit.as_bytes()),
            tcp_reject_before_dial: strategies.tcp_reject_before_dial(),
        })
    }
}

struct Builder {
    registry: Option<Arc<FlowRegistry>>,
    generation: u64,
    rules: Vec<serde_json::Value>,
}

impl Builder {
    fn project_rules(
        &mut self,
        rules: &mut NoneOrSome<ResolvedRuleConfig>,
        inbound: &str,
        scope: &str,
        protocol: &str,
    ) {
        for rule in rules.iter_mut() {
            let mut description = rule
                .criteria
                .description
                .as_deref()
                .cloned()
                .unwrap_or_else(|| RuleDescription {
                    payload: "match all".into(),
                    proxy: if matches!(rule.action, crate::config::ResolvedRuleActionConfig::Block)
                    {
                        "REJECT"
                    } else {
                        "DIRECT"
                    }
                    .into(),
                    context: None,
                });
            if let Some(registry) = &self.registry {
                description.context = Some(Arc::new(FlowContext {
                    registry: registry.clone(),
                    generation: self.generation,
                    inbound: inbound.into(),
                    scope: scope.into(),
                    protocol: protocol.into(),
                }));
            }
            self.rules.push(serde_json::json!({
                "index": self.rules.len(),
                "type": "BlazeCore",
                "payload": format!("{inbound} ({scope}): {}", description.payload),
                "proxy": description.proxy,
                "size": -1,
                "blazecore": RuleMetadata {
                    inbound,
                    scope,
                    anti_dpi: AntiDpiPlan::for_rule(rule),
                    direct: DirectPlan::for_rule(rule),
                },
            }));
            rule.criteria.description = Some(Arc::new(description));
        }
    }

    fn project_target(
        &mut self,
        rules: &mut NoneOrSome<ResolvedRuleConfig>,
        protocol: &mut ResolvedServerProxyConfig,
        inherited: &NoneOrSome<ResolvedRuleConfig>,
        inbound: &str,
        scope: &str,
    ) {
        if rules.is_empty() {
            // Project inherited contexts without rebuilding shared routing pools or counters.
            let mut effective = inherited.clone();
            let first = self.rules.len();
            self.project_rules(&mut effective, inbound, scope, inbound_type(protocol));
            for rule in &mut self.rules[first..] {
                rule["blazecore"]["inherited"] = serde_json::json!(true);
            }
            self.project_protocol(protocol, inbound, scope, &effective);
        } else {
            self.project_rules(rules, inbound, scope, inbound_type(protocol));
            self.project_protocol(protocol, inbound, scope, rules);
        }
    }

    fn project_protocol(
        &mut self,
        protocol: &mut ResolvedServerProxyConfig,
        inbound: &str,
        scope: &str,
        inherited: &NoneOrSome<ResolvedRuleConfig>,
    ) {
        match protocol {
            ResolvedServerProxyConfig::Tls {
                tls_targets,
                default_tls_target,
                shadowtls_targets,
                reality_targets,
                ..
            } => {
                for (key, target) in sorted_targets(tls_targets) {
                    let scope = format!("{scope}/tls/{key}");
                    self.project_target(
                        &mut target.override_rules,
                        &mut target.protocol,
                        inherited,
                        inbound,
                        &scope,
                    );
                }
                if let Some(target) = default_tls_target {
                    let scope = format!("{scope}/tls/default");
                    self.project_target(
                        &mut target.override_rules,
                        &mut target.protocol,
                        inherited,
                        inbound,
                        &scope,
                    );
                }
                for (key, target) in sorted_targets(shadowtls_targets) {
                    let scope = format!("{scope}/shadowtls/{key}");
                    self.project_target(
                        &mut target.override_rules,
                        &mut target.protocol,
                        inherited,
                        inbound,
                        &scope,
                    );
                }
                for (key, target) in sorted_targets(reality_targets) {
                    let scope = format!("{scope}/reality/{key}");
                    self.project_target(
                        &mut target.override_rules,
                        &mut target.protocol,
                        inherited,
                        inbound,
                        &scope,
                    );
                }
            }
            ResolvedServerProxyConfig::Websocket { targets } => {
                for (index, target) in targets.iter_mut().enumerate() {
                    let scope = format!("{scope}/websocket/{index}");
                    self.project_target(
                        &mut target.override_rules,
                        &mut target.protocol,
                        inherited,
                        inbound,
                        &scope,
                    );
                }
            }
            ResolvedServerProxyConfig::SudokuMask(config) => self.project_protocol(
                &mut config.protocol,
                inbound,
                &format!("{scope}/sudoku_mask"),
                inherited,
            ),
            ResolvedServerProxyConfig::Xhttp(config) => self.project_target(
                &mut NoneOrSome::None,
                &mut config.protocol,
                inherited,
                inbound,
                &format!("{scope}/xhttp"),
            ),
            _ => {}
        }
    }
}

pub fn inbound_type(protocol: &ResolvedServerProxyConfig) -> &'static str {
    match protocol {
        ResolvedServerProxyConfig::Socks { .. } => "Socks5",
        ResolvedServerProxyConfig::Http { .. } => "HTTP",
        ResolvedServerProxyConfig::Vless { .. } => "VLESS",
        ResolvedServerProxyConfig::Vmess { .. } => "Vmess",
        ResolvedServerProxyConfig::Shadowsocks { .. } => "Shadowsocks",
        ResolvedServerProxyConfig::Snell { .. } => "Snell",
        ResolvedServerProxyConfig::Trojan { .. } => "Trojan",
        ResolvedServerProxyConfig::Anytls { .. } => "AnyTLS",
        ResolvedServerProxyConfig::Wireguard(_) => "WireGuard",
        ResolvedServerProxyConfig::Tls { .. } => "TLS",
        ResolvedServerProxyConfig::Websocket { .. } => "WebSocket",
        ResolvedServerProxyConfig::SudokuMask(config) => inbound_type(&config.protocol),
        ResolvedServerProxyConfig::Xhttp(_) => "XHTTP",
        _ => "BlazeCore",
    }
}

pub fn attach(
    validated: &mut ValidatedConfigs,
    generation: u64,
    registry: Option<Arc<FlowRegistry>>,
) -> io::Result<Vec<serde_json::Value>> {
    let mut builder = Builder {
        registry,
        generation,
        rules: Vec::new(),
    };
    for (index, config) in validated.configs.iter_mut().enumerate() {
        match config {
            ResolvedConfig::Server(server) => {
                let inbound = server
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("inbound-{index}"));
                builder.project_rules(
                    &mut server.rules,
                    &inbound,
                    "root",
                    inbound_type(&server.protocol),
                );
                builder.project_protocol(&mut server.protocol, &inbound, "root", &server.rules);
            }
            ResolvedConfig::TunServer(tun) => {
                let inbound = tun.name.clone().unwrap_or_else(|| format!("tun-{index}"));
                builder.project_rules(&mut tun.rules, &inbound, "root", "Tun");
            }
        }
    }
    for endpoint in &mut validated.wireguard_endpoints {
        if let Some(inbound) = &mut endpoint.inbound {
            builder.project_rules(
                &mut inbound.rules,
                inbound.name.as_deref().unwrap_or(&endpoint.id),
                "wireguard",
                "WireGuard",
            );
        }
    }
    if serde_json::to_vec(&RulesSnapshot::new(&builder.rules, generation))
        .map_err(io::Error::other)?
        .len()
        > 32 * 1024 * 1024
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rule catalog exceeds 32 MiB",
        ));
    }
    Ok(builder.rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_project_configured_udp_repeat_hop_limit_for_both_compound_branches() {
        let strategy = DatagramStrategy::UdpInitialRepeat(
            QuicRepeatBudget::default()
                .with_repeat_hop_limit(std::num::NonZeroU8::new(37).unwrap()),
        );
        let plan = UdpRepeatsPlan::for_profiles(UdpProfiles::Fixed(strategy)).unwrap();
        let value = serde_json::to_value(plan).unwrap();
        assert_eq!(value["quic"]["repeat_hop_limit"], 37);
        assert_eq!(value["discord"]["repeat_hop_limit"], 37);
    }

    #[test]
    fn rules_project_bound_anti_dpi_transport_kinds() {
        use serde_json::json;

        let configs = serde_json::from_value(json!([
            {"clash_api_address": "127.0.0.1:0", "secret": "test"},
            {"global_settings": {"anti_dpi_profiles": {
                "private-tcp-preset": {"strategy": "tls_record_split", "sni_split": "middle"},
                "private-udp-preset": {"strategy": "discord_discovery_repeat"}
            }}},
            {"client_group": "dual-direct", "client_chain": "direct", "anti_dpi": {
                "tcp": "private-tcp-preset", "udp": "private-udp-preset"
            }},
            {"name": "entry", "address": "127.0.0.1:0",
             "protocol": {"type": "websocket", "targets": [{"protocol": {"type": "socks"}}]},
             "rules": [
                 {"masks": "tcp.example", "anti_dpi": "private-tcp-preset"},
                 {"masks": "udp.example", "anti_dpi": "private-udp-preset"},
                 {"masks": "both.example", "client_chain": "dual-direct"},
                 {"masks": "plain.example"},
                 {"conditions": {"any_destination": true}, "action": "block"}
             ]}
        ]))
        .unwrap();
        let mut validated = crate::config::create_server_configs(configs).unwrap();
        let rules = attach(&mut validated, 1, None).unwrap();
        assert_eq!(rules.len(), 10);
        let root = &rules[..5];
        let udp_repeats = json!({
            "discord": {
                "repeat_copies": 1,
                "repeat_delay_ms": null,
                "repeat_window_ms": null,
                "max_repeat_payload_bytes": null
            }
        });
        assert_eq!(
            root[0]["blazecore"]["anti_dpi"],
            json!({"tcp": "tls_record_split"})
        );
        assert_eq!(
            root[1]["blazecore"]["anti_dpi"],
            json!({"udp": "discord_discovery_repeat", "udp_repeats": udp_repeats})
        );
        assert_eq!(
            root[2]["blazecore"]["anti_dpi"],
            json!({
                "tcp": "tls_record_split", "udp": "discord_discovery_repeat",
                "udp_repeats": udp_repeats
            })
        );
        for rule in &root[3..] {
            assert_eq!(
                rule["blazecore"],
                json!({"inbound": "entry", "scope": "root"})
            );
        }
        for (root, inherited) in root.iter().zip(&rules[5..]) {
            let mut expected = root["blazecore"].clone();
            expected["scope"] = json!("root/websocket/0");
            expected["inherited"] = json!(true);
            assert_eq!(inherited["blazecore"], expected);
        }
    }

    #[test]
    fn mask_conditions_have_explicit_controller_and_connection_payloads() {
        use serde_json::json;

        let conditions = json!({"all": [
            {"masks": ["example.net", "192.0.2.0/24"]},
            {"destination_port": [443]}
        ]});
        let configs = serde_json::from_value(json!([
            {"clash_api_address": "127.0.0.1:0", "secret": "test"},
            {"name": "entry", "address": "127.0.0.1:0", "protocol": {"type": "socks"},
             "rules": [{"masks": "example.com"}, {"conditions": conditions}]}
        ]))
        .unwrap();
        let mut validated = crate::config::create_server_configs(configs).unwrap();
        let registry = Arc::new(FlowRegistry::default());
        let projected = attach(&mut validated, 1, Some(registry)).unwrap();
        let ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!()
        };
        let payloads = [
            json!({"masks": "example.com"}).to_string(),
            conditions.to_string(),
        ];
        assert_eq!(projected.len(), payloads.len());
        for ((rule, projection), payload) in server.rules.iter().zip(&projected).zip(payloads) {
            let labeled_payload = format!("entry (root): {payload}");
            assert_eq!(projection["payload"], labeled_payload);
            let description = rule.criteria.description.as_ref().unwrap();
            assert_eq!(description.payload, payload);
            let flow = description.context.as_ref().unwrap().register(
                "tcp",
                &crate::address::NetLocation::from_str("example.com:443", None)
                    .unwrap()
                    .into(),
                Vec::new(),
                &description.payload,
                Default::default(),
            );
            assert_eq!(flow.entry.rule_payload, labeled_payload);
        }
    }

    #[cfg(unix)]
    #[test]
    fn remote_rule_and_connection_projections_omit_delivery_secrets() {
        use crate::config::Config;
        use serde_json::json;
        use std::os::unix::fs::PermissionsExt;
        let dir = blazecore_test_support::isolated::private_temp_dir().unwrap();
        let path = dir.path().join("rules.json");
        std::fs::write(
            &path,
            r#"{"version":1,"rules":[{"domain":["example.com"]}]}"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = certificate.signing_key.serialize_pem();
        let source = json!({"url": "https://example.invalid/rules?token=QUERY_SENTINEL", "path": path,
        "download": {"bootstrap_url": "system", "client_chain": {
            "address": "127.0.0.1:443", "protocol": {"type": "tls",
                "cert": certificate.cert.pem(), "key": key,
                "protocol": {"type": "socks", "username": "user", "password": "PASSWORD_SENTINEL"}}
        }}});
        let configs: Vec<Config> = serde_json::from_value(json!([
            {"global_settings": {"rule_cache_dir": dir.path()}},
            {"clash_api_address": "127.0.0.1:0", "secret": "controller-secret"},
            {"address": "127.0.0.1:0", "protocol": {"type": "socks"}, "rules": [
                {"masks": {"all": [{"any": [source.clone()]}, {"not": {"not": source}}]}, "action": "allow"}
            ]}
        ])).unwrap();
        let mut captured = configs.clone();
        crate::control::catalog::CatalogDraft::capture(&mut captured).unwrap();
        let serialized = serde_json::to_string(&captured).unwrap();
        assert!(serialized.contains("QUERY_SENTINEL"));
        assert!(serialized.contains("PASSWORD_SENTINEL"));
        assert!(serialized.contains("PRIVATE KEY"));
        let mut validated = crate::config::create_server_configs(configs).unwrap();
        for rule in crate::config::resolved_visit::rules(&validated.configs) {
            let retained = serde_json::to_string(&rule.criteria.expression).unwrap();
            for secret in [
                "QUERY_SENTINEL",
                "PASSWORD_SENTINEL",
                "PRIVATE KEY",
                "download",
            ] {
                assert!(
                    !retained.contains(secret),
                    "delivery metadata retained in predicates: {secret}"
                );
            }
        }
        let registry = Arc::new(FlowRegistry::default());
        let projection = attach(&mut validated, 1, Some(registry.clone())).unwrap();
        let ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!()
        };
        let rule = server.rules.iter().next().unwrap();
        let description = rule.criteria.description.as_ref().unwrap();
        let guard = description.context.as_ref().unwrap().register(
            "tcp",
            &crate::address::NetLocation::from_str("example.com:443", None)
                .unwrap()
                .into(),
            Vec::new(),
            &description.payload,
            Default::default(),
        );
        for diagnostic in [
            serde_json::to_string(&projection).unwrap(),
            guard.entry.rule_payload.clone(),
        ] {
            assert!(diagnostic.contains("rules.json"));
            for secret in [
                "QUERY_SENTINEL",
                "PASSWORD_SENTINEL",
                "PRIVATE KEY",
                "CERTIFICATE",
                "download",
            ] {
                assert!(
                    !diagnostic.contains(secret),
                    "leaked {secret}: {diagnostic}"
                );
            }
        }
    }

    #[test]
    fn sudoku_mask_preserves_nested_rule_scope_and_flow_context() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let configs = serde_json::from_value(serde_json::json!([{
            "name": "masked",
            "address": "127.0.0.1:1080",
            "rules": "allow-all-direct",
            "protocol": {
                "type": "sudoku_mask",
                "protocol": {
                    "type": "tls",
                    "default_target": {
                        "cert": cert.cert.pem(),
                        "key": cert.signing_key.serialize_pem(),
                        "override_rules": "block-all",
                        "protocol": {"type": "socks"}
                    }
                }
            }
        }]))
        .unwrap();
        let mut validated = crate::config::create_server_configs(configs).unwrap();
        let registry = Arc::new(FlowRegistry::default());
        let rules = attach(&mut validated, 7, Some(registry.clone())).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["blazecore"]["scope"], "root");
        assert_eq!(rules[0]["proxy"], "DIRECT");
        assert_eq!(rules[1]["blazecore"]["inbound"], "masked");
        assert_eq!(
            rules[1]["blazecore"]["scope"],
            "root/sudoku_mask/tls/default"
        );
        assert_eq!(rules[1]["proxy"], "REJECT");

        let ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!()
        };
        assert_eq!(inbound_type(&server.protocol), "TLS");
        let ResolvedServerProxyConfig::SudokuMask(mask) = &server.protocol else {
            panic!()
        };
        let ResolvedServerProxyConfig::Tls {
            default_tls_target: Some(target),
            ..
        } = mask.protocol.as_ref()
        else {
            panic!()
        };
        let rule = target.override_rules.iter().next().unwrap();
        let context = rule
            .criteria
            .description
            .as_ref()
            .unwrap()
            .context
            .as_ref()
            .unwrap();
        assert!(Arc::ptr_eq(&context.registry, &registry));
        assert_eq!(context.generation, 7);
        assert_eq!(context.inbound, "masked");
        assert_eq!(context.scope, "root/sudoku_mask/tls/default");
        assert_eq!(context.protocol, "Socks5");
    }

    #[test]
    fn rule_projection_without_tracking_leaves_flow_context_absent() {
        let configs = serde_yaml::from_str(
            "- address: '127.0.0.1:1080'\n  protocol: {type: socks}\n  rules: allow-all-direct",
        )
        .unwrap();
        let mut validated = crate::config::create_server_configs(configs).unwrap();
        let rules = attach(&mut validated, 1, None).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["proxy"], "DIRECT");
        let ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!()
        };
        let rule = server.rules.iter().next().unwrap();
        assert!(
            rule.criteria
                .description
                .as_ref()
                .unwrap()
                .context
                .is_none()
        );
    }

    #[test]
    fn inherited_protocol_rules_are_projected_without_materializing_overrides() {
        let configs = serde_yaml::from_str(
            &serde_json::json!([
                {"clash_api_address":"127.0.0.1:9090","secret":"test"},
                {"name":"entry","address":"127.0.0.1:1080","rules":"allow-all-direct",
                 "protocol":{"type":"websocket","targets":[
                     {"protocol":{"type":"socks"}},
                     {"protocol":{"type":"socks"},"override_rules":"block-all"}
                 ]}}
            ])
            .to_string(),
        )
        .unwrap();
        let mut validated = crate::config::create_server_configs(configs).unwrap();
        let rules = attach(&mut validated, 1, Some(Arc::new(FlowRegistry::default()))).unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[1]["blazecore"]["scope"], "root/websocket/0");
        assert_eq!(rules[1]["blazecore"]["inherited"], true);
        assert_eq!(rules[1]["proxy"], "DIRECT");
        assert_eq!(rules[2]["proxy"], "REJECT");
        let ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!()
        };
        let ResolvedServerProxyConfig::Websocket { targets } = &server.protocol else {
            panic!()
        };
        assert!(targets.iter().next().unwrap().override_rules.is_empty());
    }
}
