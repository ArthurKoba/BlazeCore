use std::collections::{BTreeMap, HashMap};
use std::io;
use std::num::{NonZeroU8, NonZeroU16, NonZeroU32};

use blazecore_domain::endpoint::{DirectIpFamily, Ipv4OptionPadding, TcpUserTimeout};

use super::anti_dpi::{ProfileBinding, TCP_REJECT_BEFORE_DIAL_REQUIRES};
use super::types::rules::RuleCriteria;
use super::{
    AntiDpiProfileConfig, AntiDpiProfileRef, ClientChain, ClientChainHop, ConfigSelection,
    DirectOutboundConfig, GlobalLimits, HopPlan, ResolvedClientChain, ResolvedClientProxyConfig,
    compiler, composition::invalid,
};
use crate::option_util::{NoneOrSome, OneOrSome};

pub(crate) const DIRECT_TCP_OPTIONS_AVAILABLE: bool = cfg!(target_os = "linux");
pub(crate) const DIRECT_IP_OPTIONS_AVAILABLE: bool = cfg!(any(target_os = "linux", windows));
pub(crate) const MAX_SEGMENT_SIZE_MIN_BYTES: u16 = 88;
pub(crate) const MAX_SEGMENT_SIZE_MAX_BYTES: u16 = 32767;
pub(crate) const RECEIVE_WINDOW_CLAMP_MIN_BYTES: u16 = 4096;
pub(crate) const RECEIVE_WINDOW_CLAMP_MAX_BYTES: u16 = u16::MAX;

struct DirectOptionInputs {
    max_segment_size: Option<u16>,
    receive_window_clamp: Option<u16>,
    udp_dont_fragment: bool,
    udp_allow_ipv4_fragmentation: bool,
    udp_ipv4_option_padding_bytes: Option<u8>,
    udp_hop_limit: Option<NonZeroU8>,
    udp_hop_limit_datagrams: Option<NonZeroU16>,
    tcp_hop_limit: Option<NonZeroU8>,
    tcp_user_timeout_ms: Option<u32>,
    tcp_notsent_lowat_bytes: Option<NonZeroU32>,
    ip_family: Option<DirectIpFamily>,
    tcp_inspection_timeout_ms: Option<u16>,
    tcp_inspection_max_bytes: Option<u32>,
    tcp_reject_before_dial: bool,
}

#[derive(Default)]
pub(super) struct Outbounds(BTreeMap<String, Outbound>);

struct Outbound {
    profile: Option<AntiDpiProfileRef>,
    chains: NoneOrSome<ResolvedClientChain>,
}

impl Outbounds {
    pub(super) fn compile(
        declarations: Vec<DirectOutboundConfig>,
        profiles: &BTreeMap<String, AntiDpiProfileConfig>,
        groups: &compiler::Groups,
        pems: &HashMap<String, String>,
        limits: GlobalLimits,
    ) -> io::Result<Self> {
        let mut outbounds = BTreeMap::new();
        for declaration in declarations {
            let DirectOutboundConfig {
                client_group,
                anti_dpi,
                client_chain,
                max_segment_size,
                receive_window_clamp,
                udp_dont_fragment,
                udp_allow_ipv4_fragmentation,
                udp_ipv4_option_padding_bytes,
                udp_hop_limit,
                udp_hop_limit_datagrams,
                tcp_hop_limit,
                tcp_user_timeout_ms,
                tcp_notsent_lowat_bytes,
                ip_family,
                tcp_inspection_timeout_ms,
                tcp_inspection_max_bytes,
                tcp_reject_before_dial,
            } = declaration;
            if client_group.trim().is_empty() {
                return Err(invalid(
                    "profiled Direct outbound requires a nonempty client_group",
                ));
            }
            if groups.contains_group(&client_group) || outbounds.contains_key(&client_group) {
                return Err(invalid(format!(
                    "client group already exists: {client_group}"
                )));
            }
            let outbound = compile_outbound(
                anti_dpi,
                client_chain,
                DirectOptionInputs {
                    max_segment_size,
                    receive_window_clamp,
                    udp_dont_fragment,
                    udp_allow_ipv4_fragmentation,
                    udp_ipv4_option_padding_bytes,
                    udp_hop_limit,
                    udp_hop_limit_datagrams,
                    tcp_hop_limit,
                    tcp_user_timeout_ms,
                    tcp_notsent_lowat_bytes,
                    ip_family,
                    tcp_inspection_timeout_ms,
                    tcp_inspection_max_bytes,
                    tcp_reject_before_dial,
                },
                profiles,
                groups,
                pems,
                limits,
            )
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("profiled Direct outbound {client_group:?}: {error}"),
                )
            })?;
            outbounds.insert(client_group, outbound);
        }
        Ok(Self(outbounds))
    }

    pub(super) fn bind_rule(
        &self,
        chains: &NoneOrSome<ClientChain>,
        criteria: &mut RuleCriteria,
    ) -> io::Result<Option<NoneOrSome<ResolvedClientChain>>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        if let Some(name) = single_group_reference(chains) {
            let Some(outbound) = self.0.get(name) else {
                return Ok(None);
            };
            if let Some(profile) = &outbound.profile {
                if criteria.anti_dpi.is_some() {
                    return Err(invalid(format!(
                        "profiled Direct outbound {name:?} cannot be combined with rule-level anti_dpi"
                    )));
                }
                criteria.anti_dpi = Some(Box::new(profile.clone()));
            }
            return Ok(Some(outbound.chains.clone()));
        }
        if let Some(name) = referenced_group_names(chains).find(|name| self.0.contains_key(*name)) {
            return Err(invalid(format!(
                "profiled Direct outbound {name:?} must be the sole hop in the sole route alternative"
            )));
        }
        Ok(None)
    }
}

fn compile_outbound(
    binding: Option<ProfileBinding>,
    client: ConfigSelection<super::ClientConfig>,
    options: DirectOptionInputs,
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    groups: &compiler::Groups,
    pems: &HashMap<String, String>,
    limits: GlobalLimits,
) -> io::Result<Outbound> {
    let direct = match &client {
        ConfigSelection::GroupName(name) => name == "direct",
        ConfigSelection::Config(client) => client.protocol.is_direct(),
    };
    if !direct {
        return Err(invalid(
            "client_chain must be direct or one inline Direct client",
        ));
    }
    let max_segment_size = validate_max_segment_size(options.max_segment_size)?;
    let receive_window_clamp = validate_tcp_option(
        options.receive_window_clamp,
        "receive_window_clamp",
        RECEIVE_WINDOW_CLAMP_MIN_BYTES,
        RECEIVE_WINDOW_CLAMP_MAX_BYTES,
    )?;
    let udp_dont_fragment = options.udp_dont_fragment;
    let udp_allow_ipv4_fragmentation = options.udp_allow_ipv4_fragmentation;
    let udp_hop_limit = options.udp_hop_limit;
    let udp_hop_limit_datagrams = options.udp_hop_limit_datagrams;
    let tcp_hop_limit = options.tcp_hop_limit;
    let tcp_user_timeout_ms = validate_tcp_user_timeout(options.tcp_user_timeout_ms)?;
    let tcp_notsent_lowat_bytes = validate_tcp_notsent_lowat(options.tcp_notsent_lowat_bytes)?;
    let ip_family = options.ip_family;
    let udp_ipv4_option_padding_bytes =
        validate_ipv4_option_padding(options.udp_ipv4_option_padding_bytes, ip_family)?;
    let has_ip_socket_options = validate_ip_socket_options(&options)?;
    let has_direct_options = max_segment_size.is_some()
        || receive_window_clamp.is_some()
        || has_ip_socket_options
        || udp_ipv4_option_padding_bytes.is_some()
        || tcp_user_timeout_ms.is_some()
        || tcp_notsent_lowat_bytes.is_some()
        || ip_family.is_some();
    let profile = bind_profile(binding, profiles, options)?;
    if profile.is_none() && !has_direct_options {
        return Err(invalid(
            "Direct outbound requires anti_dpi or max_segment_size or receive_window_clamp or udp_dont_fragment or udp_allow_ipv4_fragmentation or udp_ipv4_option_padding_bytes or udp_hop_limit or tcp_hop_limit or tcp_user_timeout_ms or tcp_notsent_lowat_bytes or ip_family",
        ));
    }
    let mut chain = compiler::compile_chain(
        OneOrSome::One(ClientChainHop::Single(client)),
        groups,
        pems,
        limits,
    )?;
    if has_direct_options {
        let OneOrSome::One(HopPlan::Single(client)) = &mut chain.hops else {
            return Err(invalid("Direct outbound options require one Direct hop"));
        };
        client.protocol = ResolvedClientProxyConfig::Direct {
            max_segment_size,
            receive_window_clamp,
            udp_dont_fragment,
            udp_allow_ipv4_fragmentation,
            udp_ipv4_option_padding_bytes,
            udp_hop_limit,
            udp_hop_limit_datagrams,
            tcp_hop_limit,
            tcp_user_timeout_ms,
            tcp_notsent_lowat_bytes,
            ip_family,
        };
    }
    let chains = NoneOrSome::One(chain);
    if let Some(profile) = &profile {
        profile.validate_chains(&chains)?;
    }
    Ok(Outbound { profile, chains })
}

fn validate_ip_socket_options(options: &DirectOptionInputs) -> io::Result<bool> {
    if options.udp_hop_limit_datagrams.is_some() && options.udp_hop_limit.is_none() {
        return Err(invalid("udp_hop_limit_datagrams requires udp_hop_limit"));
    }
    if options.udp_allow_ipv4_fragmentation {
        if options.udp_dont_fragment {
            return Err(invalid(
                "udp_allow_ipv4_fragmentation conflicts with udp_dont_fragment",
            ));
        }
        if options.ip_family != Some(DirectIpFamily::Ipv4Only) {
            return Err(invalid(
                "udp_allow_ipv4_fragmentation requires ip_family: ipv4_only",
            ));
        }
    }
    let ip_option = options
        .udp_dont_fragment
        .then_some("udp_dont_fragment")
        .or_else(|| options.udp_hop_limit.map(|_| "udp_hop_limit"))
        .or_else(|| options.tcp_hop_limit.map(|_| "tcp_hop_limit"))
        .or(options
            .udp_allow_ipv4_fragmentation
            .then_some("udp_allow_ipv4_fragmentation"));
    if !DIRECT_IP_OPTIONS_AVAILABLE && let Some(option) = ip_option {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{option} requires Linux or Windows"),
        ));
    }
    Ok(ip_option.is_some())
}

fn validate_ipv4_option_padding(
    bytes: Option<u8>,
    family: Option<DirectIpFamily>,
) -> io::Result<Option<Ipv4OptionPadding>> {
    let Some(bytes) = bytes else { return Ok(None) };
    if !DIRECT_IP_OPTIONS_AVAILABLE {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "udp_ipv4_option_padding_bytes requires Linux or Windows",
        ));
    }
    if family != Some(DirectIpFamily::Ipv4Only) {
        return Err(invalid(
            "udp_ipv4_option_padding_bytes requires ip_family: ipv4_only",
        ));
    }
    Ipv4OptionPadding::from_bytes(bytes)
        .map(Some)
        .ok_or_else(|| {
            invalid("udp_ipv4_option_padding_bytes must be a multiple of 4 from 4 to 40")
        })
}

fn validate_tcp_user_timeout(milliseconds: Option<u32>) -> io::Result<Option<TcpUserTimeout>> {
    let Some(milliseconds) = milliseconds else {
        return Ok(None);
    };
    if !DIRECT_TCP_OPTIONS_AVAILABLE {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tcp_user_timeout_ms requires Linux",
        ));
    }
    TcpUserTimeout::from_millis(milliseconds)
        .map(Some)
        .ok_or_else(|| {
            invalid(format!(
                "tcp_user_timeout_ms must be between {} and {}",
                TcpUserTimeout::MIN_MS,
                TcpUserTimeout::MAX_MS
            ))
        })
}

fn validate_tcp_notsent_lowat(bytes: Option<NonZeroU32>) -> io::Result<Option<NonZeroU32>> {
    if bytes.is_some() && !DIRECT_TCP_OPTIONS_AVAILABLE {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tcp_notsent_lowat_bytes requires Linux",
        ));
    }
    Ok(bytes)
}

fn bind_profile(
    binding: Option<ProfileBinding>,
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    tcp: DirectOptionInputs,
) -> io::Result<Option<AntiDpiProfileRef>> {
    let Some(binding) = binding else {
        if tcp.tcp_inspection_timeout_ms.is_some() {
            return Err(invalid(
                "tcp_inspection_timeout_ms requires an inspectable TCP anti_dpi binding",
            ));
        }
        if tcp.tcp_inspection_max_bytes.is_some() {
            return Err(invalid(
                "tcp_inspection_max_bytes requires an inspectable TCP anti_dpi binding",
            ));
        }
        if tcp.tcp_reject_before_dial {
            return Err(invalid(TCP_REJECT_BEFORE_DIAL_REQUIRES));
        }
        return Ok(None);
    };
    let mut profile = AntiDpiProfileRef::new(binding);
    profile.bind(profiles)?;
    if let Some(milliseconds) = tcp.tcp_inspection_timeout_ms {
        profile.set_tcp_inspection_timeout(milliseconds)?;
    }
    if let Some(max_bytes) = tcp.tcp_inspection_max_bytes {
        profile.set_tcp_inspection_max_bytes(max_bytes)?;
    }
    if tcp.tcp_reject_before_dial {
        profile.set_tcp_reject_before_dial()?;
    }
    Ok(Some(profile))
}

fn validate_max_segment_size(value: Option<u16>) -> io::Result<Option<NonZeroU16>> {
    validate_tcp_option(
        value,
        "max_segment_size",
        MAX_SEGMENT_SIZE_MIN_BYTES,
        MAX_SEGMENT_SIZE_MAX_BYTES,
    )
}

fn validate_tcp_option(
    value: Option<u16>,
    name: &str,
    min_bytes: u16,
    max_bytes: u16,
) -> io::Result<Option<NonZeroU16>> {
    let Some(value) = value else { return Ok(None) };
    if !DIRECT_TCP_OPTIONS_AVAILABLE {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{name} requires Linux"),
        ));
    }
    NonZeroU16::new(value)
        .filter(|value| (min_bytes..=max_bytes).contains(&value.get()))
        .map(Some)
        .ok_or_else(|| {
            invalid(format!(
                "{name} must be between {min_bytes} and {max_bytes} bytes"
            ))
        })
}

fn single_group_reference(chains: &NoneOrSome<ClientChain>) -> Option<&str> {
    let mut chains = chains.iter();
    let mut hops = chains.next()?.hops.iter();
    match (hops.next(), hops.next(), chains.next()) {
        (Some(ClientChainHop::Single(ConfigSelection::GroupName(name))), None, None) => Some(name),
        _ => None,
    }
}

fn referenced_group_names(chains: &NoneOrSome<ClientChain>) -> impl Iterator<Item = &str> {
    chains
        .iter()
        .flat_map(|chain| chain.hops.iter().flat_map(ClientChainHop::selections))
        .filter_map(|selection| match selection {
            ConfigSelection::GroupName(name) => Some(name.as_str()),
            ConfigSelection::Config(_) => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ResolvedConfig, ValidatedConfigs, create_server_configs};
    use blazecore_domain::anti_dpi::{
        DatagramStrategy, QuicRepeatBudget, RepeatCopies, Strategy, StreamStrategy, UdpProfiles,
    };
    use serde_json::{Value, json};

    fn config() -> Vec<Value> {
        vec![
            json!({"global_settings": {
                "anti_dpi_profiles": {
                    "split": {"strategy": "tcp_write_split", "first_write_bytes": 4}
                }
            }}),
            json!({
                "client_group": "protected",
                "anti_dpi": "split",
                "client_chain": {"protocol": {"type": "direct"}}
            }),
            json!({
                "address": "127.0.0.1:1080",
                "protocol": {"type": "socks"},
                "rules": [{"conditions": {"any_destination": true}, "client_chain": "protected"}]
            }),
        ]
    }

    fn transport_config() -> Vec<Value> {
        let mut configs = config();
        configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"] =
            json!({"strategy": "quic_initial_repeat"});
        configs[1]["anti_dpi"] = json!({"tcp": "split", "udp": "repeat"});
        configs
    }

    fn mss_config() -> Vec<Value> {
        let mut configs = config();
        configs[1] = json!({
            "client_group": "protected",
            "client_chain": "direct",
            "max_segment_size": 536,
        });
        configs
    }

    fn validate(configs: Vec<Value>) -> io::Result<ValidatedConfigs> {
        create_server_configs(
            serde_json::from_value(Value::Array(configs))
                .map_err(|error| invalid(error.to_string()))?,
        )
    }

    #[test]
    fn named_direct_ip_family_roundtrips_and_scopes_the_selected_route() {
        let mut configs = transport_config();
        configs[1]["ip_family"] = json!("ipv6_only");
        configs[2]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"conditions": {"any_destination": true}}));
        let declaration: crate::config::Config =
            serde_json::from_value(configs[1].clone()).unwrap();
        assert_eq!(serde_json::to_value(declaration).unwrap(), configs[1]);
        let validated = validate(configs.clone()).unwrap();
        let ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!("expected server");
        };
        assert_eq!(server.rules.iter().count(), 2);
        for (rule, expected) in server
            .rules
            .iter()
            .zip([Some(DirectIpFamily::Ipv6Only), None])
        {
            let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action
            else {
                panic!("expected allow rule");
            };
            let OneOrSome::One(HopPlan::Single(client)) =
                &client_chains.iter().next().unwrap().hops
            else {
                panic!("expected one Direct hop");
            };
            assert_eq!(client.protocol.direct_ip_family(), expected);
            assert_eq!(
                serde_json::to_value(&client.protocol).unwrap()["ip_family"],
                json!(expected.map(DirectIpFamily::as_str)),
            );
        }

        configs[1].as_object_mut().unwrap().remove("anti_dpi");
        configs[1]["ip_family"] = json!("ipv4_only");
        validate(configs.clone()).unwrap();
        for value in [Value::Null, json!("auto"), json!(6)] {
            configs[1]["ip_family"] = value;
            rejects(configs.clone(), "invalid profiled Direct outbound");
        }
    }

    fn rejects(configs: Vec<Value>, expected: &str) {
        let error = validate(configs).err().expect("invalid configuration");
        assert!(error.to_string().contains(expected), "{error}");
    }

    #[test]
    fn named_direct_tcp_inspection_timeout_requires_a_profile_and_valid_range() {
        let mut configs = config();
        let required = "tcp_inspection_timeout_ms requires an inspectable TCP anti_dpi binding";
        configs[1]["tcp_inspection_timeout_ms"] = json!(20);
        rejects(configs.clone(), required);
        for strategy in ["quic_initial_repeat", "tls_record_split"] {
            configs[0]["global_settings"]["anti_dpi_profiles"]["split"] =
                json!({"strategy": strategy});
            rejects(configs.clone(), required);
        }
        let mut no_binding = configs.clone();
        no_binding[1].as_object_mut().unwrap().remove("anti_dpi");
        rejects(no_binding, required);

        configs[0]["global_settings"]["anti_dpi_profiles"]["split"] = json!({
            "strategy": "tcp_hostname_split", "points": ["middle"],
        });
        for value in [0, 301] {
            configs[1]["tcp_inspection_timeout_ms"] = json!(value);
            rejects(configs.clone(), "tcp_inspection_timeout_ms must be 1..=300");
        }
        for value in [1, 300] {
            configs[1]["tcp_inspection_timeout_ms"] = json!(value);
            let declaration: crate::config::Config =
                serde_json::from_value(configs[1].clone()).unwrap();
            assert_eq!(serde_json::to_value(declaration).unwrap(), configs[1]);
            let valid = validate(configs.clone()).unwrap();
            let ResolvedConfig::Server(server) = &valid.configs[0] else {
                panic!("expected server")
            };
            let rule = server.rules.iter().next().unwrap();
            let profile = rule.criteria.anti_dpi.as_deref().unwrap();
            let budget = profile
                .strategies()
                .unwrap()
                .configured_tcp_inspection_budget()
                .unwrap();
            assert_eq!(budget.as_millis(), value);
        }
    }

    #[test]
    fn named_direct_tcp_inspection_limit_requires_a_profile_and_valid_range() {
        let mut configs = config();
        let field = "tcp_inspection_max_bytes";
        let required = "tcp_inspection_max_bytes requires an inspectable TCP anti_dpi binding";
        configs[1][field] = json!(20);
        rejects(configs.clone(), required);
        let mut no_binding = configs.clone();
        no_binding[1].as_object_mut().unwrap().remove("anti_dpi");
        rejects(no_binding, required);
        configs[0]["global_settings"]["anti_dpi_profiles"]["split"] =
            json!({"strategy": "quic_initial_repeat"});
        rejects(configs.clone(), required);

        configs[0]["global_settings"]["anti_dpi_profiles"]["split"] = json!({
            "strategy": "tcp_hostname_split", "points": ["middle"],
        });
        for value in [0, 65_537] {
            configs[1][field] = json!(value);
            rejects(
                configs.clone(),
                "tcp_inspection_max_bytes must be 1..=65536",
            );
        }
        for value in [Value::Null, json!("20"), json!(1.5)] {
            configs[1][field] = value;
            assert!(validate(configs.clone()).is_err());
        }
        for value in [1, 65_536] {
            configs[1][field] = json!(value);
            let declaration: crate::config::Config =
                serde_json::from_value(configs[1].clone()).unwrap();
            assert_eq!(serde_json::to_value(declaration).unwrap(), configs[1]);
            let valid = validate(configs.clone()).unwrap();
            let ResolvedConfig::Server(server) = &valid.configs[0] else {
                panic!("expected server")
            };
            let rule = server.rules.iter().next().unwrap();
            let profile = rule.criteria.anti_dpi.as_deref().unwrap();
            let limit = profile
                .strategies()
                .unwrap()
                .configured_tcp_inspection_limit()
                .unwrap();
            assert_eq!(limit.as_bytes(), value);
        }
    }

    #[test]
    fn named_direct_tcp_reject_before_dial_requires_a_rejecting_protocol_map() {
        let mut configs = transport_config();
        let field = "tcp_reject_before_dial";
        let required =
            "tcp_reject_before_dial requires a TCP anti_dpi protocol map that can reject";
        configs[1][field] = json!(true);
        for binding in [
            json!("split"),
            json!("repeat"),
            json!({"tcp": {"tls": "split", "http": {"action": "pass"}}}),
        ] {
            configs[1]["anti_dpi"] = binding;
            rejects(configs.clone(), required);
        }

        configs[1][field] = json!(false);
        assert!(validate(configs.clone()).is_ok());
        for invalid in [Value::Null, json!("true"), json!(1)] {
            configs[1][field] = invalid;
            assert!(validate(configs.clone()).is_err());
        }

        configs[1][field] = json!(true);
        for binding in [
            json!({"tcp": {"tls": "split", "unmatched": "reject"}}),
            json!({"tcp": {"tls": "split", "http": {"action": "reject"}}}),
        ] {
            configs[1]["anti_dpi"] = binding;
            let validated = validate(configs.clone()).unwrap();
            let ResolvedConfig::Server(server) = &validated.configs[0] else {
                panic!("expected server");
            };
            let rule = server.rules.iter().next().unwrap();
            let profiles = rule.criteria.anti_dpi.as_deref().unwrap();
            assert!(profiles.strategies().unwrap().tcp_reject_before_dial());
        }
    }

    #[test]
    fn direct_outbound_mss_requires_an_explicit_setting() {
        let mut configs = mss_config();
        configs[1]["max_segment_size"] = Value::Null;
        rejects(configs, "requires anti_dpi or max_segment_size");
    }

    #[test]
    fn direct_outbound_mss_is_rejected_inside_tcp_settings() {
        let mut configs = config();
        configs[1]["client_chain"]["tcp_settings"] = json!({"max_segment_size": 536});
        rejects(configs, "unknown field `max_segment_size`");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn direct_outbound_mss_is_rejected_at_load_on_other_platforms() {
        let mut configs = mss_config();
        configs.pop();
        let error = validate(configs).err().expect("unsupported configuration");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            error
                .to_string()
                .contains("max_segment_size requires Linux")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_outbound_receive_window_clamp_lowers_with_mss_and_tcp_profile() {
        let mut configs = mss_config();
        configs[1]["receive_window_clamp"] = json!(8192);
        configs[2]["rules"][0]["anti_dpi"] = json!("split");
        let result = validate(configs.clone()).unwrap();
        let ResolvedConfig::Server(server) = &result.configs[0] else {
            panic!("expected server");
        };
        let rule = server.rules.iter().next().unwrap();
        let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action
        else {
            panic!("expected allow route");
        };
        let chain = client_chains.iter().next().unwrap();
        let OneOrSome::One(HopPlan::Single(client)) = &chain.hops else {
            panic!("expected one Direct hop");
        };
        assert_eq!(client.protocol.max_segment_size(), NonZeroU16::new(536));
        assert_eq!(
            client.protocol.receive_window_clamp(),
            NonZeroU16::new(8192)
        );

        configs[1]["max_segment_size"] = Value::Null;
        configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"] =
            json!({"strategy": "quic_initial_repeat"});
        configs[2]["rules"][0]["anti_dpi"] = json!("repeat");
        rejects(
            configs,
            "receive_window_clamp requires a TCP-capable anti_dpi binding",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_outbound_receive_window_clamp_checks_range() {
        let mut configs = mss_config();
        configs[1]["max_segment_size"] = Value::Null;
        for value in [0, 4095] {
            configs[1]["receive_window_clamp"] = json!(value);
            rejects(
                configs.clone(),
                "receive_window_clamp must be between 4096 and 65535 bytes",
            );
        }
        for value in [4096, 65535] {
            configs[1]["receive_window_clamp"] = json!(value);
            validate(configs.clone()).unwrap();
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn direct_outbound_receive_window_clamp_is_rejected_at_load_on_other_platforms() {
        let mut configs = mss_config();
        configs.pop();
        configs[1]["max_segment_size"] = Value::Null;
        configs[1]["receive_window_clamp"] = json!(8192);
        let error = validate(configs).err().expect("unsupported configuration");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            error
                .to_string()
                .contains("receive_window_clamp requires Linux")
        );
    }

    #[test]
    fn named_direct_udp_dont_fragment_requires_a_boolean_and_enabled_option() {
        let mut configs = transport_config();
        configs[1]["anti_dpi"] = json!("repeat");
        for value in [Value::Null, json!("true"), json!(1)] {
            configs[1]["udp_dont_fragment"] = value;
            rejects(configs.clone(), "invalid profiled Direct outbound");
        }
        configs[1]["udp_dont_fragment"] = json!(false);
        validate(configs.clone()).unwrap();

        configs[1].as_object_mut().unwrap().remove("anti_dpi");
        rejects(
            configs,
            "Direct outbound requires anti_dpi or max_segment_size",
        );
    }

    #[test]
    fn named_direct_udp_hop_limit_requires_nonzero_byte() {
        let mut configs = transport_config();
        configs[1]["anti_dpi"] = json!("repeat");
        for value in [
            Value::Null,
            json!(0),
            json!(-1),
            json!(256),
            json!("37"),
            json!(1.5),
        ] {
            configs[1]["udp_hop_limit"] = value;
            rejects(configs.clone(), "invalid profiled Direct outbound");
        }
    }

    #[test]
    fn named_direct_udp_hop_limit_datagrams_requires_hop_limit_and_nonzero_u16() {
        let mut configs = transport_config();
        configs[1]["udp_hop_limit_datagrams"] = json!(1);
        rejects(
            configs.clone(),
            "udp_hop_limit_datagrams requires udp_hop_limit",
        );
        configs[1]["udp_hop_limit"] = json!(37);
        for value in [Value::Null, json!(0), json!(65536), json!("1")] {
            configs[1]["udp_hop_limit_datagrams"] = value;
            rejects(configs.clone(), "invalid profiled Direct outbound");
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn named_direct_udp_hop_limit_datagrams_lowers_the_configured_count() {
        let mut configs = transport_config();
        configs[1]["udp_hop_limit"] = json!(37);
        configs[1]["udp_hop_limit_datagrams"] = json!(65535);
        let result = validate(configs.clone()).unwrap();
        let ResolvedConfig::Server(server) = &result.configs[0] else {
            panic!("expected server");
        };
        let rule = server.rules.iter().next().unwrap();
        let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action
        else {
            panic!("expected allow route");
        };
        let chain = client_chains.iter().next().unwrap();
        let OneOrSome::One(HopPlan::Single(client)) = &chain.hops else {
            panic!("expected one Direct hop");
        };
        assert_eq!(
            client.protocol.udp_hop_limit_datagrams(),
            NonZeroU16::new(65535)
        );
        assert_eq!(
            serde_json::to_value(&client.protocol).unwrap()["udp_hop_limit_datagrams"],
            json!(65535)
        );
        configs[1]["anti_dpi"] = json!("split");
        rejects(
            configs,
            "udp_hop_limit requires a UDP-capable anti_dpi binding",
        );
    }

    #[test]
    fn named_direct_tcp_hop_limit_requires_nonzero_byte() {
        let mut configs = transport_config();
        for value in [Value::Null, json!(0), json!(256), json!("37"), json!(1.5)] {
            configs[1]["tcp_hop_limit"] = value;
            rejects(configs.clone(), "invalid profiled Direct outbound");
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn named_direct_tcp_hop_limit_accepts_bounds_and_tcp_bindings() {
        let mut configs = transport_config();
        configs[1].as_object_mut().unwrap().remove("anti_dpi");
        for limit in [1, 255] {
            configs[1]["tcp_hop_limit"] = json!(limit);
            let result = validate(configs.clone()).unwrap();
            let ResolvedConfig::Server(server) = &result.configs[0] else {
                panic!("expected server");
            };
            let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } =
                &server.rules.iter().next().unwrap().action
            else {
                panic!("expected an allow route");
            };
            let OneOrSome::One(HopPlan::Single(client)) =
                &client_chains.iter().next().unwrap().hops
            else {
                panic!("expected one Direct hop");
            };
            assert_eq!(client.protocol.tcp_hop_limit(), NonZeroU8::new(limit));
            assert!(client.protocol.udp_hop_limit().is_none());
            assert_eq!(
                serde_json::to_value(&client.protocol).unwrap()["tcp_hop_limit"],
                limit
            );
        }
        for binding in [json!("split"), json!({"tcp": "split", "udp": "repeat"})] {
            configs[1]["anti_dpi"] = binding;
            validate(configs.clone()).unwrap();
        }
        configs[1]["anti_dpi"] = json!("repeat");
        rejects(
            configs,
            "tcp_hop_limit requires a TCP-capable anti_dpi binding",
        );
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn named_direct_tcp_hop_limit_requires_linux_or_windows() {
        let mut configs = transport_config();
        configs[1]["tcp_hop_limit"] = json!(37);
        let error = validate(configs).err().expect("unsupported configuration");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            error
                .to_string()
                .contains("tcp_hop_limit requires Linux or Windows")
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn named_direct_udp_hop_limit_accepts_bounds_and_udp_bindings() {
        let mut configs = transport_config();
        configs[1].as_object_mut().unwrap().remove("anti_dpi");
        for limit in [1, 255] {
            configs[1]["udp_hop_limit"] = json!(limit);
            let result = validate(configs.clone()).unwrap();
            let ResolvedConfig::Server(server) = &result.configs[0] else {
                panic!("expected server");
            };
            let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } =
                &server.rules.iter().next().unwrap().action
            else {
                panic!("expected an allow route");
            };
            let OneOrSome::One(HopPlan::Single(client)) =
                &client_chains.iter().next().unwrap().hops
            else {
                panic!("expected one Direct hop");
            };
            assert_eq!(client.protocol.udp_hop_limit(), NonZeroU8::new(limit));
            assert_eq!(
                serde_json::to_value(&client.protocol).unwrap()["udp_hop_limit"],
                limit
            );
        }
        configs[1]["udp_dont_fragment"] = json!(true);
        configs[1]["anti_dpi"] = json!("repeat");
        validate(configs.clone()).unwrap();
        configs[1]
            .as_object_mut()
            .unwrap()
            .remove("udp_dont_fragment");
        configs[1]["anti_dpi"] = json!("split");
        rejects(
            configs,
            "udp_hop_limit requires a UDP-capable anti_dpi binding",
        );
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn named_direct_udp_hop_limit_requires_linux_or_windows() {
        let mut configs = transport_config();
        configs[1]["anti_dpi"] = json!("repeat");
        configs[1]["udp_hop_limit"] = json!(37);
        let error = validate(configs).err().expect("unsupported configuration");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            error
                .to_string()
                .contains("udp_hop_limit requires Linux or Windows")
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn named_direct_ipv4_option_padding_requires_ipv4_and_aligned_lengths() {
        const FIELD: &str = "udp_ipv4_option_padding_bytes";
        const FAMILY: &str = "udp_ipv4_option_padding_bytes requires ip_family: ipv4_only";
        let mut configs = transport_config();
        configs[1][FIELD] = json!(8);
        rejects(configs.clone(), FAMILY);
        configs[1]["ip_family"] = json!("ipv6_only");
        rejects(configs.clone(), FAMILY);
        configs[1]["ip_family"] = json!("ipv4_only");
        for value in [Value::Null, json!("8"), json!(256)] {
            configs[1][FIELD] = value;
            rejects(configs.clone(), "invalid profiled Direct outbound");
        }
        for length in [0, 3, 5, 39, 44] {
            configs[1][FIELD] = json!(length);
            rejects(configs.clone(), "must be a multiple of 4 from 4 to 40");
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn named_direct_ipv4_option_padding_lowers_and_accepts_udp_bindings() {
        const FIELD: &str = "udp_ipv4_option_padding_bytes";
        let mut configs = transport_config();
        configs[1]["ip_family"] = json!("ipv4_only");
        configs[1]["udp_dont_fragment"] = json!(true);
        for length in [4, 8, 40] {
            configs[1][FIELD] = json!(length);
            let result = validate(configs.clone()).unwrap();
            let ResolvedConfig::Server(server) = &result.configs[0] else {
                panic!("expected server");
            };
            let rule = server.rules.iter().next().unwrap();
            let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action
            else {
                panic!("expected allow route");
            };
            let OneOrSome::One(HopPlan::Single(client)) =
                &client_chains.iter().next().unwrap().hops
            else {
                panic!("expected one Direct hop");
            };
            assert_eq!(
                client.protocol.udp_ipv4_option_padding_bytes(),
                Ipv4OptionPadding::from_bytes(length)
            );
            assert_eq!(
                serde_json::to_value(&client.protocol).unwrap()[FIELD],
                length
            );
        }
        configs[1]
            .as_object_mut()
            .unwrap()
            .remove("udp_dont_fragment");
        configs[1]["anti_dpi"] = json!("split");
        rejects(
            configs,
            "udp_ipv4_option_padding_bytes requires a UDP-capable anti_dpi binding",
        );
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn named_direct_ipv4_option_padding_rejects_unsupported_builds() {
        let mut configs = transport_config();
        configs[1]["ip_family"] = json!("ipv4_only");
        configs[1]["udp_ipv4_option_padding_bytes"] = json!(8);
        rejects(
            configs,
            "udp_ipv4_option_padding_bytes requires Linux or Windows",
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn named_direct_ipv4_fragmentation_requires_an_explicit_compatible_route() {
        let mut configs = transport_config();
        configs[1] = json!({
            "client_group": "protected",
            "client_chain": "direct",
            "udp_allow_ipv4_fragmentation": true
        });
        for value in [Value::Null, json!(1), json!("true")] {
            let mut invalid_config = configs.clone();
            invalid_config[1]["udp_allow_ipv4_fragmentation"] = value;
            rejects(invalid_config, "invalid profiled Direct outbound");
        }
        rejects(
            configs.clone(),
            "udp_allow_ipv4_fragmentation requires ip_family: ipv4_only",
        );
        configs[1]["ip_family"] = json!("ipv6_only");
        rejects(
            configs.clone(),
            "udp_allow_ipv4_fragmentation requires ip_family: ipv4_only",
        );
        configs[1]["ip_family"] = json!("ipv4_only");
        configs[1]["udp_dont_fragment"] = json!(true);
        rejects(
            configs.clone(),
            "udp_allow_ipv4_fragmentation conflicts with udp_dont_fragment",
        );
        configs[1]
            .as_object_mut()
            .unwrap()
            .remove("udp_dont_fragment");

        let declaration: crate::config::Config =
            serde_json::from_value(configs[1].clone()).unwrap();
        assert_eq!(serde_json::to_value(declaration).unwrap(), configs[1]);
        let result = validate(configs.clone()).unwrap();
        let ResolvedConfig::Server(server) = &result.configs[0] else {
            panic!("expected server");
        };
        let rule = server.rules.iter().next().unwrap();
        let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action
        else {
            panic!("expected allow route");
        };
        let chain = client_chains.iter().next().unwrap();
        let OneOrSome::One(HopPlan::Single(client)) = &chain.hops else {
            panic!("expected one Direct hop");
        };
        assert!(client.protocol.udp_allow_ipv4_fragmentation());
        assert_eq!(
            serde_json::to_value(&client.protocol).unwrap()["udp_allow_ipv4_fragmentation"],
            json!(true)
        );

        configs[1]["anti_dpi"] = json!("repeat");
        validate(configs.clone()).unwrap();
        for binding in [json!("split"), json!({"tcp": {"tls": "split"}})] {
            configs[1]["anti_dpi"] = binding;
            rejects(
                configs.clone(),
                "udp_allow_ipv4_fragmentation requires a UDP-capable anti_dpi binding",
            );
        }
        configs[1]["udp_allow_ipv4_fragmentation"] = json!(false);
        let declaration: crate::config::Config =
            serde_json::from_value(configs[1].clone()).unwrap();
        assert!(
            serde_json::to_value(declaration)
                .unwrap()
                .get("udp_allow_ipv4_fragmentation")
                .is_none()
        );
        validate(configs).unwrap();
    }

    #[test]
    fn named_direct_tcp_user_timeout_rejects_malformed_values() {
        let mut configs = transport_config();
        for value in [Value::Null, json!(-1), json!("1500"), json!(4294967296u64)] {
            configs[1]["tcp_user_timeout_ms"] = value;
            rejects(configs.clone(), "invalid profiled Direct outbound");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn named_direct_tcp_user_timeout_lowers_socket_bounds_and_requires_tcp_binding() {
        const FIELD: &str = "tcp_user_timeout_ms";
        let mut configs = transport_config();
        for milliseconds in [0, TcpUserTimeout::MAX_MS + 1] {
            configs[1][FIELD] = json!(milliseconds);
            rejects(configs.clone(), "tcp_user_timeout_ms must be between");
        }
        for milliseconds in [TcpUserTimeout::MIN_MS, 1500, TcpUserTimeout::MAX_MS] {
            configs[1][FIELD] = json!(milliseconds);
            let result = validate(configs.clone()).unwrap();
            let ResolvedConfig::Server(server) = &result.configs[0] else {
                panic!("expected server");
            };
            let rule = server.rules.iter().next().unwrap();
            let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action
            else {
                panic!("expected allow route");
            };
            let OneOrSome::One(HopPlan::Single(client)) =
                &client_chains.iter().next().unwrap().hops
            else {
                panic!("expected one Direct hop");
            };
            assert_eq!(
                client.protocol.tcp_user_timeout_ms(),
                TcpUserTimeout::from_millis(milliseconds)
            );
            assert_eq!(
                serde_json::to_value(&client.protocol).unwrap()[FIELD],
                milliseconds
            );
        }
        configs[1]["anti_dpi"] = json!("repeat");
        rejects(
            configs,
            "tcp_user_timeout_ms requires a TCP-capable anti_dpi binding",
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn named_direct_tcp_user_timeout_rejects_unsupported_builds() {
        let mut configs = transport_config();
        configs[1]["tcp_user_timeout_ms"] = json!(1500);
        let error = validate(configs).err().expect("unsupported configuration");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            error
                .to_string()
                .contains("tcp_user_timeout_ms requires Linux")
        );
    }

    #[test]
    fn named_direct_tcp_notsent_lowat_requires_a_positive_u32() {
        let mut configs = transport_config();
        for value in [
            Value::Null,
            json!(0),
            json!(-1),
            json!("4096"),
            json!(4294967296u64),
        ] {
            configs[1]["tcp_notsent_lowat_bytes"] = value;
            rejects(configs.clone(), "invalid profiled Direct outbound");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn named_direct_tcp_notsent_lowat_lowers_and_requires_tcp_binding() {
        const FIELD: &str = "tcp_notsent_lowat_bytes";
        let mut configs = transport_config();
        for bytes in [1, 4096, u32::MAX] {
            configs[1][FIELD] = json!(bytes);
            let result = validate(configs.clone()).unwrap();
            let ResolvedConfig::Server(server) = &result.configs[0] else {
                panic!("expected server");
            };
            let rule = server.rules.iter().next().unwrap();
            let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action
            else {
                panic!("expected allow route");
            };
            let OneOrSome::One(HopPlan::Single(client)) =
                &client_chains.iter().next().unwrap().hops
            else {
                panic!("expected one Direct hop");
            };
            assert_eq!(
                client.protocol.tcp_notsent_lowat_bytes(),
                NonZeroU32::new(bytes)
            );
            assert_eq!(
                serde_json::to_value(&client.protocol).unwrap()[FIELD],
                bytes
            );
        }
        configs[1]["anti_dpi"] = json!("repeat");
        rejects(
            configs,
            "tcp_notsent_lowat_bytes requires a TCP-capable anti_dpi binding",
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn named_direct_tcp_notsent_lowat_rejects_unsupported_builds() {
        let mut configs = transport_config();
        configs[1]["tcp_notsent_lowat_bytes"] = json!(4096);
        let error = validate(configs).err().expect("unsupported configuration");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            error
                .to_string()
                .contains("tcp_notsent_lowat_bytes requires Linux")
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn named_direct_udp_dont_fragment_lowers_only_the_selected_route() {
        let mut configs = transport_config();
        configs[1] = json!({
            "client_group": "protected", "client_chain": "direct", "udp_dont_fragment": true,
        });
        configs[2]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"conditions": {"any_destination": true}}));
        let declaration: crate::config::Config =
            serde_json::from_value(configs[1].clone()).unwrap();
        assert_eq!(serde_json::to_value(declaration).unwrap(), configs[1]);
        let result = validate(configs.clone()).unwrap();
        let ResolvedConfig::Server(server) = &result.configs[0] else {
            panic!("expected server");
        };
        assert_eq!(server.rules.iter().count(), 2);
        for (rule, enabled) in server.rules.iter().zip([true, false]) {
            let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action
            else {
                panic!("expected allow route");
            };
            let chain = client_chains.iter().next().unwrap();
            let OneOrSome::One(HopPlan::Single(client)) = &chain.hops else {
                panic!("expected one Direct hop");
            };
            assert!(client.protocol.is_direct());
            assert_eq!(client.protocol.udp_dont_fragment(), enabled);
            assert_eq!(
                serde_json::to_value(&client.protocol).unwrap()["udp_dont_fragment"],
                if enabled { json!(true) } else { Value::Null }
            );
        }

        configs[1]["anti_dpi"] = json!("repeat");
        validate(configs.clone()).unwrap();
        configs[1]["anti_dpi"] = json!("split");
        rejects(
            configs,
            "udp_dont_fragment requires a UDP-capable anti_dpi binding",
        );
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn named_direct_udp_dont_fragment_requires_linux_or_windows() {
        let mut configs = transport_config();
        configs[1]["anti_dpi"] = json!("repeat");
        configs[1]["udp_dont_fragment"] = json!(true);
        let error = validate(configs).err().expect("unsupported configuration");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            error
                .to_string()
                .contains("udp_dont_fragment requires Linux or Windows")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_outbound_mss_lowers_only_the_named_route() {
        let mut configs = mss_config();
        configs[2]["rules"].as_array_mut().unwrap().push(json!({
            "conditions": {"any_destination": true},
        }));
        let declaration: crate::config::Config =
            serde_json::from_value(configs[1].clone()).unwrap();
        assert_eq!(serde_json::to_value(declaration).unwrap(), configs[1]);
        let result = validate(configs).unwrap();
        let ResolvedConfig::Server(server) = &result.configs[0] else {
            panic!("expected server");
        };
        assert_eq!(server.rules.iter().count(), 2);
        for (rule, max_segment_size) in server.rules.iter().zip([NonZeroU16::new(536), None]) {
            let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action
            else {
                panic!("expected allow route");
            };
            let chain = client_chains.iter().next().unwrap();
            let OneOrSome::One(HopPlan::Single(client)) = &chain.hops else {
                panic!("expected one Direct hop");
            };
            assert!(client.protocol.is_direct());
            assert_eq!(client.protocol.max_segment_size(), max_segment_size);
            assert!(rule.criteria.anti_dpi.is_none());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_outbound_mss_checks_range_and_named_profile_transport() {
        for size in [0, 87, 32768] {
            let mut configs = mss_config();
            configs.pop();
            configs[1]["max_segment_size"] = json!(size);
            rejects(
                configs,
                "max_segment_size must be between 88 and 32767 bytes",
            );
        }
        for size in [88, 32767] {
            assert_eq!(
                validate_max_segment_size(Some(size))
                    .unwrap()
                    .unwrap()
                    .get(),
                size
            );
        }

        let mut configs = transport_config();
        configs[1]["max_segment_size"] = json!(536);
        validate(configs.clone()).unwrap();
        configs[1]["anti_dpi"] = json!("repeat");
        rejects(
            configs,
            "max_segment_size requires a TCP-capable anti_dpi binding",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_outbound_mss_checks_rule_level_profile_transport() {
        let mut configs = mss_config();
        configs[2]["rules"][0]["anti_dpi"] = json!("split");
        let result = validate(configs.clone()).unwrap();
        let ResolvedConfig::Server(server) = &result.configs[0] else {
            panic!("expected server");
        };
        let rule = server.rules.iter().next().unwrap();
        let profile = rule.criteria.anti_dpi.as_ref().unwrap();
        assert!(matches!(
            profile.strategies().unwrap().fixed(),
            Some(Strategy::Stream(StreamStrategy::TcpWriteSplit(_)))
        ));

        configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"] =
            json!({"strategy": "quic_initial_repeat"});
        configs[2]["rules"][0]["anti_dpi"] = json!("repeat");
        rejects(
            configs,
            "max_segment_size requires a TCP-capable anti_dpi binding",
        );
    }

    #[test]
    fn profiled_direct_binds_only_the_selected_rule_after_expansion() {
        let mut configs = config();
        let inherited = configs[2]["rules"][0].clone();
        configs[2]["rules"] = json!(["shared", {"conditions": {"any_destination": true}}]);
        configs.push(json!({"rule_group": "shared", "rules": [inherited]}));
        let result = validate(configs).unwrap();
        let ResolvedConfig::Server(server) = &result.configs[0] else {
            panic!("expected server");
        };
        let mut rules = server.rules.iter();
        let inherited = rules.next().unwrap();
        let profile = inherited.criteria.anti_dpi.as_ref().unwrap();
        assert_eq!(serde_json::to_value(profile).unwrap(), json!("split"));
        assert!(profile.strategies().is_ok());
        assert!(rules.next().unwrap().criteria.anti_dpi.is_none());
    }

    #[test]
    fn profiled_direct_binds_distinct_transport_profiles() {
        for (strategy, expected) in [
            (
                "quic_initial_repeat",
                DatagramStrategy::QuicInitialRepeat(QuicRepeatBudget::default()),
            ),
            (
                "discord_discovery_repeat",
                DatagramStrategy::DiscordDiscoveryRepeat(Default::default()),
            ),
        ] {
            let mut configs = transport_config();
            configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"]["strategy"] =
                json!(strategy);
            let source: crate::config::Config = serde_json::from_value(configs[1].clone()).unwrap();
            assert_eq!(
                serde_json::to_value(source).unwrap()["anti_dpi"],
                configs[1]["anti_dpi"]
            );
            let result = validate(configs).unwrap();
            let ResolvedConfig::Server(server) = &result.configs[0] else {
                panic!("expected server");
            };
            let rule = server.rules.iter().next().unwrap();
            let profile = rule.criteria.anti_dpi.as_ref().unwrap();
            let strategies = profile.strategies().unwrap();
            assert!(matches!(
                strategies.fixed(),
                Some(Strategy::Stream(StreamStrategy::TcpWriteSplit(_)))
            ));
            assert_eq!(strategies.udp(), Some(UdpProfiles::Fixed(expected)));
            assert_eq!(
                serde_json::to_value(profile).unwrap(),
                json!({"tcp": "split", "udp": "repeat"})
            );
        }
    }

    #[test]
    fn profiled_direct_binds_and_validates_both_tcp_protocol_profiles() {
        use blazecore_domain::anti_dpi::{StrategyKind, TcpProfileDecision, TcpProtocol};

        let mut configs = transport_config();
        configs[0]["global_settings"]["anti_dpi_profiles"]["tls"] =
            json!({"strategy": "tls_record_split"});
        configs[1]["anti_dpi"] = json!({"tcp": {"tls": "tls", "http": "split"}});
        let validated = validate(configs.clone()).unwrap();
        let ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!("expected server");
        };
        let rule = server.rules.iter().next().unwrap();
        let profile = rule.criteria.anti_dpi.as_deref().unwrap();
        let strategies = profile.strategies().unwrap();
        assert_eq!(
            serde_json::to_value(profile).unwrap(),
            configs[1]["anti_dpi"]
        );
        assert!(strategies.udp().is_none());
        assert!(matches!(strategies.for_tcp(None), TcpProfileDecision::Pass));
        for (protocol, kind) in [
            (TcpProtocol::Tls, StrategyKind::TlsRecordSplit),
            (TcpProtocol::Http, StrategyKind::TcpWriteSplit),
        ] {
            let TcpProfileDecision::Apply(strategy) = strategies.for_tcp(Some(protocol)) else {
                panic!("expected a protocol profile");
            };
            assert_eq!(strategy.kind(), kind);
        }

        let mut wrong_lane = configs.clone();
        wrong_lane[1]["anti_dpi"]["tcp"]["http"] = json!("repeat");
        rejects(wrong_lane, "require TCP profiles");
        let mut with_udp = configs.clone();
        with_udp[1]["anti_dpi"]["udp"] = json!("repeat");
        assert!(validate(with_udp).is_ok());
        configs[1]["client_chain"]["tcp_settings"] = json!({"no_delay": false});
        rejects(configs, "tcp_write_split requires TCP_NODELAY");
    }

    #[test]
    fn profiled_direct_validates_unmatched_tcp_policy() {
        use blazecore_domain::anti_dpi::{TcpProfileDecision, TcpProtocol, TcpRejectReason};

        let mut configs = transport_config();
        for (lane, present, missing) in [
            ("tls", TcpProtocol::Tls, TcpProtocol::Http),
            ("http", TcpProtocol::Http, TcpProtocol::Tls),
        ] {
            configs[1]["anti_dpi"] = json!({"tcp": {"unmatched": "reject"}});
            configs[1]["anti_dpi"]["tcp"][lane] = json!("split");
            let validated = validate(configs.clone()).unwrap();
            let ResolvedConfig::Server(server) = &validated.configs[0] else {
                panic!("expected server");
            };
            let rule = server.rules.iter().next().unwrap();
            let profile = rule.criteria.anti_dpi.as_deref().unwrap();
            let strategies = profile.strategies().unwrap();
            assert_eq!(
                serde_json::to_value(profile).unwrap(),
                configs[1]["anti_dpi"]
            );
            assert!(matches!(
                strategies.for_tcp(Some(present)),
                TcpProfileDecision::Apply(_)
            ));
            assert!(matches!(
                strategies.for_tcp(Some(missing)),
                TcpProfileDecision::Reject(TcpRejectReason::Unmatched)
            ));
            assert!(matches!(
                strategies.for_tcp(None),
                TcpProfileDecision::Reject(TcpRejectReason::Unmatched)
            ));
        }

        configs[1]["anti_dpi"] = json!({"tcp": {"unmatched": "reject"}});
        rejects(
            configs.clone(),
            "anti_dpi.tcp requires at least one of tls or http",
        );
        configs[1]["anti_dpi"] = json!({"tcp": {"http": "split", "unmatched": "drop"}});
        rejects(configs, "invalid profiled Direct outbound");
    }

    #[test]
    fn profiled_direct_requires_a_named_profile_alongside_explicit_pass_lanes() {
        let tcp_required = "anti_dpi.tcp requires at least one of tls or http to name a profile";
        let udp_required = "anti_dpi.udp requires at least one of quic, discord, stun, wireguard, or dtls to name a profile";
        let mut base = transport_config();
        base[0]["global_settings"]["anti_dpi_profiles"]["voice"] =
            json!({"strategy": "discord_discovery_repeat"});
        for (transport, named_lane, pass_lane, profile, missing_profile) in [
            ("tcp", "tls", "http", "split", tcp_required),
            ("tcp", "http", "tls", "split", tcp_required),
            ("udp", "quic", "discord", "repeat", udp_required),
            ("udp", "discord", "quic", "voice", udp_required),
            ("udp", "quic", "stun", "repeat", udp_required),
            ("udp", "quic", "wireguard", "repeat", udp_required),
            ("udp", "quic", "dtls", "repeat", udp_required),
        ] {
            let mut configs = base.clone();
            let binding = json!({(transport): {
                (named_lane): profile, (pass_lane): {"action": "pass"}, "unmatched": "reject",
            }});
            configs[1]["anti_dpi"] = binding.clone();
            configs[2]["rules"][0]["conditions"] = json!({"protocol": pass_lane});
            validate(configs.clone()).unwrap();

            for invalid_lane in [
                json!({"action": "drop"}),
                json!({"action": "pass", "extra": true}),
            ] {
                configs[1]["anti_dpi"][transport][pass_lane] = invalid_lane;
                rejects(configs.clone(), "invalid profiled Direct outbound");
            }

            configs[1]["anti_dpi"] = binding;
            configs[1]["anti_dpi"][transport][named_lane] = json!({"action": "pass"});
            rejects(configs, missing_profile);
        }
    }

    #[test]
    fn profiled_direct_rejects_rules_restricted_to_explicitly_rejected_lanes() {
        use blazecore_domain::anti_dpi::{TcpProfileDecision, TcpProtocol, TcpRejectReason};

        let tcp = "anti_dpi strict TCP protocol map rejects every possible match for this rule";
        let udp = "anti_dpi strict UDP protocol map rejects every possible match for this rule";
        let mut base = transport_config();
        base[0]["global_settings"]["anti_dpi_profiles"]["voice"] =
            json!({"strategy": "discord_discovery_repeat"});

        for (transport, named_lane, rejected_lane, profile, diagnostic) in [
            ("tcp", "tls", "http", "split", tcp),
            ("tcp", "http", "tls", "split", tcp),
            ("udp", "quic", "discord", "repeat", udp),
            ("udp", "discord", "quic", "voice", udp),
            ("udp", "quic", "stun", "repeat", udp),
            ("udp", "quic", "wireguard", "repeat", udp),
            ("udp", "quic", "dtls", "repeat", udp),
        ] {
            let mut configs = base.clone();
            configs[1]["anti_dpi"] = json!({(transport): {
                (named_lane): profile, (rejected_lane): {"action": "reject"}, "unmatched": "pass",
            }});
            configs[2]["rules"][0]["conditions"] = json!({"protocol": rejected_lane});
            rejects(configs.clone(), diagnostic);

            configs[2]["rules"][0]["conditions"] = json!({"protocol": [rejected_lane, named_lane]});
            let validated = validate(configs.clone()).unwrap();
            if transport == "tcp" {
                let ResolvedConfig::Server(server) = &validated.configs[0] else {
                    panic!("expected server");
                };
                let rule = server.rules.iter().next().unwrap();
                let profile = rule.criteria.anti_dpi.as_deref().unwrap();
                let strategies = profile.strategies().unwrap();
                let rejected = if rejected_lane == "tls" {
                    TcpProtocol::Tls
                } else {
                    TcpProtocol::Http
                };
                assert!(matches!(
                    strategies.for_tcp(Some(rejected)),
                    TcpProfileDecision::Reject(TcpRejectReason::Explicit(protocol)) if protocol == rejected
                ));
                assert!(matches!(strategies.for_tcp(None), TcpProfileDecision::Pass));
            }

            configs[2]["rules"][0]["conditions"] = json!({"any_destination": true});
            validate(configs.clone()).unwrap();
            configs[1]["anti_dpi"][transport][named_lane] = json!({"action": "pass"});
            rejects(configs, "to name a profile");
        }
    }

    #[test]
    fn profiled_direct_rejects_proven_disjoint_strict_tcp_rules() {
        let mut configs = transport_config();
        configs[1]["anti_dpi"] = json!({"tcp": {"http": "split", "unmatched": "reject"}});
        let tls_or_quic = json!({"any": [{"protocol": "tls"}, {"protocol": "quic"}]});
        let disjoint =
            "anti_dpi strict TCP protocol map rejects every possible match for this rule";
        for conditions in [
            json!({"protocol": "tls"}),
            json!({"all": [{"network": "tcp"}, {"not": {"protocol": "http"}}]}),
            json!({"all": [{"protocol": "tls"}, {"masks": "example.test:443"}]}),
            tls_or_quic.clone(),
        ] {
            configs[2]["rules"][0]["conditions"] = conditions;
            rejects(configs.clone(), disjoint);
        }

        for conditions in [
            json!({"protocol": "http"}),
            json!({"not": {"protocol": "tls"}}),
            json!({"any": [{"protocol": "tls"}, {"destination_port": [443]}]}),
            json!({"masks": "example.test:443"}),
            json!({"all": [{"network": "tcp"}, {"network": "udp"}]}),
        ] {
            configs[2]["rules"][0]["conditions"] = conditions;
            validate(configs.clone()).unwrap();
        }

        configs[2]["rules"][0]["conditions"] = tls_or_quic;
        configs[1]["anti_dpi"]["udp"] = json!("repeat");
        validate(configs.clone()).unwrap();

        configs[2]["rules"][0]["conditions"] = json!({"protocol": "tls"});
        configs[1]["anti_dpi"] = json!({"tcp": {"http": "split"}});
        validate(configs).unwrap();
    }

    #[test]
    fn profiled_direct_rejects_proven_disjoint_strict_udp_rules() {
        let mut configs = transport_config();
        configs[1]["anti_dpi"] = json!({"udp": {"quic": "repeat", "unmatched": "reject"}});
        let disjoint =
            "anti_dpi strict UDP protocol map rejects every possible match for this rule";
        for conditions in [
            json!({"protocol": "discord"}),
            json!({"protocol": ["stun", "dtls", "wireguard"]}),
            json!({"all": [
                {"any": [{"protocol": "quic"}, {"protocol": "discord"}]},
                {"not": {"protocol": "quic"}},
            ]}),
        ] {
            configs[2]["rules"][0]["conditions"] = conditions;
            rejects(configs.clone(), disjoint);
        }

        for conditions in [
            json!({"protocol": "quic"}),
            json!({"any": [{"protocol": "discord"}, {"destination_port": [443]}]}),
            json!({"all": [{"network": "tcp"}, {"network": "udp"}]}),
            json!({"all": [
                {"network": "udp"},
                {"not": {"protocol": ["quic", "discord", "stun", "dtls", "wireguard"]}},
            ]}),
        ] {
            configs[2]["rules"][0]["conditions"] = conditions;
            validate(configs.clone()).unwrap();
        }

        configs[2]["rules"][0]["conditions"] =
            json!({"any": [{"protocol": "tls"}, {"protocol": "discord"}]});
        configs[1]["anti_dpi"]["tcp"] = json!({"tls": "split", "unmatched": "reject"});
        validate(configs.clone()).unwrap();
        configs[1]["anti_dpi"]["tcp"] = json!({"http": "split", "unmatched": "reject"});
        rejects(configs.clone(), disjoint);

        configs[2]["rules"][0]["conditions"] = json!({"protocol": "discord"});
        for binding in [json!("repeat"), json!({"udp": {"quic": "repeat"}})] {
            configs[1]["anti_dpi"] = binding;
            validate(configs.clone()).unwrap();
        }
    }

    #[test]
    fn profiled_direct_validates_udp_protocol_bindings() {
        let mut configs = transport_config();
        configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"]["max_initial_datagrams"] =
            json!(2);
        configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"]["repeat_window_ms"] =
            json!(50);
        configs[0]["global_settings"]["anti_dpi_profiles"]["discovery"] =
            json!({"strategy": "discord_discovery_repeat", "repeat_copies": 2});
        configs[0]["global_settings"]["anti_dpi_profiles"]["binding"] =
            json!({"strategy": "stun_binding_repeat", "repeat_copies": 2});
        configs[1]["anti_dpi"] =
            json!({"udp": {"quic": "repeat", "discord": "discovery", "stun": "binding"}});
        let validated = validate(configs.clone()).unwrap();
        let ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!("expected server");
        };
        let profile = server
            .rules
            .iter()
            .next()
            .unwrap()
            .criteria
            .anti_dpi
            .as_deref()
            .unwrap();
        let strategies = profile.strategies().unwrap();
        assert!(!strategies.supports_tcp());
        let Some(UdpProfiles::ByProtocol(protocols)) = strategies.udp() else {
            panic!("expected UDP protocol binding")
        };
        assert_eq!(
            protocols.quic(),
            Some(DatagramStrategy::QuicInitialRepeat(
                QuicRepeatBudget::new(2, 50).unwrap()
            ))
        );
        assert_eq!(
            protocols.discord(),
            Some(DatagramStrategy::DiscordDiscoveryRepeat(
                RepeatCopies::Two.into()
            ))
        );
        assert_eq!(
            protocols.stun(),
            Some(DatagramStrategy::StunBindingRepeat(
                RepeatCopies::Two.into()
            ))
        );
        assert_eq!(
            serde_json::to_value(profile).unwrap(),
            configs[1]["anti_dpi"]
        );

        for tcp in [
            json!("split"),
            json!({"tls": "split", "unmatched": "reject"}),
        ] {
            let mut paired = configs.clone();
            paired[1]["anti_dpi"]["tcp"] = tcp;
            assert!(validate(paired).is_ok());
        }
        let mut tcp_only_rule = configs.clone();
        tcp_only_rule[2]["rules"][0]["conditions"] = json!({"network": "tcp"});
        rejects(
            tcp_only_rule,
            "UDP profile is incompatible with a TCP-only rule",
        );
        let mut stun_only_rule = configs.clone();
        stun_only_rule[1]["anti_dpi"] = json!({"udp": {"stun": "binding", "unmatched": "reject"}});
        stun_only_rule[2]["rules"][0]["conditions"] = json!({"protocol": "stun"});
        validate(stun_only_rule).unwrap();
        let mut wireguard_only_rule = configs.clone();
        wireguard_only_rule[0]["global_settings"]["anti_dpi_profiles"]["wireguard"] =
            json!({"strategy": "wireguard_initiation_repeat", "repeat_copies": 2});
        wireguard_only_rule[1]["anti_dpi"] =
            json!({"udp": {"wireguard": "wireguard", "unmatched": "reject"}});
        wireguard_only_rule[2]["rules"][0]["conditions"] = json!({"protocol": "wireguard"});
        validate(wireguard_only_rule).unwrap();
        let mut dtls_only_rule = configs.clone();
        dtls_only_rule[0]["global_settings"]["anti_dpi_profiles"]["dtls"] =
            json!({"strategy": "dtls_client_hello_repeat", "repeat_copies": 2});
        dtls_only_rule[1]["anti_dpi"] = json!({"udp": {"dtls": "dtls", "unmatched": "reject"}});
        dtls_only_rule[2]["rules"][0]["conditions"] = json!({"protocol": "dtls"});
        validate(dtls_only_rule).unwrap();

        let mut reorder_rule = configs.clone();
        reorder_rule[0]["global_settings"]["anti_dpi_profiles"]["reorder"] =
            json!({"strategy": "quic_initial_reorder", "hold_ms": 100});
        reorder_rule[1]["anti_dpi"] = json!({"udp": {"quic": "reorder", "unmatched": "reject"}});
        reorder_rule[2]["rules"][0]["conditions"] = json!({"protocol": "quic"});
        validate(reorder_rule).unwrap();
        for (binding, why) in [
            (
                json!({"udp": {}}),
                "requires at least one of quic, discord, stun, wireguard, or dtls",
            ),
            (
                json!({"udp": {"quic": "discovery"}}),
                "anti_dpi.udp.quic requires quic_initial_repeat",
            ),
            (
                json!({"udp": {"discord": "repeat"}}),
                "anti_dpi.udp.discord requires discord_discovery_repeat",
            ),
            (
                json!({"udp": {"stun": "discovery"}}),
                "anti_dpi.udp.stun requires stun_binding_repeat",
            ),
            (
                json!({"udp": {"wireguard": "discovery"}}),
                "anti_dpi.udp.wireguard requires wireguard_initiation_repeat",
            ),
            (
                json!({"udp": {"dtls": "discovery"}}),
                "anti_dpi.udp.dtls requires dtls_client_hello_repeat",
            ),
            (
                json!({"tcp": "repeat", "udp": {"quic": "repeat"}}),
                "anti_dpi.tcp requires a TCP profile",
            ),
        ] {
            configs[1]["anti_dpi"] = binding;
            rejects(configs.clone(), why);
        }
    }

    #[test]
    fn profiled_direct_rejects_bad_transport_profile_maps() {
        for (binding, expected) in [
            (json!({"tcp": "split"}), "invalid profiled Direct outbound"),
            (json!({"udp": "repeat"}), "invalid profiled Direct outbound"),
            (
                json!({"tcp": "split", "udp": "repeat", "other": "split"}),
                "invalid profiled Direct outbound",
            ),
            (
                json!({"tcp": "repeat", "udp": "repeat"}),
                "anti_dpi.tcp requires a TCP profile",
            ),
            (
                json!({"tcp": "split", "udp": "split"}),
                "anti_dpi.udp requires a UDP profile",
            ),
            (
                json!({"tcp": "", "udp": "repeat"}),
                "unknown anti_dpi profile",
            ),
            (
                json!({"tcp": "split", "udp": "missing"}),
                "unknown anti_dpi profile",
            ),
        ] {
            let mut configs = transport_config();
            configs.pop();
            configs[1]["anti_dpi"] = binding;
            rejects(configs, expected);
        }
        let mut configs = transport_config();
        configs[1]["client_chain"]["tcp_settings"] = json!({"no_delay": false});
        rejects(configs, "requires TCP_NODELAY");

        let mut configs = transport_config();
        configs[2]["rules"][0]["anti_dpi"] = configs[1]["anti_dpi"].clone();
        rejects(configs, "invalid rules");
    }

    #[test]
    fn profiled_direct_rejects_bad_declarations_even_when_unused() {
        let mut base = config();
        base.pop();
        for (field, value, expected) in [
            ("anti_dpi", json!(""), "unknown anti_dpi profile"),
            ("anti_dpi", json!("missing"), "unknown anti_dpi profile"),
            (
                "client_group",
                json!("direct"),
                "client group already exists",
            ),
            (
                "client_chain",
                json!("generic"),
                "client_chain must be direct",
            ),
            (
                "client_chain",
                json!({"address": "127.0.0.1:1081", "protocol": {"type": "socks"}}),
                "client_chain must be direct",
            ),
            (
                "client_chain",
                json!({"protocol": {"type": "direct"}, "tcp_settings": {"no_delay": false}}),
                "requires TCP_NODELAY",
            ),
        ] {
            let mut configs = base.clone();
            configs[1][field] = value;
            rejects(configs, expected);
        }

        base.push(json!({"client_group": "protected", "client_chain": "direct"}));
        rejects(base, "client group already exists");
    }

    #[test]
    fn profiled_direct_rejects_conflicting_or_composed_rule_routes() {
        let mut configs = config();
        configs[2]["rules"][0]["anti_dpi"] = json!("split");
        rejects(configs, "cannot be combined with rule-level anti_dpi");

        for route in [
            json!({"chain": ["protected", "direct"]}),
            json!({"chain": [{"pool": ["protected", "direct"]}]}),
            json!([{"chain": ["protected"]}, {"chain": ["direct"]}]),
        ] {
            let mut configs = config();
            configs[2]["rules"][0]["client_chain"] = route;
            rejects(
                configs,
                "must be the sole hop in the sole route alternative",
            );
        }
    }

    #[test]
    fn profiled_direct_is_excluded_from_generic_groups_and_claims_control_names() {
        let mut configs = config();
        configs.push(json!({"client_group": "generic", "client_chain": "protected"}));
        rejects(configs, "references unknown group 'protected'");

        let mut configs = config();
        configs.push(json!({
            "dns_group": "resolver",
            "dns_servers": [{"url": "tcp://192.0.2.53", "client_chain": "protected"}]
        }));
        rejects(configs, "Unknown client group: protected");

        let mut configs = config();
        configs.push(json!({"clash_api_address": "127.0.0.1:9090", "secret": "test"}));
        let result = validate(configs).unwrap();
        let catalog = result.catalog.unwrap();
        assert!(!catalog.nodes.contains_key("protected"));

        for name in ["DIRECT", "REJECT", "GLOBAL", "ingress"] {
            let mut configs = config();
            configs[1]["client_group"] = json!(name);
            configs[2]["name"] = json!("ingress");
            configs.push(json!({"clash_api_address": "127.0.0.1:9090", "secret": "test"}));
            rejects(configs, "invalid or duplicate control name");
        }
    }
}
