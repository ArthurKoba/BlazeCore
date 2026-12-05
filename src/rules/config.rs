use std::io;

use blazecore_application::rule_source::{GroupShape, GroupStructure};
use serde::{Deserialize, Serializer};
use serde_json::Value;

use super::{Expression, MAX_DEPTH, Network, Protocol, invalid};
use crate::rule_set::RuleSource;

impl Expression {
    pub(crate) fn from_config(value: Value) -> io::Result<Self> {
        Self::parse_config(value, 0)
    }

    fn parse_config(value: Value, depth: usize) -> io::Result<Self> {
        if depth > MAX_DEPTH {
            return Err(invalid("rule nesting exceeds 100 levels"));
        }
        match value {
            Value::String(_) => decode(value).map(Self::Legacy),
            Value::Array(values) => {
                if values.is_empty() {
                    return Err(invalid("rule expression list cannot be empty"));
                }
                if values.iter().all(Value::is_string) {
                    return decode(Value::Array(values)).map(Self::Legacy);
                }
                Self::parse_children(values, depth).map(Self::Any)
            }
            Value::Object(fields) if fields.contains_key("path") || fields.contains_key("url") => {
                decode(Value::Object(fields)).map(Self::Source)
            }
            Value::Object(fields) => {
                if fields.len() != 1 {
                    return Err(invalid(
                        "a rule expression object requires exactly one predicate or a source",
                    ));
                }
                let (field, value) = fields.into_iter().next().unwrap();
                match field.as_str() {
                    "masks" => {
                        let valid = value.is_string()
                            || value.as_array().is_some_and(|values| {
                                !values.is_empty() && values.iter().all(Value::is_string)
                            });
                        if !valid {
                            return Err(invalid(
                                "a masks leaf requires a mask string or a nonempty list of mask strings; combine other predicates with all/any/not",
                            ));
                        }
                        decode(value).map(Self::Legacy)
                    }
                    "any_destination" => decode(value).map(Self::AnyDestination),
                    "domain" => decode(value).map(Self::Domain),
                    "domain_suffix" => decode(value).map(Self::DomainSuffix),
                    "subdomains" => decode(value).map(Self::Subdomains),
                    "domain_pattern" => decode(value).map(Self::DomainPattern),
                    "domain_keyword" => decode(value).map(Self::DomainKeyword),
                    "domain_regex" => decode(value).map(Self::DomainRegex),
                    "ip_cidr" => decode(value).map(Self::IpCidr),
                    "destination_port" => decode(value).map(Self::DestinationPort),
                    "destination_port_range" => decode(value).map(Self::DestinationPortRange),
                    "network" => decode_alternatives::<NetworkValue>(value)
                        .map(|items| Self::Network(items.into_iter().map(Into::into).collect())),
                    "protocol" => decode_alternatives::<ProtocolValue>(value)
                        .map(|items| Self::Protocol(items.into_iter().map(Into::into).collect())),
                    "rule_source_group" => decode(value).map(Self::RuleSourceGroup),
                    "rule_group" => Err(invalid(
                        "rule_group predicate was renamed; use {rule_source_group: name} and declare the group with rule_source_group",
                    )),
                    "all" => Self::parse_children(decode(value)?, depth).map(Self::All),
                    "any" => Self::parse_children(decode(value)?, depth).map(Self::Any),
                    "not" => Self::parse_config(value, depth + 1).map(|p| Self::Not(Box::new(p))),
                    _ => Err(invalid(format!("unknown rule predicate: {field}"))),
                }
            }
            _ => Err(invalid(
                "a rule expression requires a mask string, predicate object, or nonempty list",
            )),
        }
    }

    fn parse_children(values: Vec<Value>, depth: usize) -> io::Result<Vec<Self>> {
        if values.is_empty() {
            return Err(invalid("all/any requires at least one predicate"));
        }
        values
            .into_iter()
            .map(|v| Self::parse_config(v, depth + 1))
            .collect()
    }

    pub(crate) fn visit_sources(
        &mut self,
        visitor: &mut dyn FnMut(&mut RuleSource) -> io::Result<()>,
    ) -> io::Result<()> {
        match self {
            Self::Source(source) => visitor(source)?,
            Self::All(children) | Self::Any(children) => {
                for child in children {
                    child.visit_sources(visitor)?;
                }
            }
            Self::Not(child) => child.visit_sources(visitor)?,
            _ => {}
        }
        Ok(())
    }
}

impl GroupStructure for Expression {
    fn group_shape(&self) -> GroupShape<'_, Self> {
        match self {
            Self::RuleSourceGroup(name) => GroupShape::Reference(name),
            Self::All(children) | Self::Any(children) => GroupShape::Children(children),
            Self::Not(child) => GroupShape::Negated(child),
            _ => GroupShape::Leaf,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum NetworkValue {
    Tcp,
    Udp,
}

impl From<NetworkValue> for Network {
    fn from(value: NetworkValue) -> Self {
        match value {
            NetworkValue::Tcp => Self::Tcp,
            NetworkValue::Udp => Self::Udp,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProtocolValue {
    Stun,
    Dtls,
    Quic,
    Tls,
    Http,
    Wireguard,
    Discord,
}

impl From<ProtocolValue> for Protocol {
    fn from(value: ProtocolValue) -> Self {
        match value {
            ProtocolValue::Stun => Self::Stun,
            ProtocolValue::Dtls => Self::Dtls,
            ProtocolValue::Quic => Self::Quic,
            ProtocolValue::Tls => Self::Tls,
            ProtocolValue::Http => Self::Http,
            ProtocolValue::Wireguard => Self::Wireguard,
            ProtocolValue::Discord => Self::Discord,
        }
    }
}

pub(super) fn serialize_networks<S: Serializer>(
    values: &[Network],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(values.iter().map(|value| match value {
        Network::Tcp => "tcp",
        Network::Udp => "udp",
    }))
}

pub(super) fn serialize_protocols<S: Serializer>(
    values: &[Protocol],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(values.iter().map(|value| value.as_str()))
}

fn decode<T: serde::de::DeserializeOwned>(value: Value) -> io::Result<T> {
    serde_json::from_value(value).map_err(|e| invalid(e.to_string()))
}

fn decode_alternatives<T: serde::de::DeserializeOwned>(value: Value) -> io::Result<Vec<T>> {
    if value.is_string() {
        decode(value).map(|value| vec![value])
    } else {
        decode(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn traffic_conditions_parse_compose_and_round_trip() {
        use crate::rules::{Compiler, Network, Outcome, Protocol, Traffic};
        for field in ["conditions", "masks"] {
            let rule: crate::config::RuleConfig = serde_json::from_value(json!({
                field: {"all": [{"network": "udp"}, {"protocol": ["stun", "dtls", "discord"]}]}
            }))
            .unwrap();
            let encoded = serde_json::to_value(&rule).unwrap();
            let mut restored: crate::config::RuleConfig = serde_json::from_value(encoded).unwrap();
            assert_eq!(
                serde_json::to_value(&rule).unwrap(),
                serde_json::to_value(&restored).unwrap()
            );
            restored.compile(&mut Compiler::default()).unwrap();
            let predicate = restored.criteria.compiled.unwrap();
            assert!(predicate.dependencies.network && predicate.dependencies.protocol);
            for (traffic, expected) in [
                (Traffic::TCP, Outcome::Miss),
                (Traffic::UDP, Outcome::Miss),
                (
                    Traffic {
                        network: Network::Udp,
                        protocol: Some(Protocol::Stun),
                    },
                    Outcome::Match,
                ),
                (
                    Traffic {
                        network: Network::Udp,
                        protocol: Some(Protocol::Dtls),
                    },
                    Outcome::Match,
                ),
                (
                    Traffic {
                        network: Network::Udp,
                        protocol: Some(Protocol::Discord),
                    },
                    Outcome::Match,
                ),
            ] {
                assert_eq!(
                    predicate.evaluate_with_traffic(None, None, 443, Some(traffic)),
                    expected
                );
            }
        }
        let mut compiler = Compiler::default();
        let predicate = compiler
            .compile(Expression::from_config(json!({"not": {"protocol": "stun"}})).unwrap())
            .unwrap();
        assert_eq!(
            predicate.evaluate_with_traffic(None, None, 1, Some(Traffic::UDP)),
            Outcome::Match
        );
        for value in [
            json!({"network": "quic"}),
            json!({"protocol": "webrtc"}),
            json!({"protocol": ["stun", "typo"]}),
            json!({"network": null}),
            json!({"protocol": false}),
        ] {
            assert!(Expression::from_config(value).is_err());
        }
        for value in [json!({"network": []}), json!({"protocol": []})] {
            let expression = Expression::from_config(value).unwrap();
            let predicate = compiler.compile(expression).unwrap();
            assert_eq!(
                predicate.evaluate_with_traffic(None, None, 1, Some(Traffic::UDP)),
                Outcome::Miss
            );
        }
    }

    #[test]
    fn composite_errors_preserve_list_context_and_child_order() {
        for (value, message) in [
            (json!([]), "rule expression list cannot be empty"),
            (
                json!({"all": []}),
                "all/any requires at least one predicate",
            ),
            (
                json!({"any": []}),
                "all/any requires at least one predicate",
            ),
            (
                json!({"all": true}),
                "invalid type: boolean `true`, expected a sequence",
            ),
            (
                json!(["example.com", {"any": []}]),
                "all/any requires at least one predicate",
            ),
            (
                json!({"any": [{"unknown": true}, false]}),
                "unknown rule predicate: unknown",
            ),
        ] {
            let error = Expression::from_config(value).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn mask_leaf_diagnostics_describe_the_accepted_shapes() {
        for value in [
            json!([]),
            json!(null),
            json!(false),
            json!(5),
            json!({"domain": ["example.com"]}),
            json!(["example.com", {"destination_port": [443]}]),
            json!(["example.com", 5]),
        ] {
            let error = Expression::from_config(json!({"all": [{"masks": value}]})).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(
                error.to_string(),
                "a masks leaf requires a mask string or a nonempty list of mask strings; combine other predicates with all/any/not"
            );
        }
    }

    #[test]
    fn renamed_rule_group_hint_works_in_every_expression_position() {
        for form in ["direct", "list", "all", "any", "not"] {
            let wrap = |predicate| match form {
                "direct" => predicate,
                "list" => json!([predicate]),
                "not" => json!({"not": predicate}),
                operator => json!({operator: [predicate]}),
            };
            let error = Expression::from_config(wrap(json!({"rule_group": "other"}))).unwrap_err();
            assert_eq!(
                error.to_string(),
                "rule_group predicate was renamed; use {rule_source_group: name} and declare the group with rule_source_group"
            );
            Expression::from_config(wrap(json!({"rule_source_group": "other"}))).unwrap();
        }
    }

    #[test]
    fn composite_forms_share_the_same_depth_limit() {
        for form in ["list", "all", "any", "not"] {
            let wrap = |value| match form {
                "list" => json!([value]),
                "not" => json!({"not": value}),
                operator => json!({operator: [value]}),
            };
            let value =
                (0..MAX_DEPTH).fold(json!({"any_destination": true}), |value, _| wrap(value));
            Expression::from_config(value.clone()).unwrap();
            assert_eq!(
                Expression::from_config(wrap(value))
                    .unwrap_err()
                    .to_string(),
                "rule nesting exceeds 100 levels",
                "{form}"
            );
        }
    }

    #[test]
    fn discord_protocol_requires_udp_inspection() {
        let expression = Expression::from_config(json!({"protocol": "discord"})).unwrap();
        let predicate = crate::rules::Compiler::default()
            .compile(expression)
            .unwrap();
        assert!(predicate.dependencies.udp_protocol);
        assert!(!predicate.dependencies.tcp_protocol);
    }
}
