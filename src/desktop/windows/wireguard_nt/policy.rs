//! Canonical, bounded WFP rules. Local sockets and forwarded packets use distinct layers.
use super::scope;
use crate::config::windows_wireguard::WindowsWireguardPlan;
use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use std::io;

pub(super) const MAX_FILTERS: usize = 32768;
const CRYPTO: u64 = 0xe000_0000_0000_0000;
const ROUTE: u64 = 0xd000_0000_0000_0000;
const FALLBACK: u64 = 0x1000_0000_0000_0000;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Layer {
    Bind4,
    Bind6,
    Connect4,
    Connect6,
    Receive4,
    Receive6,
    Forward4,
    Forward6,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Field {
    App,
    Service,
    Protocol,
    LocalPort,
    RemotePort,
    Remote,
    NextHop,
    Arrival,
    Egress,
    Ingress,
    Source,
    Destination,
    Compartment,
    Flags,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Value {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    Prefix(IpNetwork),
    App,
    Service,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Condition {
    pub field: Field,
    pub value: Value,
    pub not: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Rule {
    pub layer: Layer,
    pub sources: bool,
    pub permit: bool,
    pub weight: u64,
    pub conditions: Vec<Condition>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Policy {
    pub rules: Vec<Rule>,
    pub quiesce: Vec<Rule>,
    pub ports: Vec<u16>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum BridgeDefault {
    Neither,
    Ingress,
    Egress,
}

fn c(field: Field, value: Value) -> Condition {
    Condition {
        field,
        value,
        not: false,
    }
}
fn rule(
    layer: Layer,
    sources: bool,
    permit: bool,
    weight: u64,
    mut conditions: Vec<Condition>,
) -> Rule {
    conditions.push(c(Field::Compartment, Value::U32(1)));
    Rule {
        layer,
        sources,
        permit,
        weight,
        conditions,
    }
}
fn family(v4: bool, pair: [Layer; 2]) -> Layer {
    pair[usize::from(!v4)]
}
fn priority(prefix: IpNetwork) -> u64 {
    ROUTE + (u64::from(prefix.prefix()) << 40)
}
impl Policy {
    pub(super) fn compile(plan: &WindowsWireguardPlan) -> io::Result<Self> {
        let mut policy = Self {
            rules: Vec::new(),
            quiesce: Vec::new(),
            ports: Vec::new(),
        };
        let mut sources = std::collections::BTreeMap::new();
        for interface in &plan.interfaces {
            let tunnel = scope::interface_luid(interface.adapter_guid)?;
            let underlay = scope::physical_luid(interface.underlay_guid)?;
            policy.ports.push(interface.listen_port);
            policy.reserve(interface.listen_port);
            let index = scope::interface_index(interface.adapter_guid)?;
            policy.quiesce_interface(tunnel, index);
            for peer in &interface.peers {
                for prefix in &peer.allowed_ips {
                    bind_source(&mut sources, *prefix, index)?;
                }
            }
            for layer in [Layer::Forward4, Layer::Forward6] {
                policy.rules.push(rule(
                    layer,
                    true,
                    false,
                    FALLBACK,
                    vec![c(Field::Ingress, Value::U32(index))],
                ));
                policy.rules.push(rule(
                    layer,
                    false,
                    false,
                    FALLBACK,
                    vec![c(Field::Ingress, Value::U32(index))],
                ));
            }
            for peer in &interface.peers {
                policy.crypto(interface.listen_port, peer.endpoint, underlay);
            }
            for prefix in &interface.routes {
                policy.local(*prefix, tunnel);
            }
            for address in &interface.addresses {
                policy.local(IpNetwork::from(address.ip()), tunnel);
            }
        }
        policy.add_forwarding(plan, &mut sources)?;
        for (prefix, index) in sources {
            policy.source_authority(prefix, index);
        }
        // Forwarding has no outer UDP exception. Each protected destination must have an ACL.
        for i in &plan.interfaces {
            for prefix in &i.routes {
                policy.rules.push(rule(
                    family(prefix.is_ipv4(), [Layer::Forward4, Layer::Forward6]),
                    false,
                    false,
                    priority(*prefix),
                    vec![c(Field::Destination, Value::Prefix(*prefix))],
                ));
            }
        }
        for layer in [
            Layer::Connect4,
            Layer::Connect6,
            Layer::Receive4,
            Layer::Receive6,
        ] {
            policy.rules.push(rule(
                layer,
                false,
                true,
                CRYPTO - 2,
                vec![c(Field::Flags, Value::U32(1))],
            ));
        }
        if policy.rules.len() + policy.quiesce.len() > MAX_FILTERS {
            return Err(io::Error::other("native WFP filter limit exceeded"));
        }
        Ok(policy)
    }
    fn add_forwarding(
        &mut self,
        plan: &WindowsWireguardPlan,
        sources: &mut std::collections::BTreeMap<IpNetwork, u32>,
    ) -> io::Result<()> {
        if plan.forwarding.is_empty() {
            return Ok(());
        }
        let routes = super::super::routes::RouteTable::read()?;
        let bridge = plan
            .packet_bridge
            .as_ref()
            .map(|bridge| bridge.adapter_guid.as_str());
        for acl in &plan.forwarding {
            let ingress_guid =
                uuid::Uuid::parse_str(&acl.ingress_guid).map_err(io::Error::other)?;
            let egress_guid = uuid::Uuid::parse_str(&acl.egress_guid).map_err(io::Error::other)?;
            let ingress = scope::forwarding_interface(ingress_guid, acl.source)?;
            let egress = scope::forwarding_interface(egress_guid, acl.destination)?;
            scope::verify_forwarding_route(routes.rows(), acl.destination, egress.0)?;
            let default = bridge_default(bridge, acl);
            if default != BridgeDefault::Ingress
                && !plan
                    .interfaces
                    .iter()
                    .any(|i| i.adapter_guid == ingress_guid)
            {
                bind_source(sources, acl.source, ingress.1)?;
            }
            self.forward(ingress.1, egress.0, acl.source, acl.destination, default);
            if default != BridgeDefault::Egress
                && !plan
                    .interfaces
                    .iter()
                    .any(|i| i.adapter_guid == egress_guid)
            {
                self.local(acl.destination, egress.0);
            }
        }
        Ok(())
    }

    fn quiesce_interface(&mut self, luid: u64, index: u32) {
        let weight = 0xf000_0000_0000_0000;
        for (layer, field, value) in [
            (Layer::Connect4, Field::NextHop, Value::U64(luid)),
            (Layer::Connect6, Field::NextHop, Value::U64(luid)),
            (Layer::Receive4, Field::Arrival, Value::U64(luid)),
            (Layer::Receive6, Field::Arrival, Value::U64(luid)),
            (Layer::Forward4, Field::Ingress, Value::U32(index)),
            (Layer::Forward6, Field::Ingress, Value::U32(index)),
            (Layer::Forward4, Field::Egress, Value::U64(luid)),
            (Layer::Forward6, Field::Egress, Value::U64(luid)),
        ] {
            self.quiesce
                .push(rule(layer, false, false, weight, vec![c(field, value)]));
        }
    }
    fn reserve(&mut self, port: u16) {
        for layer in [Layer::Bind4, Layer::Bind6] {
            let tuple = vec![
                c(Field::Protocol, Value::U8(17)),
                c(Field::LocalPort, Value::U16(port)),
            ];
            let mut owner = tuple.clone();
            owner.extend([c(Field::App, Value::App), c(Field::Service, Value::Service)]);
            self.rules.push(rule(layer, false, true, CRYPTO, owner));
            self.rules.push(rule(layer, false, false, FALLBACK, tuple));
        }
        // A fixed native socket may reach only declared crypto tuples, even in split profiles.
        for layer in [
            Layer::Connect4,
            Layer::Connect6,
            Layer::Receive4,
            Layer::Receive6,
        ] {
            self.rules.push(rule(
                layer,
                false,
                false,
                CRYPTO - 1,
                vec![
                    c(Field::Protocol, Value::U8(17)),
                    c(Field::LocalPort, Value::U16(port)),
                ],
            ));
        }
    }
    fn crypto(&mut self, port: u16, endpoint: std::net::SocketAddr, underlay: u64) {
        let v4 = endpoint.is_ipv4();
        for (layer, field) in [
            (
                family(v4, [Layer::Connect4, Layer::Connect6]),
                Field::NextHop,
            ),
            (
                family(v4, [Layer::Receive4, Layer::Receive6]),
                Field::Arrival,
            ),
        ] {
            self.rules.push(rule(
                layer,
                false,
                true,
                CRYPTO,
                vec![
                    c(Field::App, Value::App),
                    c(Field::Service, Value::Service),
                    c(Field::Protocol, Value::U8(17)),
                    c(Field::LocalPort, Value::U16(port)),
                    c(Field::RemotePort, Value::U16(endpoint.port())),
                    c(Field::Remote, Value::Prefix(IpNetwork::from(endpoint.ip()))),
                    c(field, Value::U64(underlay)),
                ],
            ));
        }
    }
    fn local(&mut self, prefix: IpNetwork, tunnel: u64) {
        for (layer, field) in [
            (
                family(prefix.is_ipv4(), [Layer::Connect4, Layer::Connect6]),
                Field::NextHop,
            ),
            (
                family(prefix.is_ipv4(), [Layer::Receive4, Layer::Receive6]),
                Field::Arrival,
            ),
        ] {
            let destination = vec![c(Field::Remote, Value::Prefix(prefix))];
            let mut owned = destination.clone();
            owned.push(c(field, Value::U64(tunnel)));
            self.rules
                .push(rule(layer, false, true, priority(prefix) + 1, owned));
            self.rules
                .push(rule(layer, false, false, priority(prefix), destination));
        }
    }
    fn source_authority(&mut self, prefix: IpNetwork, index: u32) {
        let layer = family(prefix.is_ipv4(), [Layer::Forward4, Layer::Forward6]);
        self.rules.push(rule(
            layer,
            true,
            true,
            priority(prefix) + 1,
            vec![
                c(Field::Source, Value::Prefix(prefix)),
                c(Field::Ingress, Value::U32(index)),
            ],
        ));
        self.rules.push(rule(
            layer,
            true,
            false,
            priority(prefix),
            vec![c(Field::Source, Value::Prefix(prefix))],
        ));
    }
    fn forward(
        &mut self,
        index: u32,
        egress: u64,
        source: IpNetwork,
        destination: IpNetwork,
        default: BridgeDefault,
    ) {
        let layer = family(source.is_ipv4(), [Layer::Forward4, Layer::Forward6]);
        let arrival = c(Field::Ingress, Value::U32(index));
        let next_hop = c(Field::Egress, Value::U64(egress));
        let target = c(Field::Destination, Value::Prefix(destination));
        let allow = vec![
            arrival.clone(),
            c(Field::Source, Value::Prefix(source)),
            target.clone(),
            next_hop.clone(),
        ];

        self.rules
            .push(rule(layer, true, false, FALLBACK, vec![arrival.clone()]));
        if default == BridgeDefault::Ingress {
            self.rules
                .push(rule(layer, true, true, priority(source) + 1, allow.clone()));
        }
        self.rules
            .push(rule(layer, false, true, priority(destination) + 1, allow));
        let mut deny = vec![target];
        if default == BridgeDefault::Egress {
            deny.push(next_hop);
        }
        self.rules
            .push(rule(layer, false, false, priority(destination), deny));
        self.rules
            .push(rule(layer, false, false, FALLBACK, vec![arrival]));
    }
}

fn bridge_default(
    bridge: Option<&str>,
    acl: &crate::config::windows_wireguard::WindowsWireguardForwardRule,
) -> BridgeDefault {
    if bridge == Some(acl.ingress_guid.as_str()) && acl.source.prefix() == 0 {
        BridgeDefault::Ingress
    } else if bridge == Some(acl.egress_guid.as_str()) && acl.destination.prefix() == 0 {
        BridgeDefault::Egress
    } else {
        BridgeDefault::Neither
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reservation_is_never_an_unqualified_process_or_udp_permit() {
        let mut p = Policy {
            rules: vec![],
            quiesce: vec![],
            ports: vec![],
        };
        p.reserve(51820);
        for r in p.rules.iter().filter(|r| r.permit) {
            for field in [
                Field::App,
                Field::Service,
                Field::Protocol,
                Field::LocalPort,
            ] {
                assert!(r.conditions.iter().any(|c| c.field == field));
            }
        }
    }
    #[test]
    fn forwarding_uses_actual_egress_and_has_no_crypto_exception() {
        let mut p = Policy {
            rules: vec![],
            quiesce: vec![],
            ports: vec![],
        };
        p.forward(
            3,
            7,
            "10.1.0.0/16".parse().unwrap(),
            "10.2.0.0/16".parse().unwrap(),
            BridgeDefault::Neither,
        );
        let r = p.rules.iter().find(|r| r.permit && !r.sources).unwrap();
        assert!(r.conditions.contains(&c(Field::Egress, Value::U64(7))));
        assert!(!r.conditions.iter().any(|c| matches!(
            c.field,
            Field::Protocol | Field::LocalPort | Field::RemotePort
        )));
        assert!(p.rules.iter().any(|r| r.sources && !r.permit));
    }
    #[test]
    fn default_bridge_rules_scope_replies_and_do_not_block_other_forwarding() {
        let mut policy = Policy {
            rules: vec![],
            quiesce: vec![],
            ports: vec![],
        };
        let default = "0.0.0.0/0".parse().unwrap();
        let site = "10.1.0.0/16".parse().unwrap();
        policy.forward(3, 8, site, default, BridgeDefault::Egress);
        policy.forward(4, 7, default, site, BridgeDefault::Ingress);

        let default_target = c(Field::Destination, Value::Prefix(default));
        let bridge = c(Field::Egress, Value::U64(8));
        let reply_target = c(Field::Destination, Value::Prefix(site));
        let native = c(Field::Egress, Value::U64(7));
        let deny_default = policy
            .rules
            .iter()
            .find(|rule| !rule.permit && rule.conditions.contains(&default_target))
            .unwrap();
        assert!(deny_default.conditions.contains(&bridge));
        let reply = policy
            .rules
            .iter()
            .find(|rule| rule.sources && rule.permit)
            .unwrap();
        assert!(reply.conditions.contains(&reply_target));
        assert!(reply.conditions.contains(&native));
        assert!(reply.conditions.contains(&c(Field::Ingress, Value::U32(4))));
        for rule in &policy.rules {
            rule.validate().unwrap();
        }
    }

    #[test]
    fn longest_prefix_authority_precedes_default_allow() {
        let mut p = Policy {
            rules: vec![],
            quiesce: vec![],
            ports: vec![],
        };
        p.local("0.0.0.0/0".parse().unwrap(), 7);
        p.local("10.2.0.0/16".parse().unwrap(), 8);
        assert!(p.rules[5].weight > p.rules[0].weight);
        assert!(
            p.rules
                .iter()
                .filter(|r| r.layer == Layer::Connect4 && r.permit)
                .all(|r| r.conditions.iter().any(|c| c.field == Field::NextHop))
        );
    }
}

impl Rule {
    pub(super) fn validate(&self) -> io::Result<()> {
        if self.conditions.len() > 16 {
            return Err(io::Error::other("too many WFP filter conditions"));
        }
        for (index, c) in self.conditions.iter().enumerate() {
            if self.conditions[..index].iter().any(|v| v.field == c.field)
                || !field_allowed(self.layer, c.field)
                || !value_allowed(c)
            {
                return Err(io::Error::other("invalid WFP layer/condition contract"));
            }
        }
        if !self
            .conditions
            .iter()
            .any(|c| c.field == Field::Compartment && c.value == Value::U32(1))
        {
            return Err(io::Error::other(
                "WFP guard requires the primary compartment",
            ));
        }
        Ok(())
    }
}
fn field_allowed(layer: Layer, field: Field) -> bool {
    match layer {
        Layer::Bind4 | Layer::Bind6 => matches!(
            field,
            Field::App | Field::Service | Field::Protocol | Field::LocalPort | Field::Compartment
        ),
        Layer::Connect4 | Layer::Connect6 => matches!(
            field,
            Field::App
                | Field::Service
                | Field::Protocol
                | Field::LocalPort
                | Field::RemotePort
                | Field::Remote
                | Field::NextHop
                | Field::Compartment
                | Field::Flags
        ),
        Layer::Receive4 | Layer::Receive6 => matches!(
            field,
            Field::App
                | Field::Service
                | Field::Protocol
                | Field::LocalPort
                | Field::RemotePort
                | Field::Remote
                | Field::Arrival
                | Field::Compartment
                | Field::Flags
        ),
        Layer::Forward4 | Layer::Forward6 => matches!(
            field,
            Field::Source
                | Field::Destination
                | Field::Egress
                | Field::Ingress
                | Field::Compartment
        ),
    }
}
fn value_allowed(c: &Condition) -> bool {
    match c.field {
        Field::App => c.value == Value::App,
        Field::Service => c.value == Value::Service,
        Field::Protocol => matches!(c.value, Value::U8(_)),
        Field::LocalPort | Field::RemotePort => matches!(c.value, Value::U16(_)),
        Field::Compartment | Field::Flags | Field::Ingress => matches!(c.value, Value::U32(_)),
        Field::NextHop | Field::Arrival | Field::Egress => matches!(c.value, Value::U64(_)),
        Field::Source | Field::Destination | Field::Remote => matches!(c.value, Value::Prefix(_)),
    }
}

fn bind_source(
    sources: &mut std::collections::BTreeMap<IpNetwork, u32>,
    prefix: IpNetwork,
    index: u32,
) -> io::Result<()> {
    if sources
        .insert(prefix, index)
        .is_some_and(|previous| previous != index)
    {
        return Err(io::Error::other(
            "ambiguous native authoritative source prefix",
        ));
    }
    Ok(())
}
#[cfg(test)]
mod source_tests {
    use super::*;
    fn decision(policy: &Policy, source: std::net::IpAddr, index: u32) -> bool {
        policy
            .rules
            .iter()
            .filter(|r| r.sources && r.layer == Layer::Forward4)
            .filter(|r| {
                r.conditions.iter().all(|c| match (c.field, &c.value) {
                    (Field::Source, Value::Prefix(prefix)) => prefix.contains(source),
                    (Field::Ingress, Value::U32(expected)) => *expected == index,
                    (Field::Compartment, Value::U32(1)) => true,
                    _ => false,
                })
            })
            .max_by_key(|r| r.weight)
            .is_some_and(|r| r.permit)
    }
    #[test]
    fn upstream_default_cannot_spoof_city_source_on_another_adapter() {
        let mut policy = Policy {
            rules: vec![],
            quiesce: vec![],
            ports: vec![],
        };
        policy.source_authority("0.0.0.0/0".parse().unwrap(), 7);
        policy.source_authority("10.2.0.0/16".parse().unwrap(), 8);
        assert!(decision(&policy, "198.51.100.1".parse().unwrap(), 7));
        assert!(!decision(&policy, "10.2.1.1".parse().unwrap(), 7));
        assert!(decision(&policy, "10.2.1.1".parse().unwrap(), 8));
        assert!(!decision(&policy, "10.2.1.1".parse().unwrap(), 9));
        let mut sources = std::collections::BTreeMap::new();
        bind_source(&mut sources, "10.2.0.0/16".parse().unwrap(), 7).unwrap();
        assert!(bind_source(&mut sources, "10.2.0.0/16".parse().unwrap(), 8).is_err());
    }
}

#[cfg(test)]
mod quiesce_tests {
    use super::*;
    #[test]
    fn same_prefix_foreign_peer_cannot_use_quiesced_native_ingress_or_egress() {
        let mut policy = Policy {
            rules: vec![],
            quiesce: vec![],
            ports: vec![],
        };
        policy.forward(
            3,
            7,
            "10.1.0.0/16".parse().unwrap(),
            "10.2.0.0/16".parse().unwrap(),
            BridgeDefault::Neither,
        );
        policy.quiesce_interface(7, 3);
        assert_eq!(policy.quiesce.len(), 8);
        for q in &policy.quiesce {
            assert!(!q.permit);
            q.validate().unwrap();
            assert!(q.weight > policy.rules.iter().map(|r| r.weight).max().unwrap());
            assert!(!q.conditions.iter().any(|c| matches!(
                c.field,
                Field::Protocol | Field::LocalPort | Field::RemotePort
            )));
        }
        for field in [
            Field::NextHop,
            Field::Arrival,
            Field::Ingress,
            Field::Egress,
        ] {
            assert!(
                policy
                    .quiesce
                    .iter()
                    .any(|r| r.conditions.iter().any(|c| c.field == field))
            );
        }
    }
}
