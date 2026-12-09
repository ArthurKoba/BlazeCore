//! Owned final-egress guard; polling is not a plaintext-leak boundary.
use super::{
    super::command,
    journal::{FenceIdentity, Journal},
};
use crate::config::linux_wireguard::LinuxWireguardPlan;
use serde_json::{Value, json};
use std::io;

pub(super) struct Filter {
    journal: Journal,
    executable: String,
    table: String,
    policy: Value,
    indices: std::collections::BTreeMap<String, u32>,
    fence_table: String,
    fence_policy: Value,
    fence_identity: FenceIdentity,
}
impl Filter {
    pub(super) fn new(
        journal: Journal,
        plan: &LinuxWireguardPlan,
        fingerprint: [u8; 32],
        indices: std::collections::BTreeMap<String, u32>,
    ) -> io::Result<Self> {
        let suffix: String = fingerprint[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let table = format!("blazecore_native_{suffix}");
        let policy = policy(plan, &table, &indices);
        let fence_table = format!("{table}_fence");
        let fence_policy = fence_policy(plan, &fence_table, &indices);
        let fence_identity = FenceIdentity {
            table: fence_table.clone(),
            policy_fingerprint: aws_lc_rs::digest::digest(
                &aws_lc_rs::digest::SHA256,
                &serde_json::to_vec(&expected(&fence_policy, &indices)?)
                    .map_err(io::Error::other)?,
            )
            .as_ref()
            .try_into()
            .unwrap(),
        };
        Ok(Self {
            journal,
            executable: command::executable("nft")?,
            table,
            policy,
            indices,
            fence_table,
            fence_policy,
            fence_identity,
        })
    }
    async fn exists(&self, name: &str) -> io::Result<bool> {
        let bytes = command::run(
            self.journal.lease(),
            &self.executable,
            &["-j", "list", "tables"],
            &[],
        )
        .await?;
        let listing: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let entries = listing["nftables"]
            .as_array()
            .ok_or_else(|| io::Error::other("invalid native nft table listing"))?;
        Ok(entries
            .iter()
            .any(|entry| entry["table"]["family"] == "inet" && entry["table"]["name"] == name))
    }
    pub(super) async fn install(&self) -> io::Result<()> {
        if self.exists(&self.table).await? || self.exists(&self.fence_table).await? {
            return Err(io::Error::other(
                "refusing to acquire an existing native nft table",
            ));
        }
        let bytes = command::encode_nft(self.policy.clone())?;
        command::run(
            self.journal.lease(),
            &self.executable,
            &["-c", "-j", "-f", "-"],
            &bytes,
        )
        .await?;
        self.journal
            .arm_filter(&self.indices, &self.fence_identity)?;
        command::nft(self.journal.lease(), &self.executable, self.policy.clone()).await?;
        self.verify().await
    }
    pub(super) async fn verify(&self) -> io::Result<()> {
        if !self.journal.pending_filter()
            || self.journal.pending_fence()
            || !self.journal.fence_matches(&self.fence_identity)
        {
            return Err(io::Error::other("native egress generation is not active"));
        }
        self.verify_table(&self.table, &self.policy).await
    }
    async fn verify_table(&self, name: &str, policy: &Value) -> io::Result<()> {
        let bytes = command::run(
            self.journal.lease(),
            &self.executable,
            &["-j", "list", "table", "inet", name],
            &[],
        )
        .await?;
        let actual: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if normalize(actual, &self.indices)? != expected(policy, &self.indices)? {
            return Err(io::Error::other(
                "native nft guard semantics or identity changed",
            ));
        }
        Ok(())
    }
    /// A separately owned stop table fences data without rewriting foreign additions.
    pub(super) async fn quiesce(&self) -> io::Result<()> {
        if !self.journal.fence_authorized() {
            if self.journal.pending_filter() || self.journal.pending_fence() {
                return Err(io::Error::other(
                    "native stop policy was not durably authorized before activation",
                ));
            }
            return Ok(());
        }
        if !self.journal.fence_matches(&self.fence_identity) {
            return Err(io::Error::other(
                "native stop policy differs from its durable table/policy identity",
            ));
        }
        // Activation durably reserves the exact fence identity/policy/indices. An
        // I/O failure recording this later phase must not prevent the known stop.
        let phase = self.journal.arm_fence();
        if !self.exists(&self.fence_table).await? {
            command::nft(
                self.journal.lease(),
                &self.executable,
                self.fence_policy.clone(),
            )
            .await?;
        }
        self.verify_table(&self.fence_table, &self.fence_policy)
            .await?;
        phase
    }
    pub(super) async fn recover(&self) -> io::Result<()> {
        if !self.journal.pending_filter()
            && !self.journal.pending_fence()
            && !self.journal.fence_authorized()
        {
            return Ok(());
        }
        self.quiesce().await?;
        let mut commands = Vec::new();
        if self.journal.pending_filter() && self.exists(&self.table).await? {
            self.verify_table(&self.table, &self.policy).await?;
            commands.push(json!({"delete":{"table":{"family":"inet","name":self.table}}}));
        }
        self.verify_table(&self.fence_table, &self.fence_policy)
            .await?;
        commands.push(json!({"delete":{"table":{"family":"inet","name":self.fence_table}}}));
        command::nft(
            self.journal.lease(),
            &self.executable,
            json!({"nftables":commands}),
        )
        .await?;
        self.journal.clear_filters()
    }
}
fn meta(key: &str) -> Value {
    json!({"meta":{"key":key}})
}
fn equal(left: Value, right: Value) -> Value {
    json!({"match":{"op":"==","left":left,"right":right}})
}
fn address_match(prefix: ipnetwork::IpNetwork, field: &str) -> Vec<Value> {
    let (family, protocol) = if prefix.is_ipv4() {
        ("ipv4", "ip")
    } else {
        ("ipv6", "ip6")
    };
    vec![
        equal(meta("nfproto"), json!(family)),
        equal(
            json!({"payload":{"protocol":protocol,"field":field}}),
            json!({"prefix":{"addr":prefix.network().to_string(),"len":prefix.prefix()}}),
        ),
    ]
}
type Indices = std::collections::BTreeMap<String, u32>;
fn policy(plan: &LinuxWireguardPlan, table: &str, indices: &Indices) -> Value {
    let mut commands = vec![json!({"create":{"table":{"family":"inet","name":table}}})];
    add_source_rules(&mut commands, plan, table, indices);
    for (chain, hook, priority) in [
        ("output", "output", -10),
        ("forward", "forward", -10),
        ("egress", "postrouting", 300),
    ] {
        commands.push(json!({"add":{"chain":{"family":"inet","table":table,"name":chain,"type":"filter","hook":hook,"prio":priority,"policy":"accept"}}}));
        let mut rule = |expr: Vec<Value>| {
            commands.push(
                json!({"add":{"rule":{"family":"inet","table":table,"chain":chain,"expr":expr}}}),
            )
        };
        rule(vec![
            equal(meta("oifname"), json!("lo")),
            json!({"return":null}),
        ]);
        add_outer_rules(plan, indices, &mut rule);
        if chain != "forward" {
            add_neighbor_rules(plan, indices, &mut rule);
        }
        add_route_rules(plan, indices, &mut rule);
    }
    json!({"nftables":commands})
}
fn add_source_rules(
    commands: &mut Vec<Value>,
    plan: &LinuxWireguardPlan,
    table: &str,
    indices: &Indices,
) {
    commands.push(json!({"add":{"chain":{"family":"inet","table":table,"name":"source","type":"filter","hook":"prerouting","prio":-300,"policy":"accept"}}}));
    let mut rule = |expr: Vec<Value>| {
        commands.push(
            json!({"add":{"rule":{"family":"inet","table":table,"chain":"source","expr":expr}}}),
        )
    };
    for name in &plan.interfaces[0].scope.local_source_devices {
        if plan.interfaces[0]
            .scope
            .packet_bridge
            .as_ref()
            .is_some_and(|bridge| bridge.device_name == *name)
        {
            continue; // An L3 TUN has no data-link neighbor discovery.
        }
        for source in ["fe80::/10", "::/128"] {
            let mut local = neighbor_rule("iif", indices[name], Some(source.parse().unwrap()));
            local.insert(
                local.len() - 1,
                equal(
                    json!({"fib":{"result":"type","flags":["daddr"]}}),
                    json!("local"),
                ),
            );
            rule(local);
            let mut multicast = neighbor_rule("iif", indices[name], Some(source.parse().unwrap()));
            multicast.splice(
                multicast.len() - 1..multicast.len() - 1,
                address_match("ff02::/16".parse().unwrap(), "daddr"),
            );
            rule(multicast);
        }
    }
    add_source_authority_rules(plan, indices, &mut rule);
    for interface in &plan.interfaces {
        let index = indices[&interface.scope.device_name];
        for peer in &interface.peers {
            for prefix in &peer.allowed_ips {
                let mut allow = address_match(*prefix, "saddr");
                allow.extend([equal(meta("iif"), json!(index)), json!({"return":null})]);
                rule(allow);
            }
        }
        rule(vec![equal(meta("iif"), json!(index)), json!({"drop":null})]);
    }
    for name in &plan.interfaces[0].scope.local_source_devices {
        rule(vec![
            equal(meta("iif"), json!(indices[name])),
            json!({"drop":null}),
        ]);
    }
}
fn add_source_authority_rules(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    rule: &mut impl FnMut(Vec<Value>),
) {
    let mut sources = plan.interfaces[0].scope.source_routes.clone();
    sources.sort_by_key(|r| std::cmp::Reverse(r.prefix.prefix()));
    for source in sources {
        if source.prefix.prefix() == 0
            && plan.interfaces[0]
                .scope
                .packet_bridge
                .as_ref()
                .is_some_and(|bridge| bridge.device_name == source.device_name)
        {
            add_bridge_default_return_rules(
                plan,
                &source.device_name,
                source.prefix.is_ipv4(),
                indices[&source.device_name],
                rule,
            );
            continue;
        }
        let mut allow = address_match(source.prefix, "saddr");
        allow.extend([
            equal(meta("iif"), json!(indices[&source.device_name])),
            json!({"return":null}),
        ]);
        rule(allow);
        let mut deny = address_match(source.prefix, "saddr");
        deny.push(json!({"drop":null}));
        rule(deny);
    }
}

fn add_bridge_default_return_rules(
    plan: &LinuxWireguardPlan,
    bridge: &str,
    ipv4: bool,
    bridge_index: u32,
    rule: &mut impl FnMut(Vec<Value>),
) {
    for site in plan.interfaces[0].scope.bridge_return_sites(bridge, ipv4) {
        let mut allow = address_match(site, "daddr");
        allow.extend([
            equal(meta("iif"), json!(bridge_index)),
            json!({"return":null}),
        ]);
        rule(allow);
    }
}

fn neighbor_rule(direction: &str, index: u32, source: Option<ipnetwork::IpNetwork>) -> Vec<Value> {
    let kinds = if source.is_some_and(|p| p.ip().is_unspecified()) {
        json!("nd-neighbor-solicit")
    } else {
        json!({"set":["nd-neighbor-solicit","nd-neighbor-advert"]})
    };
    let mut expr = vec![
        equal(meta("nfproto"), json!("ipv6")),
        equal(meta(direction), json!(index)),
        equal(meta("l4proto"), json!("ipv6-icmp")),
        equal(
            json!({"payload":{"protocol":"ip6","field":"hoplimit"}}),
            json!(255),
        ),
        equal(
            json!({"payload":{"protocol":"icmpv6","field":"type"}}),
            kinds,
        ),
    ];
    if let Some(prefix) = source {
        expr.extend(address_match(prefix, "saddr"));
    }
    expr.push(json!({"return":null}));
    expr
}

fn add_outer_rules(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    rule: &mut impl FnMut(Vec<Value>),
) {
    for interface in &plan.interfaces {
        let scope = &interface.scope;
        for route in &scope.underlay_routes {
            let mut expr = address_match(route.prefix, "daddr");
            expr.extend([
                equal(meta("mark"), json!(scope.underlay_mark)),
                equal(meta("oif"), json!(indices[&scope.underlay_device])),
                equal(meta("l4proto"), json!("udp")),
                equal(
                    json!({"payload":{"protocol":"udp","field":"sport"}}),
                    json!(scope.listen_port),
                ),
                json!({"return":null}),
            ]);
            rule(expr);
        }
        rule(vec![
            equal(meta("mark"), json!(scope.underlay_mark)),
            json!({"drop":null}),
        ]);
    }
}
fn add_neighbor_rules(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    rule: &mut impl FnMut(Vec<Value>),
) {
    for (name, index) in indices {
        if plan.interfaces.iter().any(|i| i.scope.device_name == *name) {
            continue;
        }
        let mut expr = neighbor_rule("oif", *index, None);
        expr.insert(0, equal(meta("iif"), json!(0)));
        rule(expr);
    }
}
fn add_route_rules(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    rule: &mut impl FnMut(Vec<Value>),
) {
    let mut routes = plan.interfaces[0].scope.protected_routes.clone();
    routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.prefix()));
    for route in routes {
        let mut allow = address_match(route.prefix, "daddr");
        if route.output_only {
            allow.push(equal(meta("iif"), json!(0)));
        }
        allow.extend([
            equal(meta("oif"), json!(indices[&route.device_name])),
            json!({"return":null}),
        ]);
        rule(allow);
        let mut deny = address_match(route.prefix, "daddr");
        deny.push(json!({"drop":null}));
        rule(deny);
    }
}

fn fence_policy(plan: &LinuxWireguardPlan, table: &str, indices: &Indices) -> Value {
    let mut commands = vec![json!({"create":{"table":{"family":"inet","name":table}}})];
    for (chain, hook, priority) in [
        ("source", "prerouting", -301),
        ("output", "output", -11),
        ("forward", "forward", -11),
        ("egress", "postrouting", 301),
    ] {
        commands.push(json!({"add":{"chain":{"family":"inet","table":table,"name":chain,"type":"filter","hook":hook,"prio":priority,"policy":"accept"}}}));
        let mut rule = |expr: Vec<Value>| {
            commands.push(
                json!({"add":{"rule":{"family":"inet","table":table,"chain":chain,"expr":expr}}}),
            )
        };
        add_fence_rules(plan, indices, chain, &mut rule);
    }
    json!({"nftables":commands})
}
fn add_fence_rules(
    plan: &LinuxWireguardPlan,
    indices: &Indices,
    chain: &str,
    rule: &mut impl FnMut(Vec<Value>),
) {
    let direction = if chain == "source" { "iif" } else { "oif" };
    for interface in &plan.interfaces {
        rule(vec![
            equal(
                meta(direction),
                json!(indices[&interface.scope.device_name]),
            ),
            json!({"drop":null}),
        ]);
    }
    if chain == "source" {
        return;
    }
    rule(vec![
        equal(meta("oifname"), json!("lo")),
        json!({"return":null}),
    ]);
    for route in &plan.interfaces[0].scope.protected_routes {
        let mut deny = address_match(route.prefix, "daddr");
        deny.push(json!({"drop":null}));
        rule(deny);
    }
}

fn expected(
    policy: &Value,
    indices: &std::collections::BTreeMap<String, u32>,
) -> io::Result<Value> {
    let commands = policy["nftables"]
        .as_array()
        .ok_or_else(|| io::Error::other("invalid native nft policy"))?;
    normalize(
        json!({"nftables":commands.iter().map(|c| c.get("create").or_else(|| c.get("add")).unwrap().clone()).collect::<Vec<_>>()}),
        indices,
    )
}
fn normalize(
    mut document: Value,
    indices: &std::collections::BTreeMap<String, u32>,
) -> io::Result<Value> {
    let entries = document["nftables"]
        .as_array_mut()
        .ok_or_else(|| io::Error::other("invalid native nft readback"))?;
    entries.retain(|entry| entry.get("metainfo").is_none());
    for entry in entries.iter_mut() {
        for kind in ["table", "chain", "rule"] {
            if let Some(object) = entry.get_mut(kind).and_then(Value::as_object_mut) {
                object.remove("handle");
            }
        }
    }
    for entry in entries.iter_mut() {
        if let Some(expr) = entry
            .get_mut("rule")
            .and_then(|r| r.get_mut("expr"))
            .and_then(Value::as_array_mut)
        {
            normalize_expressions(expr, indices);
        }
    }
    entries.sort_by_key(|entry| {
        if entry.get("table").is_some() {
            (0, String::new())
        } else if let Some(chain) = entry.get("chain") {
            (1, chain["name"].as_str().unwrap_or("").to_owned())
        } else {
            (2, entry["rule"]["chain"].as_str().unwrap_or("").to_owned())
        }
    });
    Ok(document)
}
fn normalize_expressions(expr: &mut Vec<Value>, indices: &std::collections::BTreeMap<String, u32>) {
    let protocols: Vec<_> = expr
        .iter()
        .filter_map(|e| {
            e["match"]["left"]["payload"]["protocol"]
                .as_str()
                .map(str::to_owned)
        })
        .collect();
    expr.retain(|e| {
        let m = &e["match"];
        let key = m["left"]["meta"]["key"].as_str();
        let implied = match (key, m["right"].as_str()) {
            (Some("nfproto"), Some("ipv4")) => Some("ip"),
            (Some("nfproto"), Some("ipv6")) => Some("ip6"),
            (Some("l4proto"), Some("udp")) => Some("udp"),
            (Some("l4proto"), Some("ipv6-icmp")) => Some("icmpv6"),
            _ => None,
        };
        !(m["op"] == "==" && implied.is_some_and(|p| protocols.iter().any(|other| other == p)))
    });
    for e in expr {
        if let Some(m) = e.get_mut("match") {
            if matches!(m["left"]["meta"]["key"].as_str(), Some("iif" | "oif"))
                && let Some(index) = m["right"].as_str().and_then(|name| {
                    indices
                        .get(name)
                        .copied()
                        .or_else(|| name.parse::<u32>().ok().filter(|n| n.to_string() == name))
                })
            {
                m["right"] = json!(index);
            }
            if let Some(prefix) = m["right"].get("prefix") {
                let host = prefix["addr"]
                    .as_str()
                    .and_then(|addr| addr.parse::<std::net::IpAddr>().ok())
                    .is_some_and(|ip| prefix["len"] == if ip.is_ipv4() { 32 } else { 128 });
                if host {
                    m["right"] = prefix["addr"].clone();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guard_normalization_ignores_handles_but_preserves_hook_and_verdict() {
        let wanted = json!({"nftables":[{"chain":{"name":"egress","hook":"postrouting","prio":300}},{"rule":{"expr":[{"drop":null}]}}]});
        let mut actual = wanted.clone();
        actual["nftables"][0]["chain"]["handle"] = json!(2);
        assert_eq!(normalize(actual, &Default::default()).unwrap(), wanted);
        let mut drift = wanted.clone();
        drift["nftables"][0]["chain"]["prio"] = json!(-10);
        assert_ne!(normalize(drift, &Default::default()).unwrap(), wanted);
    }
    fn nd_policy() -> Value {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let source = json!({"protected_table":176,"local_routes":[{"device_name":"lan","prefix":"fd10::/64"}],"local_sources":[{"device_name":"lan","prefixes":["fd10::/64"]}],"interfaces":[{"role":"server","device_name":"native0","device_alias":"native-test","backend":"require_native","private_key":STANDARD.encode([1;32]),"listen_port":51820,"mtu":1408,"addresses":["fd88::1/128"],"routes":["fd20::/64"],"underlay_device":"wan","underlay_routes":[{"prefix":"192.0.2.0/24"}],"underlay_mark":16994,"underlay_table":177,"peers":[{"public_key":STANDARD.encode([2;32]),"allowed_ips":["fd20::/64"]}]}]});
        let plan = crate::config::linux_wireguard::compile(
            serde_json::from_value(source).unwrap(),
            Default::default(),
        )
        .unwrap();
        policy(
            &plan,
            "test",
            &Indices::from([("native0".into(), 2), ("wan".into(), 3), ("lan".into(), 4)]),
        )
    }
    fn nd_match(expression: &Value, source: std::net::IpAddr, kind: &str) -> bool {
        let m = &expression["match"];
        let left = &m["left"];
        let right = &m["right"];
        match (
            left["meta"]["key"].as_str(),
            left["payload"]["field"].as_str(),
        ) {
            (Some("iif"), _) => *right == 4,
            (Some("nfproto"), _) => *right == "ipv6",
            (Some("l4proto"), _) => *right == "ipv6-icmp",
            (_, Some("hoplimit")) => *right == 255,
            (_, Some("type")) => {
                *right == kind
                    || right["set"]
                        .as_array()
                        .is_some_and(|s| s.contains(&json!(kind)))
            }
            (_, Some("saddr")) => format!(
                "{}/{}",
                right["prefix"]["addr"].as_str().unwrap(),
                right["prefix"]["len"]
            )
            .parse::<ipnetwork::IpNetwork>()
            .unwrap()
            .contains(source),
            (_, Some("daddr")) => false, // This regression uses local unicast delivery.
            _ => left.get("fib").is_some() && *right == "local",
        }
    }
    fn nd_allowed(policy: &Value, source: &str, kind: &str) -> bool {
        let source = source.parse().unwrap();
        for entry in policy["nftables"].as_array().unwrap() {
            let rule = &entry["add"]["rule"];
            if rule["chain"] != "source" {
                continue;
            }
            let expr = rule["expr"].as_array().unwrap();
            if expr
                .iter()
                .filter(|e| e.get("match").is_some())
                .all(|e| nd_match(e, source, kind))
            {
                return expr.last().unwrap().get("return").is_some();
            }
        }
        true
    }
    #[test]
    fn lan_neighbor_control_cannot_bypass_another_site_source_authority() {
        let policy = nd_policy();
        for kind in ["nd-neighbor-solicit", "nd-neighbor-advert"] {
            assert!(!nd_allowed(&policy, "fd20::99", kind));
            assert!(nd_allowed(&policy, "fd10::99", kind));
            assert!(nd_allowed(&policy, "fe80::99", kind));
        }
        assert!(nd_allowed(&policy, "::", "nd-neighbor-solicit"));
        assert!(!nd_allowed(&policy, "::", "nd-neighbor-advert"));
    }
}
