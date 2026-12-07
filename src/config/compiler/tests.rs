use super::*;
#[cfg(feature = "wireguard")]
use blazecore_domain::source_plan::MAX_NODES;
use serde_json::json;

#[test]
fn named_pem_budget_charges_each_group_materialization() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = cert.signing_key.serialize_pem();
    let cert = cert.cert.pem();
    let mut pems = NamedPems::with_expansion_limit(2 * (key.len() + cert.len()));
    pems.insert("shared-cert".into(), cert);
    pems.insert("shared-key".into(), key);
    let member = serde_json::from_value(json!({
        "address": "127.0.0.1:443",
        "protocol": {"type": "tls", "cert": "shared-cert", "key": "shared-key",
                     "protocol": {"type": "socks"}}
    }))
    .unwrap();
    let limits = GlobalLimits::default();
    let groups = compile_groups(
        HashMap::from([(
            "proxy".into(),
            (GroupType::RoundRobin, OneOrSome::One(member)),
        )]),
        &pems,
        limits,
        &Dialer::Native,
    )
    .unwrap();
    let hop = || {
        OneOrSome::One(ClientChainHop::Single(ConfigSelection::GroupName(
            "proxy".into(),
        )))
    };
    compile_chain(hop(), &groups, &pems, limits).unwrap();
    assert_eq!(pems.expansion_remaining(), 0);
    let error = compile_chain(hop(), &groups, &pems, limits).unwrap_err();
    assert!(error.to_string().contains("expanded named PEM"), "{error}");
}

fn dependency_names(hop: ClientChainHop) -> Vec<String> {
    let mut catalog = Catalog {
        base: &[],
        local: Vec::new(),
        free: Vec::new(),
    };
    let program = decode_chain(OneOrSome::One(hop), &mut catalog);
    blazecore_domain::source_plan::dependencies(&program)
        .into_iter()
        .map(|key| key.0)
        .collect()
}

#[test]
fn hop_dependencies_preserve_pool_order_duplicates_and_nested_carriers() {
    let member = ConfigSelection::GroupName("member".to_owned());
    for hop in [
        ClientChainHop::Single(member.clone()),
        ClientChainHop::Pool(OneOrSome::One(member)),
    ] {
        assert_eq!(dependency_names(hop), ["member"]);
    }
    let wireguard = |chain| {
        json!({"address":"192.0.2.1:51820", "protocol":{
            "type":"wireguard",
            "private_key":"KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=",
            "public_key":"CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses":["10.77.0.2/32"], "peer_client_chain":chain
        }})
    };
    let inner = wireguard(json!([{"pool":["inner", "inner"]}, "tail"]));
    let outer = wireguard(json!([inner, "outer"]));
    let hop = serde_json::from_value(json!({"pool":["head", outer, "head"]})).unwrap();
    assert_eq!(
        dependency_names(hop),
        ["head", "inner", "inner", "tail", "outer", "head"]
    );
}

#[cfg(feature = "wireguard")]
#[test]
fn inline_carriers_share_the_containing_materialization_budget() {
    let members = OneOrSome::Some(
        (0..MAX_NODES / 2 - 2)
            .map(|_| {
                super::super::ClientGroupMember::Client(ConfigSelection::Config(
                    ClientConfig::default(),
                ))
            })
            .collect(),
    );
    let groups = compile_groups(
        HashMap::from([("large".into(), (GroupType::Selector, members))]),
        &NamedPems::default(),
        GlobalLimits::default(),
        &Dialer::Native,
    )
    .unwrap();
    let client: ClientConfig = serde_json::from_value(json!({
        "address":"192.0.2.1:51820","protocol":{
            "type":"wireguard","private_key":"KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=",
            "public_key":"CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses":["10.77.0.2/32"],"peer_client_chain":"large"
        }
    }))
    .unwrap();
    CLONED_NODES.set(0);
    let error = compile_chain(
        OneOrSome::One(ClientChainHop::Pool(OneOrSome::Some(
            vec![ConfigSelection::Config(client); 3],
        ))),
        &groups,
        &NamedPems::default(),
        GlobalLimits::default(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("16384 nodes"), "{error}");
    assert_eq!(
        CLONED_NODES.get(),
        8191,
        "only the first carrier subtree may be cloned"
    );
}
#[test]
fn wire_shape_preserves_one_and_forced_singleton_sequence() {
    let single = ClientChainHop::Single(ConfigSelection::Config(ClientConfig::default()));
    let compile = |hops| {
        compile_chain(
            hops,
            &Groups::default(),
            &NamedPems::default(),
            GlobalLimits::default(),
        )
        .unwrap()
    };
    let one = serde_json::to_value(compile(OneOrSome::One(single.clone()))).unwrap();
    let list = serde_json::to_value(compile(OneOrSome::Some(vec![single]))).unwrap();
    assert!(one["chain"].is_object());
    assert_eq!(list["chain"].as_array().unwrap().len(), 1);
    assert_eq!(one["chain"], list["chain"][0]);
}
#[test]
fn materializer_keeps_false_multi_and_true_singleton() {
    let node = || {
        Node::Leaf(Leaf::new(
            ClientBinding {
                client: ResolvedClientConfig::default(),
                pem_bytes: 0,
            },
            None,
        ))
    };
    let multiple = encode_chain(
        Chain {
            stages: vec![node(), node()],
            is_list: false,
        },
        &HashMap::new(),
        &mut 0,
    );
    let value = serde_json::to_value(multiple).unwrap();
    assert_eq!(value["chain"].as_array().unwrap().len(), 2);
    let singleton = encode_chain(
        Chain {
            stages: vec![node()],
            is_list: true,
        },
        &HashMap::new(),
        &mut 0,
    );
    let value = serde_json::to_value(singleton).unwrap();
    assert_eq!(value["chain"].as_array().unwrap().len(), 1);
}
#[test]
fn invalid_parent_device_precedes_carrier_settings() {
    let client:ClientConfig=serde_json::from_value(json!({
        "address":"192.0.2.1:51820","transport":"tcp","protocol":{
            "type":"wireguard","private_key":"KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=",
            "public_key":"CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses":["10.77.0.2/32"],"peer_client_chain":[{
                "address":"192.0.2.2:80","transport":"udp","tcp_settings":{},"protocol":{"type":"socks"}
            }]
        }
    })).unwrap();
    let error = compile_client(
        client,
        &Groups::default(),
        &NamedPems::default(),
        GlobalLimits::default(),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("WireGuard requires UDP transport"),
        "{error}"
    );
}

#[cfg(all(any(unix, windows), feature = "wireguard"))]
fn conflicting_carrier_client(mtu: Option<u16>) -> ClientConfig {
    let mut value = crate::wireguard::test_support::client(51820)["client_chains"][0].clone();
    value["bind_interface"] = json!("scope-fixture");
    value["protocol"]["peer_client_chain"] = json!([{
        "address":"192.0.2.2:80","transport":"udp","tcp_settings":{},"protocol":{"type":"socks"}
    }]);
    if let Some(mtu) = mtu {
        value["protocol"]["mtu"] = json!(mtu);
    }
    serde_json::from_value(value).unwrap()
}
#[cfg(all(any(unix, windows), feature = "wireguard"))]
#[test]
fn extracted_carrier_keeps_parent_bind_interface_conflict_before_carrier_settings() {
    let error = compile_client(
        conflicting_carrier_client(None),
        &Groups::default(),
        &NamedPems::default(),
        GlobalLimits::default(),
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "WireGuard peer_client_chain conflicts with listen and bind_interface"
    );
}
#[cfg(all(any(unix, windows), feature = "wireguard"))]
#[test]
fn mtu_validation_still_precedes_extracted_carrier_bind_interface_conflict() {
    let error = compile_client(
        conflicting_carrier_client(Some(1279)),
        &Groups::default(),
        &NamedPems::default(),
        GlobalLimits::default(),
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "WireGuard MTU must be between 1280 and 1420"
    );
}
#[test]
fn named_compiler_retains_a_dense_ready_catalog() {
    let members = OneOrSome::Some(vec![
        super::super::ClientGroupMember::Client(
            ConfigSelection::Config(ClientConfig::default())
        );
        3
    ]);
    let groups = compile_groups(
        HashMap::from([("a".into(), (GroupType::RoundRobin, members))]),
        &NamedPems::default(),
        GlobalLimits::default(),
        &Dialer::Native,
    )
    .unwrap();
    let mut reached = std::collections::HashSet::new();
    for node in groups.plans.plans().values() {
        visit_keys(node, &mut |key| {
            reached.insert(key.0);
        });
    }
    assert_eq!(groups.leaves.len(), reached.len());
    assert!(
        groups
            .leaves
            .iter()
            .all(|entry| matches!(entry, Some(DraftClient::Ready(_))))
    );
}
#[cfg(all(any(unix, windows), feature = "wireguard"))]
#[test]
fn named_carrier_lowering_discards_source_and_carrier_catalog_tombstones() {
    let mut value = crate::wireguard::test_support::client(51820)["client_chains"][0].clone();
    value["protocol"]["peer_client_chain"] = json!(
        (0..64)
            .map(|index| json!({
                "name":format!("carrier-{index}"),"address":format!("192.0.2.2:{}",10000+index),
                "protocol":blazecore_test_support::test_fixture::vless_protocol()
            }))
            .collect::<Vec<_>>()
    );
    let client = serde_json::from_value(value).unwrap();
    let members = OneOrSome::One(super::super::ClientGroupMember::Client(
        ConfigSelection::Config(client),
    ));
    let groups = compile_groups(
        HashMap::from([("a".into(), (GroupType::RoundRobin, members))]),
        &NamedPems::default(),
        GlobalLimits::default(),
        &Dialer::Native,
    )
    .unwrap();
    assert_eq!(
        groups.leaves.len(),
        1,
        "the concrete carrier is owned inside its ready parent"
    );
    let client = groups.leaves[0].as_ref().unwrap().resolved();
    let super::super::ResolvedClientProxyConfig::Wireguard(config) = &client.protocol else {
        panic!("not WireGuard")
    };
    let carrier = config.peer_client_chain.as_ref().unwrap();
    assert_eq!(carrier.hops.iter().count(), 64);
    for (index, hop) in carrier.hops.iter().enumerate() {
        let HopPlan::Single(client) = hop else {
            panic!("carrier stage is not a leaf")
        };
        assert_eq!(
            client.name.as_deref(),
            Some(format!("carrier-{index}").as_str())
        );
    }
    let key = GroupKey("a".into());
    assert_eq!(groups.plans.plans()[&key].measure(0), Ok((65, 1)));
    assert!(groups.leaves.iter().all(Option::is_some));
}

#[cfg(all(any(unix, windows), feature = "wireguard"))]
fn named_wireguard_with_fixed_two_stage_alias() -> Groups {
    let alias: super::super::ClientChain = serde_json::from_value(json!(
        (0..2)
            .map(|index| json!({
                "name":format!("alias-{index}"),"address":format!("192.0.2.2:{}",10000+index),
                "protocol":blazecore_test_support::test_fixture::vless_protocol()
            }))
            .collect::<Vec<_>>()
    ))
    .unwrap();
    let alias = super::super::ClientGroupMember::Chain {
        name: None,
        chain: alias,
    };
    let mut client = crate::wireguard::test_support::client(51820)["client_chains"][0].clone();
    client["protocol"]["peer_client_chain"] = json!("alias");
    let member = super::super::ClientGroupMember::Client(ConfigSelection::Config(
        serde_json::from_value(client).unwrap(),
    ));
    compile_groups(
        HashMap::from([
            (
                "alias".into(),
                (GroupType::RoundRobin, OneOrSome::One(alias)),
            ),
            ("wg".into(), (GroupType::RoundRobin, OneOrSome::One(member))),
        ]),
        &NamedPems::default(),
        GlobalLimits::default(),
        &Dialer::Native,
    )
    .unwrap()
}
#[cfg(all(any(unix, windows), feature = "wireguard"))]
#[test]
fn real_wireguard_normalization_refreshes_ready_metrics_before_reference_budget() {
    let mut groups = named_wireguard_with_fixed_two_stage_alias();
    let key = GroupKey("wg".into());
    let before = &groups.plans.plans()[&key];
    assert_eq!(before.metrics().nodes(), 4);
    assert_eq!(before.metrics().extra_depth(), 2);
    groups
        .visit_named_clients(&mut super::super::wireguard_devices::normalize_client)
        .unwrap();
    let node = &groups.plans.plans()[&key];
    assert_eq!(node.metrics().nodes(), 3);
    assert_eq!(node.metrics().extra_depth(), 1);
    let Node::Leaf(leaf) = node else {
        panic!("named WireGuard is not a leaf")
    };
    let binding = groups.leaves[leaf.value.0].as_ref().unwrap().resolved();
    assert_eq!(
        node.metrics().nodes(),
        blazecore_domain::source_plan::leaf_metrics(binding).nodes()
    );
    assert_eq!(
        node.metrics().extra_depth(),
        blazecore_domain::source_plan::leaf_metrics(binding).extra_depth()
    );
    let pems = NamedPems::default();
    let mut compiler = Compiler {
        catalog: Catalog {
            base: &groups.leaves,
            local: Vec::new(),
            free: Vec::new(),
        },
        kinds: &groups.kinds,
        pems: &pems,
        limits: GlobalLimits::default(),
        browser: &groups.browser,
    };
    let mut budget = NodeBudget::default();
    budget.charge(MAX_NODES - 3).unwrap();
    let program = Program {
        stages: vec![Stage::Single(Selection::Reference(key))],
        is_list: false,
    };
    let expanded = compile_plan::expand(
        program,
        groups.plans.plans(),
        &mut budget,
        &mut compiler,
        false,
    )
    .unwrap();
    assert_eq!(expanded.chain().measure(0), Ok((3, 1)));
}
#[cfg(all(any(unix, windows), feature = "wireguard"))]
#[test]
fn named_mutation_preserves_callback_error_after_refreshing_completed_shape_changes() {
    let mut groups = named_wireguard_with_fixed_two_stage_alias();
    let error = groups
        .visit_named_clients(&mut |client| {
            super::super::wireguard_devices::normalize_client(client)?;
            if client.protocol.is_wireguard() {
                return Err(io::Error::other("callback stopped"));
            }
            Ok(())
        })
        .unwrap_err();
    assert_eq!(error.to_string(), "callback stopped");
    let node = &groups.plans.plans()[&GroupKey("wg".into())];
    assert_eq!(node.metrics().nodes(), 3);
    assert_eq!(node.metrics().extra_depth(), 1);
}
