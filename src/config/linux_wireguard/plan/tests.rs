use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

fn interface(key: u8) -> Value {
    json!({"role":"client","device_name":format!("wg-{key}"),"device_alias":format!("operator-{key}"),"backend":"require_native","private_key":STANDARD.encode([key;32]),"listen_port":51820+u16::from(key),"mtu":1408,"addresses":["10.77.0.2/32"],"routes":["198.51.100.0/24"],"underlay_device":"veth0","underlay_routes":[{"prefix":"192.0.2.0/24"}],"underlay_mark":0x4262+u32::from(key),"underlay_table":177+u32::from(key),"peers":[{"public_key":STANDARD.encode(PublicKey::from(&StaticSecret::from([key+1;32])).as_bytes()),"endpoint":"192.0.2.2:51820","allowed_ips":["198.51.100.0/24"]}]})
}
fn settings() -> Value {
    json!({"protected_table":176,"interfaces":[interface(42)]})
}
fn check(value: Value) -> io::Result<LinuxWireguardPlan> {
    compile(
        serde_json::from_value(value).map_err(io::Error::other)?,
        GlobalLimits::default(),
    )
}
#[test]
fn native_plan_is_bounded_and_pure() {
    let plan = check(settings()).unwrap();
    assert_eq!(plan.interfaces.len(), 1);
    assert_eq!(plan.interfaces[0].peers.len(), 1);
    for value in [
        json!({"protected_table":176,"interfaces":[]}),
        json!({"protected_table":255,"interfaces":[interface(42)]}),
    ] {
        assert!(check(value).is_err());
    }
}
#[test]
fn client_default_route_has_explicit_separate_underlay() {
    let mut v = settings();
    v["interfaces"][0]["routes"] = json!(["0.0.0.0/0"]);
    v["interfaces"][0]["peers"][0]["allowed_ips"] = json!(["0.0.0.0/0"]);
    assert!(check(v).is_ok());
}
#[test]
fn server_accepts_two_disjoint_sites_without_endpoints() {
    let mut v = settings();
    let i = &mut v["interfaces"][0];
    i["role"] = json!("server");
    i["routes"] = json!(["198.51.100.0/24", "203.0.113.0/24"]);
    i["peers"][0].as_object_mut().unwrap().remove("endpoint");
    let mut p = i["peers"][0].clone();
    p["public_key"] =
        json!(STANDARD.encode(PublicKey::from(&StaticSecret::from([46; 32])).as_bytes()));
    p["allowed_ips"] = json!(["203.0.113.0/24"]);
    i["peers"].as_array_mut().unwrap().push(p);
    assert_eq!(check(v).unwrap().interfaces[0].peers.len(), 2);
}
#[test]
fn server_source_ownership_rejects_default_or_overlapping_peers() {
    let mut v = settings();
    v["interfaces"][0]["role"] = json!("server");
    v["interfaces"][0]["peers"][0]["allowed_ips"] = json!(["0.0.0.0/0"]);
    assert!(check(v).is_err());
    let mut v = settings();
    let mut p = v["interfaces"][0]["peers"][0].clone();
    p["public_key"] =
        json!(STANDARD.encode(PublicKey::from(&StaticSecret::from([46; 32])).as_bytes()));
    v["interfaces"][0]["peers"].as_array_mut().unwrap().push(p);
    assert!(check(v).is_err());
}
#[test]
fn different_interfaces_can_combine_site_and_default_lpm() {
    let mut site = interface(40);
    site["role"] = json!("server");
    let mut upstream = interface(42);
    upstream["routes"] = json!(["0.0.0.0/0"]);
    upstream["peers"][0]["allowed_ips"] = json!(["0.0.0.0/0"]);
    assert!(check(json!({"protected_table":176,"interfaces":[site,upstream],"local_routes":[{"prefix":"10.88.0.0/24","device_name":"lan0"}]})).is_ok());
}
#[test]
fn generation_rejects_duplicate_devices_tables_keys_and_routes() {
    for field in [
        "device_name",
        "underlay_table",
        "underlay_mark",
        "private_key",
        "listen_port",
    ] {
        let a = interface(40);
        let mut b = interface(42);
        b[field] = a[field].clone();
        b["routes"] = json!(["203.0.113.0/24"]);
        b["peers"][0]["allowed_ips"] = b["routes"].clone();
        assert!(
            check(json!({"protected_table":176,"interfaces":[a,b]})).is_err(),
            "{field}"
        );
    }
}
#[test]
fn canonical_peer_order_does_not_change_reload_identity() {
    let mut a = settings();
    a["interfaces"][0]["role"] = json!("server");
    let i = &mut a["interfaces"][0];
    let mut p = i["peers"][0].clone();
    p["public_key"] =
        json!(STANDARD.encode(PublicKey::from(&StaticSecret::from([46; 32])).as_bytes()));
    p["allowed_ips"] = json!(["203.0.113.0/24"]);
    i["peers"].as_array_mut().unwrap().push(p);
    let mut b = a.clone();
    b["interfaces"][0]["peers"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert!(check(a).unwrap().same_settings(&check(b).unwrap()));
}
#[cfg(feature = "amneziawg")]
#[test]
fn native_awg_profile_stays_per_interface() {
    let mut v = settings();
    v["interfaces"][0]["amnezia"] =
        json!({"version":"3.1","persistent_keepalive_interval":"10-20"});
    let p = check(v).unwrap();
    assert!(p.interfaces[0].scope.protocol == Protocol::Amneziawg);
    assert_eq!(p.interfaces[0].peers[0].keepalive, 20 << 16 | 10);
}

#[cfg(feature = "amneziawg")]
#[test]
fn native_awg_preserves_per_peer_keepalive_and_canonical_order() {
    let mut a = settings();
    let i = &mut a["interfaces"][0];
    i["role"] = json!("server");
    i["amnezia"] = json!({"version":"3.1"});
    i["peers"][0]["persistent_keepalive"] = json!(7);
    let mut p = i["peers"][0].clone();
    p["public_key"] =
        json!(STANDARD.encode(PublicKey::from(&StaticSecret::from([46; 32])).as_bytes()));
    p["allowed_ips"] = json!(["203.0.113.0/24"]);
    p["persistent_keepalive"] = json!(14);
    i["peers"].as_array_mut().unwrap().push(p);
    let mut b = a.clone();
    b["interfaces"][0]["peers"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let plan = check(a).unwrap();
    assert!(plan.same_settings(&check(b).unwrap()));
    let mut intervals: Vec<_> = plan.interfaces[0]
        .peers
        .iter()
        .map(|p| p.keepalive)
        .collect();
    intervals.sort();
    assert_eq!(intervals, [7 << 16 | 7, 14 << 16 | 14]);
}

#[test]
fn local_sources_are_explicit_and_follow_global_ingress_lpm() {
    let mut v = settings();
    let i = &mut v["interfaces"][0];
    i["role"] = json!("server");
    i["routes"] = json!(["10.0.0.0/8"]);
    i["peers"][0]["allowed_ips"] = json!(["10.0.0.0/8"]);
    v["local_routes"] = json!([{"prefix":"10.1.0.0/24","device_name":"lan0"}]);
    v["local_sources"] = json!([{"device_name":"lan0","prefixes":["10.1.0.0/24"]}]);
    let plan = check(v).unwrap();
    let owner = plan.interfaces[0]
        .scope
        .source_routes
        .iter()
        .filter(|s| {
            s.prefix
                .contains("10.1.0.7".parse::<std::net::IpAddr>().unwrap())
        })
        .max_by_key(|s| s.prefix.prefix())
        .unwrap();
    assert_eq!(owner.device_name, "lan0");
}
#[test]
fn local_egress_default_does_not_claim_source_authority() {
    let mut v = settings();
    v["interfaces"][0]["role"] = json!("server");
    v["local_routes"] = json!([{"prefix":"0.0.0.0/0","device_name":"wan0","gateway":"192.0.2.1"}]);
    let plan = check(v).unwrap();
    assert!(
        plan.interfaces[0]
            .scope
            .source_routes
            .iter()
            .all(|s| s.prefix.prefix() != 0)
    );
}
#[test]
fn equal_source_owners_and_unroutable_local_sources_are_rejected() {
    let mut v = settings();
    let i = &mut v["interfaces"][0];
    i["role"] = json!("server");
    i["routes"] = json!(["10.2.0.0/24"]);
    i["peers"][0]["allowed_ips"] = json!(["10.0.0.0/8"]);
    v["local_routes"] = json!([{"prefix":"10.0.0.0/8","device_name":"lan0"}]);
    v["local_sources"] = json!([{"device_name":"lan0","prefixes":["10.0.0.0/8"]}]);
    assert!(check(v).is_err());
    let mut v = settings();
    v["local_sources"] = json!([{"device_name":"lan0","prefixes":["10.1.0.0/24"]}]);
    assert!(check(v).is_err());
}
