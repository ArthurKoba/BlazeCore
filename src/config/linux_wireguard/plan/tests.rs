use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use super::*;
use crate::config::{ValidatedConfigs, create_server_configs};

fn settings() -> Value {
    let remote = PublicKey::from(&StaticSecret::from([41; 32]));
    json!({
        "device_name": "wg-operator",
        "device_alias": "operator-managed-wg",
        "backend": "require_native",
        "private_key": STANDARD.encode([42; 32]),
        "listen_port": 51820,
        "mtu": 1408,
        "addresses": ["10.77.0.2/32"],
        "routes": ["198.51.100.0/24"],
        "underlay_device": "veth0",
        "underlay_prefix": "192.0.2.0/30",
        "underlay_mark": 0x4262,
        "underlay_table": 177,
        "peer": {
            "public_key": STANDARD.encode(remote.as_bytes()),
            "endpoint": "192.0.2.2:51820",
            "allowed_ips": ["198.51.100.0/24"],
        }
    })
}

fn check(settings: Value) -> io::Result<ValidatedConfigs> {
    let yaml =
        serde_yaml::to_value(json!([{"global_settings": {"linux_wireguard": settings}}])).unwrap();
    create_server_configs(serde_yaml::from_value(yaml).map_err(io::Error::other)?)
}

#[test]
fn linux_wireguard_plan_compiles_without_portable_provider_or_network_effects() {
    let compiled = check(settings()).unwrap();
    assert!(compiled.wireguard_endpoints.is_empty());
    assert!(compiled.configs.is_empty());
    let plan = compiled.linux_wireguard.unwrap();
    assert_eq!(plan.scope.underlay_mark, 0x4262);
    assert_eq!(plan.scope.underlay_table, 177);
    assert_eq!(
        plan.peer.endpoint,
        "192.0.2.2:51820".parse::<SocketAddr>().unwrap()
    );
}

#[test]
fn up_keyless_mode_is_explicit_and_changes_reload_scope() {
    let mut preset = settings();
    preset["addresses"] = json!(["2001:db8:20::2/128"]);
    preset["routes"] = json!(["2001:db8:20::1/128"]);
    preset["peer"]["allowed_ips"] = preset["routes"].clone();
    let down = check(preset.clone()).unwrap().linux_wireguard.unwrap();
    preset["initial_state"] = json!("up_keyless");
    let up = check(preset).unwrap().linux_wireguard.unwrap();
    assert_eq!(
        down.scope.initial_state,
        LinuxWireguardInitialState::DownEmpty
    );
    assert_eq!(
        up.scope.initial_state,
        LinuxWireguardInitialState::UpKeyless
    );
    assert!(!down.same_settings(&up));
}

#[test]
fn linux_wireguard_plan_rejects_wildcard_routes_and_portable_policy() {
    for (field, value) in [("routes", json!(["0.0.0.0/0"])), ("backend", json!("auto"))] {
        let mut candidate = settings();
        candidate[field] = value;
        assert_eq!(
            check(candidate).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[cfg(feature = "amneziawg")]
#[test]
fn linux_preset_selects_native_awg_without_starting_portable_endpoints() {
    let mut preset = settings();
    preset["amnezia"] = json!({"version": "3.1", "persistent_keepalive_interval": "10-20"});
    let configs = check(preset).unwrap();
    assert!(configs.wireguard_endpoints.is_empty());
    let plan = configs.linux_wireguard.unwrap();
    assert!(plan.scope.protocol == Protocol::Amneziawg);
    assert_eq!(plan.peer.keepalive, 20 << 16 | 10);
    assert!(plan.amnezia.is_some());
}
