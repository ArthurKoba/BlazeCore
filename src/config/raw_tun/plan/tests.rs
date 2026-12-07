use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use x25519_dalek::{PublicKey, StaticSecret};

use super::*;
use crate::config::{ValidatedConfigs, create_server_configs, wireguard::WireguardProvider};

fn peer() -> Value {
    let remote = PublicKey::from(&StaticSecret::from([41; 32]));
    json!({
        "address": "127.0.0.1:51820",
        "bind_interface": "lo",
        "protocol": {
            "type": "wireguard",
            "private_key": STANDARD.encode([42; 32]),
            "public_key": STANDARD.encode(remote.as_bytes()),
            "addresses": ["10.77.0.2/32"],
            "allowed_ips": ["198.51.100.0/24"],
        },
    })
}

fn raw(route: Value) -> Value {
    json!({
        "device_fd": 7,
        "stack": "raw_ip",
        "mtu": 1408,
        "rules": [
            {"masks": "198.51.100.4/32", "action": "block"},
            {"masks": "198.51.100.0/24", "action": "allow", "client_chain": route},
        ],
    })
}

fn compile(entries: Value) -> io::Result<ValidatedConfigs> {
    let yaml = serde_yaml::to_value(entries).unwrap();
    create_server_configs(serde_yaml::from_value(yaml).map_err(io::Error::other)?)
}

#[test]
fn raw_tun_plan_keeps_a_named_fixed_peer_out_of_the_flow_registry() {
    let compiled = compile(json!([
        {"client_group": "tunnel", "client_chain": peer()},
        raw(json!("tunnel")),
    ]))
    .unwrap();
    assert!(compiled.wireguard_endpoints.is_empty());
    let plan = compiled.raw_tun.expect("raw plan must own the endpoint");
    assert_eq!(plan.backend.provider, WireguardProvider::GotaTun);
    assert_eq!(plan.local, "10.77.0.2".parse::<IpAddr>().unwrap());
    assert_eq!(plan.device.bind_interface.as_deref(), Some("lo"));
}

#[test]
fn raw_tun_plan_preserves_the_ipv6_outer_endpoint_and_port() {
    let mut client = peer();
    let endpoint = "[2001:db8:1::2]:51820";
    client["address"] = json!(endpoint);
    let compiled = compile(json!([raw(client)])).unwrap();
    assert_eq!(
        compiled.raw_tun.unwrap().endpoint,
        endpoint.parse::<SocketAddr>().unwrap()
    );
}

#[test]
fn raw_tun_plan_rejects_reuse_by_a_flow_consumer() {
    let error = compile(json!([
        raw(peer()),
        {
            "address": "127.0.0.1:0",
            "protocol": {"type": "socks"},
            "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": peer()}]
        }
    ]))
    .err()
    .unwrap();
    assert_eq!(
        error.to_string(),
        "a raw IP WireGuard endpoint cannot also serve flow routes"
    );
}

#[test]
fn raw_tun_plan_rejects_port_predicates_and_global_flow_limits() {
    let mut rule = raw(peer());
    rule["rules"][0]["masks"] = json!("198.51.100.4:443");
    for (entries, reason) in [
        (json!([rule]), "rules must match only IP addresses"),
        (
            json!([{"global_settings": {"max_connections": 5}}, raw(peer())]),
            "does not support global flow admission limits",
        ),
    ] {
        let error = compile(entries).err().unwrap();
        assert!(error.to_string().contains(reason), "{error}");
    }
}
