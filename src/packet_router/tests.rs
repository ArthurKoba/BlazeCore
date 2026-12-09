use super::{
    icmp,
    packet::{self, Failure},
    runtime::PortHandle,
};
use crate::ip_stack::packet::PacketBuffer;
use std::net::IpAddr;

pub(super) fn v4(payload: &[u8], fragment: u16, protocol: u8) -> Vec<u8> {
    let mut bytes = vec![0; 20];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    bytes[4..6].copy_from_slice(&1234u16.to_be_bytes());
    bytes[6..8].copy_from_slice(&fragment.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = protocol;
    bytes[12..16].copy_from_slice(&[10, 1, 0, 5]);
    bytes[16..20].copy_from_slice(&[10, 2, 0, 8]);
    bytes.extend_from_slice(payload);
    packet::update_v4_checksum(&mut bytes[..20]);
    bytes
}

fn v6(payload: &[u8], next: u8) -> Vec<u8> {
    let mut bytes = vec![0; 40];
    bytes[0] = 0x60;
    bytes[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    bytes[6] = next;
    bytes[7] = 64;
    bytes[8..24].copy_from_slice(&"fd00:1::5".parse::<std::net::Ipv6Addr>().unwrap().octets());
    bytes[24..40].copy_from_slice(&"fd00:2::8".parse::<std::net::Ipv6Addr>().unwrap().octets());
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn transit_preserves_arbitrary_payload_and_addresses_and_consumes_one_hop() {
    for mut bytes in [v4(&[1, 2, 3, 4], 0, 253), v6(&[7, 8, 9], 253)] {
        let header = packet::parse(&bytes).unwrap();
        let forwarded =
            packet::forward(PacketBuffer::copy_from_slice(&bytes), header, 1500, true).unwrap();
        if bytes[0] >> 4 == 4 {
            bytes[8] -= 1;
            packet::update_v4_checksum(&mut bytes[..20]);
        } else {
            bytes[7] -= 1;
        }
        assert_eq!(&*forwarded[0], bytes.as_slice());
        assert_eq!(packet::parse(&forwarded[0]).unwrap().source, header.source);
    }
}

#[test]
fn host_attachment_does_not_consume_a_hop() {
    let bytes = v4(&[1, 2, 3], 0, 253);
    let output = packet::forward(
        PacketBuffer::copy_from_slice(&bytes),
        packet::parse(&bytes).unwrap(),
        1500,
        false,
    )
    .unwrap();
    assert_eq!(&*output[0], bytes.as_slice());
}

#[test]
fn refragmentation_preserves_original_offsets_identity_more_flag_and_payload() {
    let payload: Vec<_> = (0..160).map(|value| value as u8).collect();
    let bytes = v4(&payload, 0x2003, 253);
    let fragments = packet::forward(
        PacketBuffer::copy_from_slice(&bytes),
        packet::parse(&bytes).unwrap(),
        68,
        true,
    )
    .unwrap();
    let mut restored = Vec::new();
    let mut offset = 3;
    for fragment in fragments {
        let header = packet::parse(&fragment).unwrap();
        let packet::Family::V4 {
            header: length,
            fragment: flags,
        } = header.family
        else {
            panic!()
        };
        assert_eq!(flags & 0x1fff, offset);
        assert_ne!(flags & 0x2000, 0);
        assert_eq!(&fragment[4..6], &1234u16.to_be_bytes());
        assert_eq!(header.hop, 63);
        assert!(fragment.len() <= 68);
        assert_eq!((fragment.len() - length) % 8, 0);
        offset += ((fragment.len() - length) / 8) as u16;
        restored.extend_from_slice(&fragment[length..]);
    }
    assert_eq!(restored, payload);
}

#[test]
fn oversized_df_and_ipv6_return_original_for_pmtu_error_quote() {
    for bytes in [v4(&[3; 1400], 0x4000, 253), v6(&[3; 1400], 253)] {
        let (failure, original) = packet::forward(
            PacketBuffer::copy_from_slice(&bytes),
            packet::parse(&bytes).unwrap(),
            1280,
            true,
        )
        .unwrap_err();
        assert_eq!(failure, Failure::Mtu(1280));
        assert_eq!(&*original, bytes.as_slice());
    }
}

#[test]
fn refragmentation_copies_only_copy_bit_options_after_the_first_fragment() {
    let payload: Vec<_> = (0..96).collect();
    let mut bytes = v4(&payload, 0, 253);
    let options = [0x1e, 4, 0xaa, 0xbb, 0x9e, 4, 0xcc, 0xdd];
    bytes.splice(20..20, options);
    bytes[0] = 0x47;
    let total = bytes.len() as u16;
    bytes[2..4].copy_from_slice(&total.to_be_bytes());
    packet::update_v4_checksum(&mut bytes[..28]);
    let fragments = packet::forward(
        PacketBuffer::copy_from_slice(&bytes),
        packet::parse(&bytes).unwrap(),
        68,
        true,
    )
    .unwrap();
    assert_eq!(
        fragments
            .iter()
            .map(|packet| packet.len())
            .collect::<Vec<_>>(),
        [68, 64, 40]
    );
    let mut restored = Vec::new();
    for (index, fragment) in fragments.iter().enumerate() {
        let parsed = packet::parse(fragment).unwrap();
        let packet::Family::V4 {
            header,
            fragment: flags,
        } = parsed.family
        else {
            panic!()
        };
        let expected = if index == 0 {
            options.as_slice()
        } else {
            &options[4..]
        };
        assert_eq!(&fragment[20..header], expected);
        assert_eq!(usize::from(flags & 0x1fff) * 8, restored.len());
        assert_eq!(flags & 0x2000 != 0, index != fragments.len() - 1);
        restored.extend_from_slice(&fragment[header..]);
    }
    assert_eq!(restored, payload);
}

#[test]
fn fragmented_or_authenticated_echo_is_never_locally_answered() {
    let mut body = [0; 16];
    body[0] = 8;
    let sum = packet::checksum(&body);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    let bytes = v4(&body, 0x2000, 1);
    assert!(
        icmp::echo(
            &bytes,
            packet::parse(&bytes).unwrap(),
            "10.2.0.8".parse().unwrap()
        )
        .is_none()
    );
    let bytes = v6(
        &[
            58, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0, 0, 0, 0, 0,
        ],
        51,
    );
    assert!(
        icmp::echo(
            &bytes,
            packet::parse(&bytes).unwrap(),
            "fd00:2::8".parse().unwrap()
        )
        .is_none()
    );
}

#[test]
fn header_only_non_icmp_can_receive_a_bounded_unreachable() {
    for (bytes, source) in [
        (v4(&[], 0, 253), "10.1.0.1"),
        (v6(&[], 59), "fd00:1::1"),
        (v4(&[], 0, 58), "10.1.0.1"),
        (v6(&[], 1), "fd00:1::1"),
    ] {
        let source: IpAddr = source.parse().unwrap();
        let reply = icmp::error(
            &bytes,
            packet::parse(&bytes).unwrap(),
            source,
            icmp::Error::Unreachable,
        )
        .unwrap();
        let header = packet::parse(&reply).unwrap();
        assert_eq!(header.source, source);
        assert!(reply.len() <= 1280);
    }
}

#[test]
fn errors_do_not_answer_errors_or_noninitial_fragments() {
    for bytes in [v4(&[3; 8], 0, 1), v4(&[1; 8], 1, 253), v6(&[1; 8], 58)] {
        let header = packet::parse(&bytes).unwrap();
        assert!(icmp::error(&bytes, header, header.destination, icmp::Error::HopLimit).is_none());
    }
}

#[test]
fn maximum_ipv4_with_copied_options_fits_a_bounded_minimum_mtu_batch() {
    let payload = vec![0x5a; 65535 - 60];
    let mut bytes = v4(&payload, 0, 253);
    let mut options = [0; 40];
    options[0] = 0x9e;
    options[1] = 40;
    bytes.splice(20..20, options);
    bytes[0] = 0x4f;
    bytes[2..4].copy_from_slice(&65535u16.to_be_bytes());
    packet::update_v4_checksum(&mut bytes[..60]);
    let fragments = packet::forward(
        PacketBuffer::copy_from_slice(&bytes),
        packet::parse(&bytes).unwrap(),
        576,
        true,
    )
    .unwrap();
    assert_eq!(fragments.len(), 128);
    assert!(fragments.len() <= super::runtime::QUEUE_PACKETS);
    let mut restored = Vec::new();
    for (index, fragment) in fragments.iter().enumerate() {
        let header = packet::parse(fragment).unwrap();
        let packet::Family::V4 {
            header: length,
            fragment: flags,
        } = header.family
        else {
            panic!()
        };
        assert!(fragment.len() <= 576);
        assert_eq!(&fragment[20..length], &options);
        assert_eq!(usize::from(flags & 0x1fff) * 8, restored.len());
        assert_eq!(flags & 0x2000 != 0, index + 1 != fragments.len());
        restored.extend_from_slice(&fragment[length..]);
    }
    assert_eq!(restored, payload);
}

#[test]
fn inactive_packet_port_cannot_attach() {
    let handle = PortHandle::new();
    assert_eq!(
        handle
            .attach(crate::ip_stack::wake::Wake::new().unwrap().0)
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::NotConnected
    );
}

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod config {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    use x25519_dalek::{PublicKey, StaticSecret};

    fn peer() -> Value {
        let mut peer = json!({"address": "127.0.0.1:51820", "protocol": {
            "type": "wireguard", "traffic": "raw_ip", "backend": "require_userspace",
            "private_key": STANDARD.encode([42;32]),
            "public_key": STANDARD.encode(PublicKey::from(&StaticSecret::from([41;32])).as_bytes()),
            "addresses": ["10.77.0.2/32", "fd77::2/128"], "allowed_ips": ["0.0.0.0/0", "::/0"],
        }});
        if !cfg!(feature = "wireguard") {
            peer["protocol"]["amnezia"] = json!({"version":"3.1"});
        }
        peer
    }
    fn tun() -> Value {
        json!({"stack":"raw_ip", "device_name":"packet-test", "address":"10.77.0.2", "netmask":"255.255.255.0",
            "rules":[{"masks":["0.0.0.0/0", "::/0"],"action":"allow", "client_chain":peer()}]})
    }
    fn compile(value: Value) -> std::io::Result<crate::config::ValidatedConfigs> {
        crate::config::create_server_configs(
            serde_yaml::from_value(serde_yaml::to_value(value).unwrap()).unwrap(),
        )
    }
    #[test]
    fn portable_raw_tun_has_exact_host_sources_and_never_owns_upstream_default() {
        let compiled = compile(json!([tun()])).unwrap();
        let plan = compiled.packet_plan.as_ref().unwrap();
        assert_eq!(plan.ports.len(), 2);
        assert_eq!(
            plan.table.route("10.77.0.2".parse().unwrap()),
            Some(blazecore_domain::packet_routing::Port(1))
        );
        assert_eq!(
            plan.table.route("fd77::2".parse().unwrap()),
            Some(blazecore_domain::packet_routing::Port(1))
        );
        assert_eq!(plan.table.route("8.8.8.8".parse().unwrap()), None);
        assert_eq!(
            plan.table.route("2001:4860:4860::8888".parse().unwrap()),
            None
        );
    }
    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    #[test]
    fn hybrid_config_keeps_domain_rules_out_of_the_raw_packet_plan() {
        let mut hybrid = tun();
        hybrid["stack"] = json!("hybrid");
        hybrid["sniff"] = json!(true);
        hybrid["raw_destinations"] = json!(["10.2.0.0/24", "fd12::/64"]);
        hybrid["packet_rules"] = hybrid["rules"].take();
        hybrid["rules"] = json!([{"masks": "example.test", "action": "block"}]);
        let compiled = compile(json!([hybrid])).unwrap();
        let plan = compiled.packet_plan.as_ref().unwrap();
        assert_eq!(plan.port_count(), 2);
        let host = &plan.ports[1];
        assert_eq!(
            host.remote_sources,
            ["10.2.0.0/24".parse().unwrap(), "fd12::/64".parse().unwrap()]
        );
        assert_eq!(host.rules.as_ref().unwrap().len(), 1);
    }

    #[test]
    fn raw_tun_rejects_flow_controls_and_non_address_rules() {
        let mut invalid = tun();
        invalid["rules"][0]["masks"] = json!("198.51.100.4:443");
        assert!(compile(json!([invalid])).is_err());
        let mut invalid = tun();
        invalid["resource_limits"] = json!({"max_udp_sessions": 5});
        assert!(compile(json!([invalid])).is_err());
        let mut invalid = tun();
        invalid["rules"][0]["client_chain"]["protocol"]["resource_limits"] =
            json!({"max_tcp_connections": 5});
        assert!(compile(json!([invalid])).is_err());
    }
    #[test]
    fn explicit_lan_ownership_must_be_unambiguous_and_keeps_real_local_address() {
        let mut first = tun();
        first["source_prefixes"] = json!(["192.168.10.0/24"]);
        let compiled = compile(json!([first.clone()])).unwrap();
        let plan = compiled.packet_plan.unwrap();
        assert_eq!(
            plan.ports[1].local,
            vec!["10.77.0.2".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            plan.table.route("192.168.10.4".parse().unwrap()),
            Some(blazecore_domain::packet_routing::Port(1))
        );
        let mut second = first.clone();
        second["device_name"] = json!("packet-other");
        assert!(compile(json!([first, second])).is_err());
    }
}
