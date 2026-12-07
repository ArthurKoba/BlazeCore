use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6};

#[cfg(any(unix, windows))]
#[test]
fn unicast_classification_preserves_the_supplied_ip_family() {
    for (literal, unicast) in [
        ("0.0.0.0", false),
        ("0.0.0.1", true),
        ("127.0.0.1", true),
        ("192.0.2.255", true),
        ("224.0.0.1", false),
        ("255.255.255.255", false),
        ("::", false),
        ("::1", true),
        ("fe80::1", true),
        ("ff02::1", false),
        ("::ffff:192.0.2.1", true),
        ("::ffff:255.255.255.255", true),
    ] {
        assert_eq!(
            is_unicast_ip(literal.parse().unwrap()),
            unicast,
            "{literal}"
        );
    }
}

#[test]
fn hostname_masks_serialize_without_cidr_bits() {
    for input in ["example.com", "example.com:443"] {
        let mask = NetLocationMask::from(input).unwrap();
        assert_eq!(mask.to_string(), input);
        let encoded = serde_yaml::to_string(&mask).unwrap();
        let decoded: NetLocationMask = serde_yaml::from_str(&encoded).unwrap();
        assert_eq!(decoded.to_string(), input);
    }
}

#[test]
fn test_bracketed_ipv6_locations() {
    for ip in [
        "::1",
        "2001:4860:4860::8888",
        "2606:4700:4700::1111",
        "2001:db8:1:2:3:4:5:6",
        "::ffff:192.0.2.1",
    ] {
        let address = Address::Ipv6(ip.parse().unwrap());
        let bracketed = format!("[{ip}]");
        let authority = format!("{bracketed}:443");
        let expected = NetLocation::new(address.clone(), 443);

        assert_eq!(parse_address(ip).unwrap(), address);
        assert_eq!(parse_address(&bracketed).unwrap(), address);

        assert_eq!(
            NetLocation::from_str(&format!("{ip}:443"), None).unwrap(),
            expected
        );
        assert_eq!(NetLocation::from_str(&authority, None).unwrap(), expected);
        assert_eq!(
            NetLocation::from_str(&bracketed, Some(443)).unwrap(),
            expected
        );
        assert_eq!(
            serde_yaml::from_str::<NetLocation>(&format!("'{authority}'")).unwrap(),
            expected
        );
        assert!(NetLocation::from_str(&bracketed, None).is_err());

        let range = NetLocationPortRange::from_str(&format!("{bracketed}:80,443-444")).unwrap();
        assert_eq!(*range.address(), address);
        assert_eq!(range.ports(), [80, 443, 444]);
    }
}

#[test]
fn test_scoped_ipv6_bind_locations() {
    let ip: Ipv6Addr = "fe80::1".parse().unwrap();
    for scope_id in [0, 2, u32::MAX] {
        let address_str = format!("[{ip}%{scope_id}]");
        let range = NetLocationPortRange::from_str(&format!("{address_str}:8080-8081")).unwrap();
        assert_eq!(*range.address(), Address::Hostname(address_str));
        assert_eq!(
            range.to_socket_addrs().unwrap(),
            [
                SocketAddr::V6(SocketAddrV6::new(ip, 8080, 0, scope_id)),
                SocketAddr::V6(SocketAddrV6::new(ip, 8081, 0, scope_id)),
            ]
        );
    }
}

#[test]
fn test_bracketed_ipv6_rejects_invalid_addresses() {
    for address in [
        "[]",
        "[example.com]",
        "[127.0.0.1]",
        "[::1",
        "[invalid]",
        "[fe80::1%]",
        "[fe80::1%eth0]",
        "[fe80::1%4294967296]",
    ] {
        assert!(parse_address(address).is_err(), "{address}");
        let authority = format!("{address}:443");
        assert!(
            NetLocation::from_str(&authority, None).is_err(),
            "{authority}"
        );
        assert!(
            NetLocationPortRange::from_str(&authority).is_err(),
            "{authority}"
        );
    }
}

#[test]
fn test_netlocation_serialization() {
    let net_loc = NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080);
    let yaml_str = serde_yaml::to_string(&net_loc).expect("Failed to serialize NetLocation");
    println!("NetLocation YAML: {yaml_str}");

    let deserialized: NetLocation =
        serde_yaml::from_str(&yaml_str).expect("Failed to deserialize NetLocation");
    assert_eq!(deserialized.port(), 8080);
}

#[test]
fn test_http_authority_parsing() {
    assert_eq!(
        NetLocation::from_authority("example.com:8080", None).unwrap(),
        NetLocation::new(Address::Hostname("example.com".to_string()), 8080)
    );
    assert_eq!(
        NetLocation::from_authority("127.0.0.1", Some(80)).unwrap(),
        NetLocation::new(Address::Ipv4(Ipv4Addr::LOCALHOST), 80)
    );
    assert_eq!(
        NetLocation::from_authority("[::1]:443", None).unwrap(),
        NetLocation::new(Address::Ipv6(Ipv6Addr::LOCALHOST), 443)
    );
    assert_eq!(
        NetLocation::from_authority("[::1]", Some(80)).unwrap(),
        NetLocation::new(Address::Ipv6(Ipv6Addr::LOCALHOST), 80)
    );
}

#[test]
fn test_http_authority_rejects_malformed_inputs() {
    for authority in [
        "",
        "example.com",
        "example.com:",
        ":443",
        "[::1",
        "::1:443",
        "[127.0.0.1]:443",
        "[::1]443",
        "[::1]:70000",
    ] {
        assert!(
            NetLocation::from_authority(authority, None).is_err(),
            "accepted malformed authority {authority:?}"
        );
    }
}

#[test]
fn test_address_mask_values_and_actual_config_codec() {
    let address_mask = parse_address_mask("192.168.0.0/16").unwrap();
    assert_eq!(address_mask.to_string(), "192.168.0.0/16");
    let mask = NetLocationMask::from("192.168.0.0/16").unwrap();
    let encoded = serde_yaml::to_string(&mask).unwrap();
    let decoded: NetLocationMask = serde_yaml::from_str(&encoded).unwrap();
    assert_eq!(decoded.to_string(), mask.to_string());
}

#[test]
fn test_netlocationmask_serialization() {
    let net_location_mask =
        NetLocationMask::from("192.168.0.0/16:80").expect("Failed to create NetLocationMask");
    let yaml_str =
        serde_yaml::to_string(&net_location_mask).expect("Failed to serialize NetLocationMask");
    println!("NetLocationMask YAML: {yaml_str}");

    let deserialized: NetLocationMask =
        serde_yaml::from_str(&yaml_str).expect("Failed to deserialize NetLocationMask");

    assert_eq!(net_location_mask.to_string(), deserialized.to_string());
}

#[test]
fn actual_location_codecs_preserve_json_yaml_and_optional_values() {
    for input in ["127.0.0.1:80", "example.test:443", "[::1]:443"] {
        let location = NetLocation::from_str(input, None).unwrap();
        let expected = format!("\"{location}\"");
        assert_eq!(serde_json::to_string(&location).unwrap(), expected);
        let decoded: NetLocation = serde_json::from_str(&expected).unwrap();
        assert_eq!(decoded, location);
        let optional: Option<NetLocation> = serde_json::from_str(&expected).unwrap();
        assert_eq!(optional.as_ref(), Some(&location));
        let yaml = serde_yaml::to_string(&location).unwrap();
        assert_eq!(
            serde_yaml::from_str::<NetLocation>(&yaml).unwrap(),
            location
        );
    }
    assert!(
        serde_json::from_str::<Option<NetLocation>>("null")
            .unwrap()
            .is_none()
    );
}

#[test]
fn real_range_and_legacy_mask_codecs_keep_one_or_some_shapes() {
    use crate::option_util::OneOrSome;
    let ranges: OneOrSome<NetLocationPortRange> =
        serde_json::from_str(r#"["127.0.0.1:443,80-81,80","[::1]:0,65535"]"#).unwrap();
    assert_eq!(
        serde_json::to_string(&ranges).unwrap(),
        r#"["127.0.0.1:80,81,443","::1:0,65535"]"#
    );
    let single: OneOrSome<NetLocation> = serde_json::from_str(r#""example.test:443""#).unwrap();
    assert_eq!(
        serde_json::to_string(&single).unwrap(),
        r#""example.test:443""#
    );
    for input in ["192.0.2.0/24:80", "[2001:db8::/32]:443", "example.test:443"] {
        let mask = NetLocationMask::from(input).unwrap();
        let encoded = serde_json::to_string(&mask).unwrap();
        let decoded: NetLocationMask = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.to_string(), mask.to_string());
    }
}

#[test]
fn adapter_diagnostics_preserve_error_kind_and_legacy_text() {
    use std::io::ErrorKind;
    let errors = [
        (
            parse_address("[bad]").unwrap_err(),
            ErrorKind::InvalidData,
            "Invalid bracketed IPv6 address: [bad]",
        ),
        (
            parse_address("a:b").unwrap_err(),
            ErrorKind::InvalidData,
            "Failed to parse address: a:b",
        ),
        (
            NetLocation::from_str("example.test", None).unwrap_err(),
            ErrorKind::Other,
            "No port",
        ),
        (
            NetLocationPortRange::from_str("example.test").unwrap_err(),
            ErrorKind::InvalidInput,
            "Missing port specification",
        ),
        (
            NetLocationPortRange::from_str("x:5-3").unwrap_err(),
            ErrorKind::InvalidInput,
            "Invalid port range (start > end): 5-3",
        ),
        (
            NetLocationPortRange::from_str("x:1-2-3").unwrap_err(),
            ErrorKind::InvalidInput,
            "Invalid port range format: 1-2-3",
        ),
        (
            parse_address_mask("::1/129").unwrap_err(),
            ErrorKind::Other,
            "Invalid number of bits for ipv4 address: 129",
        ),
        (
            parse_address_mask("example.test/24").unwrap_err(),
            ErrorKind::Other,
            "Cannot specify number of number of netmask bits for hostnames: example.test",
        ),
    ];
    for (error, kind, message) in errors {
        assert_eq!(error.kind(), kind);
        assert_eq!(error.to_string(), message);
    }
}
