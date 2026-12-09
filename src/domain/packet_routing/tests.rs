use super::*;

fn prefix(value: &str, bits: u8) -> Prefix {
    Prefix::new(value.parse().unwrap(), bits).unwrap()
}

#[test]
fn routes_preserve_family_and_canonical_prefix_ownership() {
    let table = Table::new(vec![
        (prefix("10.1.0.7", 16), Port(0)),
        (prefix("10.2.0.7", 16), Port(1)),
        (prefix("fd00:1::7", 64), Port(0)),
        (prefix("fd00:2::7", 64), Port(1)),
    ])
    .unwrap();
    for (destination, expected) in [
        ("10.1.4.2", Some(Port(0))),
        ("10.2.7.3", Some(Port(1))),
        ("fd00:1::5", Some(Port(0))),
        ("fd00:2::8", Some(Port(1))),
        ("10.3.0.1", None),
        ("2001:db8::1", None),
    ] {
        assert_eq!(table.route(destination.parse().unwrap()), expected);
    }
    assert!(Prefix::new("192.0.2.1".parse().unwrap(), 33).is_none());
    assert!(Prefix::new("2001:db8::1".parse().unwrap(), 129).is_none());
}

#[test]
fn overlapping_sites_cannot_claim_different_ports() {
    assert_eq!(
        Table::new(vec![
            (prefix("10.0.0.0", 8), Port(0)),
            (prefix("10.1.0.0", 16), Port(1))
        ])
        .unwrap_err(),
        InvalidTable::AmbiguousOwnership
    );
    let table = Table::new(vec![
        (prefix("10.0.0.0", 8), Port(0)),
        (prefix("10.1.0.0", 16), Port(0)),
    ])
    .unwrap();
    assert_eq!(table.route("10.1.4.2".parse().unwrap()), Some(Port(0)));
}

#[test]
fn default_routes_yield_to_specific_sites_and_reject_duplicate_owners() {
    for (default, site, bits, inside, outside) in [
        ("0.0.0.0", "10.1.0.0", 16, "10.1.4.2", "192.0.2.7"),
        ("::", "fd00:1::", 64, "fd00:1::5", "2001:db8::1"),
    ] {
        let default = prefix(default, 0);
        let table = Table::new(vec![(default, Port(0)), (prefix(site, bits), Port(1))]).unwrap();
        assert_eq!(table.route(inside.parse().unwrap()), Some(Port(1)));
        assert_eq!(table.route(outside.parse().unwrap()), Some(Port(0)));
        assert_eq!(
            Table::new(vec![(default, Port(0)), (default, Port(1))]).unwrap_err(),
            InvalidTable::AmbiguousOwnership
        );
    }
}

#[test]
fn only_tunnel_transit_consumes_a_router_hop_including_same_interface_peers() {
    assert!(Forward::between(Port(0), Kind::Tunnel, Kind::Tunnel).decrement_hop);
    assert!(!Forward::between(Port(0), Kind::Host, Kind::Tunnel).decrement_hop);
    assert!(!Forward::between(Port(0), Kind::Tunnel, Kind::Host).decrement_hop);
}
