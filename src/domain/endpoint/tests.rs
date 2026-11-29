use super::*;

#[test]
fn ranges_sort_deduplicate_and_format_extreme_ports() {
    let range =
        PortRange::new(Address::Ipv4(Ipv4Addr::LOCALHOST), vec![65535, 0, 2, 1, 2]).unwrap();
    assert_eq!(range.ports(), &[0, 1, 2, 65535]);
    assert_eq!(range.to_string(), "127.0.0.1:0-2,65535");
    assert_eq!(
        PortRange::new(Address::UNSPECIFIED, vec![]),
        Err(EmptyPorts)
    );
    let adjacent = PortRange::new(Address::UNSPECIFIED, vec![65535, 65534]).unwrap();
    assert_eq!(adjacent.to_string(), "0.0.0.0:65534,65535");
}

#[test]
fn overlap_preserves_wildcards_hostname_and_address_families() {
    let exact = PortRange::new(Address::Ipv4(Ipv4Addr::LOCALHOST), vec![80]).unwrap();
    assert!(exact.may_overlap_socket(SocketAddr::from(([0, 0, 0, 0], 80))));
    assert!(!exact.may_overlap_socket(SocketAddr::from(([127, 0, 0, 1], 81))));
    assert!(!exact.may_overlap_socket(SocketAddr::from(([127, 0, 0, 2], 80))));
    let hostname = PortRange::new(Address::Hostname("example.test".into()), vec![80]).unwrap();
    assert!(hostname.may_overlap_socket(SocketAddr::from(([127, 0, 0, 2], 80))));
    assert_eq!(hostname.literal_socket_addr(), None);
}

#[test]
fn endpoint_moves_hostname_and_keeps_resolution_independent() {
    let endpoint = Endpoint::new(Address::Hostname("example.test".into()), 443);
    let resolved = SocketAddr::from(([127, 0, 0, 1], 443));
    let mut selected = ResolvedEndpoint::new(endpoint);
    assert_eq!(selected.resolved_addr(), None);
    selected.set_resolved(resolved);
    assert_eq!(selected.resolved_addr(), Some(resolved));
    assert_eq!(
        selected.endpoint().address().hostname(),
        Some("example.test")
    );
    let (address, port) = selected.into_endpoint().into_components();
    assert_eq!(address.hostname(), Some("example.test"));
    assert_eq!(port, 443);
}

#[test]
fn mask_prefix_validation_and_zero_semantics_are_preserved() {
    let v4 = Address::Ipv4(Ipv4Addr::LOCALHOST);
    assert_eq!(AddressMask::new(v4.clone(), Some(0)).unwrap().netmask, 0);
    assert_eq!(
        AddressMask::new(v4.clone(), None).unwrap().netmask,
        u128::MAX
    );
    assert!(matches!(
        AddressMask::new(v4, Some(33)),
        Err(MaskError::Ipv4Prefix(33))
    ));
    let v6 = Address::Ipv6(Ipv6Addr::LOCALHOST);
    assert_eq!(
        AddressMask::new(v6.clone(), Some(64)).unwrap().to_string(),
        "::1/64"
    );
    assert!(matches!(
        AddressMask::new(v6, Some(129)),
        Err(MaskError::Ipv6Prefix(129))
    ));
    let host = Address::Hostname("example.test".into());
    assert_eq!(
        AddressMask::new(host.clone(), None).unwrap().to_string(),
        "example.test"
    );
    assert!(matches!(
        AddressMask::new(host, Some(0)),
        Err(MaskError::HostnamePrefix)
    ));
}

#[test]
fn literal_values_do_not_resolve_hostname_text() {
    let scoped = Endpoint::new(Address::Hostname("[fe80::1%2]".into()), 80);
    assert_eq!(scoped.socket_addr(), None);
    assert_eq!(scoped.to_string(), "[fe80::1%2]:80");
    let v6 = Endpoint::from_ip_addr(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
    assert_eq!(
        v6.socket_addr(),
        Some(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)))
    );
    assert!(Endpoint::UNSPECIFIED.is_unspecified());
}
