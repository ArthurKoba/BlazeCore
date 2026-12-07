use super::*;

fn packet(source: &str, destination: &str) -> PacketAddresses {
    PacketAddresses {
        source: source.parse().unwrap(),
        destination: destination.parse().unwrap(),
    }
}

fn rule(remote: &str, action: Action) -> Rule {
    let remote = crate::rules::Compiler::default()
        .compile(crate::rules::Expression::IpCidr(vec![remote.to_owned()]))
        .unwrap();
    Rule::new(remote, action).unwrap()
}

#[test]
fn raw_policy_checks_peer_prefixes_and_first_rule_in_both_directions() {
    let local = "192.0.2.1";
    let policy = RawIpPolicy::new(
        local.parse().unwrap(),
        vec!["198.51.100.0/24".parse().unwrap()],
        vec![
            rule("198.51.100.0/25", Action::Block),
            rule("0.0.0.0/0", Action::Allow),
        ],
    )
    .unwrap();
    for (remote, allowed) in [
        ("198.51.100.4", false),
        ("198.51.100.128", true),
        ("203.0.113.1", false),
    ] {
        assert_eq!(
            policy.allows(packet(local, remote), Direction::FromTun),
            allowed
        );
        assert_eq!(
            policy.allows(packet(remote, local), Direction::FromPeer),
            allowed
        );
    }
}

#[test]
fn raw_policy_requires_local_address_on_the_expected_side() {
    let policy = RawIpPolicy::new(
        "2001:db8::1".parse().unwrap(),
        vec!["::/0".parse().unwrap()],
        vec![rule("::/0", Action::Allow)],
    )
    .unwrap();
    let permitted = packet("2001:db8::1", "2001:db8:1::1");
    let spoofed = packet("2001:db8::2", "2001:db8:1::1");
    assert!(policy.allows(permitted, Direction::FromTun));
    assert!(!policy.allows(permitted, Direction::FromPeer));
    for direction in [Direction::FromTun, Direction::FromPeer] {
        assert!(!policy.allows(spoofed, direction));
        assert!(!policy.allows(packet("2001:db8::1", "2001:db8::1"), direction));
    }
}

#[test]
fn raw_policy_denies_unmatched_traffic_and_requires_a_usable_profile() {
    let local = "192.0.2.1".parse().unwrap();
    let ipv4_prefix = "0.0.0.0/0".parse().unwrap();
    let ipv6_prefix = "::/0".parse().unwrap();
    let policy = RawIpPolicy::new(local, vec![ipv4_prefix], Vec::new()).unwrap();
    assert!(!policy.allows(packet("192.0.2.1", "198.51.100.4"), Direction::FromTun));
    assert_eq!(
        RawIpPolicy::new(local, vec![ipv6_prefix], Vec::new()).unwrap_err(),
        InvalidPolicy::MissingPeerAddressFamily
    );
    assert_eq!(
        RawIpPolicy::new("0.0.0.0".parse().unwrap(), vec![ipv4_prefix], Vec::new()).unwrap_err(),
        InvalidPolicy::LocalAddress
    );
}

#[test]
fn raw_policy_rejects_non_address_terms_nested_in_an_address_rule() {
    let predicate = crate::rules::Compiler::default()
        .compile(crate::rules::Expression::Not(Box::new(
            crate::rules::Expression::DestinationPort(vec![443]),
        )))
        .unwrap();
    assert!(Rule::new(predicate, Action::Allow).is_none());
}

#[test]
fn raw_policy_excludes_current_and_retained_synthetic_ips_before_allow() {
    let local = "192.0.2.1";
    let mut policy = RawIpPolicy::new(
        local.parse().unwrap(),
        vec!["0.0.0.0/0".parse().unwrap()],
        vec![rule("0.0.0.0/0", Action::Allow)],
    )
    .unwrap();
    policy.exclude_dns(&["198.18.0.0/15".parse().unwrap()]);
    let previous = policy.clone();
    policy.exclude_dns(&["100.64.0.0/10".parse().unwrap()]);
    for (remote, original, candidate) in [
        ("198.18.2.5", false, false),
        ("100.64.0.2", true, false),
        ("203.0.113.1", true, true),
    ] {
        assert_eq!(
            previous.allows(packet(local, remote), Direction::FromTun),
            original
        );
        assert_eq!(
            policy.allows(packet(local, remote), Direction::FromTun),
            candidate
        );
        assert_eq!(
            policy.allows(packet(remote, local), Direction::FromPeer),
            candidate
        );
    }
}
