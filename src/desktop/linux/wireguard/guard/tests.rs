use super::*;
use rtnetlink::packet_route::route::RouteAddress;

const MARK: u32 = 0x4262;
const TABLE: u32 = 177;

fn rule(priority: u32, mark: Option<u32>) -> RuleMessage {
    let mut rule = RuleMessage::default();
    rule.header.action = RuleAction::ToTable;
    rule.attributes = vec![
        RuleAttribute::Priority(priority),
        RuleAttribute::Table(TABLE),
    ];
    if let Some(mark) = mark {
        rule.attributes
            .extend([RuleAttribute::FwMark(mark), RuleAttribute::FwMask(u32::MAX)]);
    }
    rule
}

fn default_lookup(table: u32, priority: Option<u32>) -> RuleMessage {
    let mut rule = RuleMessage::default();
    rule.header.action = RuleAction::ToTable;
    rule.header.table = table as u8;
    rule.header.flags = RuleFlags::Permanent;
    rule.attributes = vec![
        RuleAttribute::Table(table),
        RuleAttribute::Protocol(rtnetlink::packet_route::route::RouteProtocol::Kernel),
        RuleAttribute::SuppressPrefixLen(u32::MAX),
        RuleAttribute::SuppressIfGroup(u32::MAX),
    ];
    if let Some(priority) = priority {
        rule.attributes.push(RuleAttribute::Priority(priority));
    }
    rule
}

#[test]
fn protected_rules_require_local_protected_then_main() {
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let mut local = default_lookup(LOCAL_TABLE, None);
        local.header.family = family;
        let mut protected = default_lookup(176, Some(10));
        protected.header.family = family;
        let mut main = default_lookup(MAIN_TABLE, Some(32766));
        main.header.family = family;
        let mut marked = rule(0, Some(MARK));
        marked.header.family = family;
        assert!(
            check_unmarked_rules(
                &[
                    marked.clone(),
                    local.clone(),
                    protected.clone(),
                    main.clone()
                ],
                176
            )
            .is_ok()
        );
        assert!(check_unmarked_rules(&[local.clone(), main.clone()], 176).is_err());
        protected
            .attributes
            .push(RuleAttribute::Oifname("eth0".into()));
        assert!(check_unmarked_rules(&[local, protected, main], 176).is_err());
    }
}

#[test]
fn only_unambiguous_mark_mismatches_can_be_skipped() {
    let mut marked = rule(1, Some(MARK));
    assert!(!may_match_mark(&marked, 0));
    marked.attributes[3] = RuleAttribute::FwMask(0x0000_0001);
    assert!(may_match_mark(&marked, 0));
    marked.attributes[3] = RuleAttribute::FwMask(u32::MAX);
    marked.attributes.push(RuleAttribute::FwMark(0));
    assert!(may_match_mark(&marked, 0));

    let mut zero = rule(1, Some(0));
    zero.attributes.pop();
    assert!(may_match_mark(&zero, MARK));
}

#[test]
fn linux_wireguard_guard_requires_its_rule_before_unqualified_lookup() {
    assert!(check_rules(&[rule(0, Some(MARK)), rule(10, None)], MARK, TABLE).is_ok());
    assert!(
        check_rules(
            &[rule(0, Some(99)), rule(1, Some(MARK)), rule(10, None)],
            MARK,
            TABLE
        )
        .is_ok()
    );
    assert!(check_rules(&[rule(0, None), rule(1, Some(MARK))], MARK, TABLE).is_err());
    assert!(check_rules(&[rule(0, None), rule(0, Some(MARK))], MARK, TABLE).is_err());
}

#[test]
fn linux_wireguard_guard_accepts_only_disabled_prefix_suppression() {
    let mut marked = rule(1, Some(MARK));
    marked
        .attributes
        .push(RuleAttribute::SuppressPrefixLen(u32::MAX));
    assert!(check_rules(std::slice::from_ref(&marked), MARK, TABLE).is_ok());

    *marked.attributes.last_mut().unwrap() = RuleAttribute::SuppressPrefixLen(0);
    assert!(check_rules(&[marked], MARK, TABLE).is_err());
}

#[test]
fn linux_wireguard_guard_rejects_throw_and_mismatched_underlay_routes() {
    let mut route = RouteMessage::default();
    route.header.kind = RouteType::Throw;
    assert!(guard_route(&route, &[], 4).is_err());
    route.header.kind = RouteType::Unreachable;
    route.attributes.push(RouteAttribute::Priority(32760));
    assert!(matches!(
        guard_route(&route, &[], 4),
        Ok(GuardRoute::Unreachable)
    ));

    route.header.kind = RouteType::Unicast;
    route.header.destination_prefix_length = 30;
    route.attributes = vec![
        RouteAttribute::Destination(RouteAddress::Inet("192.0.2.0".parse().unwrap())),
        RouteAttribute::Oif(4),
        RouteAttribute::Priority(100),
    ];
    let prefix = [
        crate::config::linux_wireguard::LinuxWireguardUnderlayRoute {
            prefix: "192.0.2.0/30".parse().unwrap(),
            gateway: None,
        },
    ];
    assert!(matches!(
        guard_route(&route, &prefix, 4),
        Ok(GuardRoute::Underlay(_))
    ));
    assert!(guard_route(&route, &prefix, 5).is_err());
    route.attributes.push(RouteAttribute::NhId(5));
    assert!(guard_route(&route, &prefix, 4).is_err());
}

#[test]
fn linux_wireguard_guard_accepts_only_passive_route_cache_info() {
    let mut route = RouteMessage::default();
    route.header.address_family = AddressFamily::Inet6;
    route.header.kind = RouteType::Unreachable;
    route.attributes.push(RouteAttribute::Priority(32760));
    let mut cache = RouteCacheInfo::parse(&[0; 32]).unwrap();
    route.attributes = vec![
        RouteAttribute::CacheInfo(cache),
        RouteAttribute::Priority(32760),
    ];
    assert!(matches!(
        guard_route(&route, &[], 4),
        Ok(GuardRoute::Unreachable)
    ));

    cache.expires = 1;
    route.attributes[0] = RouteAttribute::CacheInfo(cache);
    assert!(guard_route(&route, &[], 4).is_err());

    cache.expires = 0;
    cache.error = 1;
    route.attributes[0] = RouteAttribute::CacheInfo(cache);
    assert!(guard_route(&route, &[], 4).is_err());
}

#[test]
fn linux_wireguard_guard_accepts_ipv6_unreachable_loopback_only() {
    let mut route = RouteMessage::default();
    route.header.address_family = AddressFamily::Inet6;
    route.header.kind = RouteType::Unreachable;
    route.attributes = vec![RouteAttribute::Priority(32760), RouteAttribute::Oif(1)];
    assert!(terminal(&route));
    route.attributes[1] = RouteAttribute::Oif(2);
    assert!(!terminal(&route));
    route.attributes[1] = RouteAttribute::Oif(1);
    route.header.address_family = AddressFamily::Inet;
    assert!(!terminal(&route));
    route.header.address_family = AddressFamily::Inet6;
    route
        .attributes
        .push(RouteAttribute::Gateway(RouteAddress::Inet6(
            "2001:db8::1".parse().unwrap(),
        )));
    assert!(!terminal(&route));
}
