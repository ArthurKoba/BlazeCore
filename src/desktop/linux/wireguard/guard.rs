//! Verify routing policy for marked WireGuard UDP and unmarked protected IP.

use std::io;

use futures::{StreamExt, TryStreamExt};
use ipnetwork::IpNetwork;
use rtnetlink::{
    Handle, IpVersion,
    packet_route::{
        AddressFamily,
        route::{RouteAttribute, RouteCacheInfo, RouteMessage, RouteType},
        rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage},
    },
};

use crate::config::linux_wireguard::LinuxWireguardPlan;

use super::super::routes;
use super::scope::{LOCAL_TABLE, MAIN_TABLE, destination, route_table, timeout_routes};

const MAX_RULES: usize = 64;

pub(super) async fn validate(
    handle: &Handle,
    plan: &LinuxWireguardPlan,
    underlay: u32,
) -> io::Result<()> {
    let scope = &plan.scope;
    for (version, family) in [
        (IpVersion::V4, AddressFamily::Inet),
        (IpVersion::V6, AddressFamily::Inet6),
    ] {
        let rules = routes::request(
            handle
                .rule()
                .get(version)
                .execute()
                .take(MAX_RULES + 1)
                .try_collect::<Vec<_>>(),
        )
        .await?;
        if rules.len() > MAX_RULES {
            return Err(unsupported(
                "operator WireGuard routing policy has too many rules",
            ));
        }
        check_rules(&rules, scope.underlay_mark, scope.underlay_table)?;
        if scope
            .routes
            .iter()
            .any(|route| route.is_ipv4() == (family == AddressFamily::Inet))
        {
            check_unmarked_rules(&rules)?;
        }
        let prefix = (scope.underlay_prefix.is_ipv4() == (family == AddressFamily::Inet))
            .then_some(scope.underlay_prefix);
        check_table(handle, family, scope.underlay_table, prefix, underlay).await?;
    }
    Ok(())
}

fn check_rules(rules: &[RuleMessage], mark: u32, table: u32) -> io::Result<()> {
    let mut matching: Vec<_> = rules
        .iter()
        .filter(|rule| may_match_mark(rule, mark))
        .collect();
    matching.sort_by_key(|rule| priority(rule));
    let [first, remaining @ ..] = matching.as_slice() else {
        return Err(unsupported(
            "operator WireGuard requires an exact first marked underlay rule",
        ));
    };
    if !guard_rule(first, mark, table)
        || remaining
            .first()
            .is_some_and(|rule| priority(rule) == priority(first))
    {
        return Err(unsupported(
            "operator WireGuard requires an exact first marked underlay rule",
        ));
    }
    Ok(())
}

fn check_unmarked_rules(rules: &[RuleMessage]) -> io::Result<()> {
    let mut matching: Vec<_> = rules
        .iter()
        .filter(|rule| may_match_mark(rule, 0))
        .collect();
    matching.sort_by_key(|rule| priority(rule));
    if let [local, main, later @ ..] = matching.as_slice()
        && plain_unmarked_lookup(local, LOCAL_TABLE)
        && plain_unmarked_lookup(main, MAIN_TABLE)
        && priority(local) < priority(main)
        && later
            .first()
            .is_none_or(|rule| priority(rule) > priority(main))
    {
        return Ok(());
    }
    Err(unsupported(
        "operator WireGuard requires unmarked protected traffic to look up local then main",
    ))
}

fn plain_unmarked_lookup(rule: &RuleMessage, table: u32) -> bool {
    rule.header.action == RuleAction::ToTable
        && !rule.header.flags.intersects(!RuleFlags::Permanent)
        && rule.header.src_len == 0
        && rule.header.dst_len == 0
        && rule.header.tos == 0
        && (u32::from(rule.header.table) == table
            || (rule.header.table == 0 && rule.attributes.contains(&RuleAttribute::Table(table))))
        && rule
            .attributes
            .iter()
            .filter(|attribute| matches!(attribute, RuleAttribute::Priority(_)))
            .count()
            <= 1
        && rule.attributes.iter().all(|attribute| match attribute {
            RuleAttribute::Table(actual) => *actual == table,
            RuleAttribute::Priority(_)
            | RuleAttribute::Protocol(_)
            | RuleAttribute::SuppressPrefixLen(u32::MAX)
            | RuleAttribute::SuppressIfGroup(u32::MAX) => true,
            _ => false,
        })
}

fn priority(rule: &RuleMessage) -> u32 {
    rule.attributes
        .iter()
        .filter_map(|attribute| match attribute {
            RuleAttribute::Priority(priority) => Some(*priority),
            _ => None,
        })
        .min()
        .unwrap_or(0)
}

fn may_match_mark(rule: &RuleMessage, mark: u32) -> bool {
    if rule.header.flags.intersects(!RuleFlags::Permanent) {
        return true;
    }
    let mut marks = rule
        .attributes
        .iter()
        .filter_map(|attribute| match attribute {
            RuleAttribute::FwMark(mark) => Some(*mark),
            _ => None,
        });
    let mut masks = rule
        .attributes
        .iter()
        .filter_map(|attribute| match attribute {
            RuleAttribute::FwMask(mask) => Some(*mask),
            _ => None,
        });
    match (marks.next(), marks.next(), masks.next(), masks.next()) {
        (Some(selected), None, mask, None) => {
            let mask = mask.unwrap_or(if selected == 0 { 0 } else { u32::MAX });
            selected & mask == mark & mask
        }
        _ => true,
    }
}

fn guard_rule(rule: &RuleMessage, mark: u32, table: u32) -> bool {
    let table_id = rule
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RuleAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or(u32::from(rule.header.table));
    rule.header.action == RuleAction::ToTable
        && rule.header.flags.is_empty()
        && rule.header.tos == 0
        && rule.header.src_len == 0
        && rule.header.dst_len == 0
        && table_id == table
        && rule.attributes.contains(&RuleAttribute::FwMark(mark))
        && rule.attributes.contains(&RuleAttribute::FwMask(u32::MAX))
        && rule.attributes.iter().all(|attribute| {
            matches!(
                attribute,
                RuleAttribute::FwMark(_)
                    | RuleAttribute::FwMask(_)
                    | RuleAttribute::Priority(_)
                    | RuleAttribute::Table(_)
                    | RuleAttribute::Protocol(_)
                    // The kernel dumps the unset suppression threshold as -1.
                    | RuleAttribute::SuppressPrefixLen(u32::MAX)
            )
        })
}

async fn check_table(
    handle: &Handle,
    family: AddressFamily,
    table: u32,
    prefix: Option<IpNetwork>,
    underlay: u32,
) -> io::Result<()> {
    let mut query = RouteMessage::default();
    query.header.address_family = family;
    query.header.table = u8::try_from(table).unwrap_or(0);
    query.attributes.push(RouteAttribute::Table(table));
    timeout_routes(async {
        let mut routes = handle.route().get(query).execute();
        let mut has_unreachable = false;
        let mut has_underlay = false;
        let mut inspected = 0;
        while let Some(route) = routes.try_next().await.map_err(io::Error::other)? {
            inspected += 1;
            if inspected > 4096 {
                return Err(unsupported(
                    "operator WireGuard underlay route inspection exceeded its limit",
                ));
            }
            if route_table(&route) != table || route.header.address_family != family {
                continue;
            }
            match guard_route(&route, prefix, underlay)? {
                GuardRoute::Unreachable if !has_unreachable => has_unreachable = true,
                GuardRoute::Underlay if !has_underlay => has_underlay = true,
                _ => {
                    return Err(unsupported(
                        "operator WireGuard underlay table contains duplicate routes",
                    ));
                }
            }
        }
        if !has_unreachable || has_underlay != prefix.is_some() {
            return Err(unsupported(
                "operator WireGuard underlay table does not enforce its scope",
            ));
        }
        Ok(())
    })
    .await
}

enum GuardRoute {
    Unreachable,
    Underlay,
}

fn guard_route(
    route: &RouteMessage,
    prefix: Option<IpNetwork>,
    underlay: u32,
) -> io::Result<GuardRoute> {
    if route.header.source_prefix_length != 0
        || route.header.tos != 0
        || route.attributes.iter().any(|attribute| {
            !matches!(
                attribute,
                RouteAttribute::Destination(_)
                    | RouteAttribute::Oif(_)
                    | RouteAttribute::Table(_)
                    | RouteAttribute::Priority(_)
                    | RouteAttribute::PrefSource(_)
                    | RouteAttribute::Preference(_)
                    | RouteAttribute::CacheInfo(RouteCacheInfo {
                        expires: 0,
                        error: 0,
                        ..
                    })
            )
        })
    {
        return Err(unsupported(
            "operator WireGuard underlay route contains unsupported qualifiers",
        ));
    }
    if route.header.destination_prefix_length == 0 && route.header.kind == RouteType::Unreachable {
        return Ok(GuardRoute::Unreachable);
    }
    if route.header.kind == RouteType::Unicast
        && route.attributes.contains(&RouteAttribute::Oif(underlay))
        && prefix.is_some_and(|prefix| destination(route).is_ok_and(|actual| actual == prefix))
    {
        return Ok(GuardRoute::Underlay);
    }
    Err(unsupported(
        "operator WireGuard underlay table contains an unexpected route",
    ))
}

fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[cfg(test)]
mod tests;
