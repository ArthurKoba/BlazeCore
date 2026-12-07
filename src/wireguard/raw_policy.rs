//! Admission for one raw tunnel address and its encrypted peer.

use ipnetwork::IpNetwork;
use std::{net::IpAddr, sync::Arc};

use crate::ip_stack::raw_packet::{PacketAddresses, is_unicast};
use crate::rules::{Outcome, Predicate};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    FromTun,
    FromPeer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Allow,
    Block,
}

#[derive(Clone, Debug)]
pub(crate) struct Rule {
    remote: Arc<Predicate>,
    action: Action,
}

impl Rule {
    pub(crate) fn new(remote: Arc<Predicate>, action: Action) -> Option<Self> {
        remote
            .supports_address_only()
            .then_some(Self { remote, action })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvalidPolicy {
    LocalAddress,
    MissingPeerAddressFamily,
}

#[derive(Clone, Debug)]
pub(crate) struct RawIpPolicy {
    local: IpAddr,
    peer_prefixes: Vec<IpNetwork>,
    rules: Vec<Rule>,
    excluded_dns: Vec<IpNetwork>,
}

impl RawIpPolicy {
    pub(crate) fn new(
        local: IpAddr,
        peer_prefixes: Vec<IpNetwork>,
        rules: Vec<Rule>,
    ) -> Result<Self, InvalidPolicy> {
        if !is_unicast(local) {
            return Err(InvalidPolicy::LocalAddress);
        }
        if !peer_prefixes
            .iter()
            .any(|prefix| prefix.is_ipv4() == local.is_ipv4())
        {
            return Err(InvalidPolicy::MissingPeerAddressFamily);
        }
        Ok(Self {
            local,
            peer_prefixes,
            rules,
            excluded_dns: Vec::new(),
        })
    }

    pub(crate) fn exclude_dns(&mut self, ranges: &[IpNetwork]) {
        for range in ranges {
            if !self.excluded_dns.contains(range) {
                self.excluded_dns.push(*range);
            }
        }
    }

    pub(crate) fn allows(&self, packet: PacketAddresses, direction: Direction) -> bool {
        let (local, remote) = match direction {
            Direction::FromTun => (packet.source, packet.destination),
            Direction::FromPeer => (packet.destination, packet.source),
        };
        local == self.local
            && remote != local
            && is_unicast(remote)
            && !self.excluded_dns.iter().any(|range| range.contains(remote))
            && self
                .peer_prefixes
                .iter()
                .any(|prefix| prefix.contains(remote))
            && self
                .rules
                .iter()
                .find(|rule| rule.remote.evaluate(None, Some(remote), 0) == Outcome::Match)
                .is_some_and(|rule| rule.action == Action::Allow)
    }
}

#[cfg(test)]
mod tests;
