//! Destination, inspection, routing cache, and forwarding action policy.
use core::net::IpAddr;
use core::num::NonZeroUsize;

use crate::endpoint::{Address, Endpoint, ResolvedEndpoint};

/// Lets the application retain the adapter's endpoint representation across effects.
pub trait RouteEndpoint: Clone + From<Endpoint> {
    fn as_endpoint(&self) -> &Endpoint;
}

impl RouteEndpoint for Endpoint {
    fn as_endpoint(&self) -> &Endpoint {
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestedAddress<'a> {
    Hostname(&'a str),
    NumericHostname(IpAddr),
    LiteralIp(IpAddr),
}

impl<'a> RequestedAddress<'a> {
    pub fn from_endpoint(endpoint: &'a Endpoint) -> Self {
        match endpoint.address() {
            Address::Hostname(name) => match name.parse() {
                Ok(ip) => Self::NumericHostname(ip),
                Err(_) => Self::Hostname(name),
            },
            Address::Ipv4(ip) => Self::LiteralIp((*ip).into()),
            Address::Ipv6(ip) => Self::LiteralIp((*ip).into()),
        }
    }

    pub fn origin(self) -> DestinationOrigin {
        match self {
            Self::Hostname(_) => DestinationOrigin::SuppliedHostname,
            Self::NumericHostname(_) | Self::LiteralIp(_) => DestinationOrigin::LiteralIp,
        }
    }

    pub fn ip(self) -> Option<IpAddr> {
        match self {
            Self::Hostname(_) => None,
            Self::NumericHostname(ip) | Self::LiteralIp(ip) => Some(ip),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DestinationOrigin {
    SuppliedHostname,
    LiteralIp,
    FakeDns,
}

impl DestinationOrigin {
    pub fn allows_hostname_hint(self) -> bool {
        self != Self::SuppliedHostname
    }

    pub fn should_sniff(self, enabled: bool, has_hostname_rules: bool) -> bool {
        enabled && has_hostname_rules && self.allows_hostname_hint()
    }
}

pub fn intercept_local_dns(port: u16, enabled: bool) -> bool {
    enabled && port == 53
}

#[derive(Clone, Copy, Debug)]
pub struct CachePolicy {
    capacity: Option<NonZeroUsize>,
    has_ip_rules: bool,
}

impl CachePolicy {
    pub fn new(
        rule_count: usize,
        capacity: usize,
        force: bool,
        traffic_dependent: bool,
        has_ip_rules: bool,
    ) -> Self {
        const RULE_COUNT_THRESHOLD: usize = 16;
        let capacity = if !traffic_dependent && (force || rule_count > RULE_COUNT_THRESHOLD) {
            NonZeroUsize::new(capacity)
        } else {
            None
        };
        Self {
            capacity,
            has_ip_rules,
        }
    }

    pub fn capacity(self) -> Option<NonZeroUsize> {
        self.capacity
    }

    pub fn use_for(self, endpoint: &Endpoint, has_hostname_hint: bool) -> bool {
        self.capacity.is_some()
            && !has_hostname_hint
            && !(self.has_ip_rules && endpoint.address().hostname().is_some())
    }
}

/// Cached results refer to the immutable rule table. A matching block rule keeps its index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleKey {
    Match(usize),
    NoMatch,
}

impl From<Option<usize>> for RuleKey {
    fn from(index: Option<usize>) -> Self {
        index.map_or(Self::NoMatch, Self::Match)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum RuleAction<'a> {
    Block,
    Forward {
        override_target: Option<&'a Endpoint>,
    },
}

pub fn override_target<L: RouteEndpoint>(requested: &L, target: &Endpoint) -> ResolvedEndpoint<L> {
    let port = if target.port() == 0 {
        requested.as_endpoint().port()
    } else {
        target.port()
    };
    ResolvedEndpoint::new(Endpoint::new(target.address().clone(), port).into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DestinationError {
    SyntheticOutbound,
    SniffedHostnameRequiresIpOrigin,
}
