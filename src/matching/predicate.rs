use core::net::IpAddr;
use std::sync::Arc;

use crate::Outcome;
use crate::ip::IpRanges;
use crate::names::{DomainKind, Names};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Stun,
    Dtls,
    Quic,
    Tls,
    Http,
    Wireguard,
    Discord,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stun => "stun",
            Self::Dtls => "dtls",
            Self::Quic => "quic",
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Wireguard => "wireguard",
            Self::Discord => "discord",
        }
    }
}

const TCP_PROTOCOLS: u8 = (1 << Protocol::Tls as u8) | (1 << Protocol::Http as u8);
const UDP_PROTOCOLS: u8 = (1 << Protocol::Stun as u8)
    | (1 << Protocol::Dtls as u8)
    | (1 << Protocol::Quic as u8)
    | (1 << Protocol::Wireguard as u8)
    | (1 << Protocol::Discord as u8);

#[derive(Clone, Copy, Debug)]
pub struct Traffic {
    pub network: Network,
    pub protocol: Option<Protocol>,
}

impl Traffic {
    pub const TCP: Self = Self {
        network: Network::Tcp,
        protocol: None,
    };
    pub const UDP: Self = Self {
        network: Network::Udp,
        protocol: None,
    };
}

#[derive(Clone, Copy)]
enum TrafficProjection {
    Network(Network),
    Classified(Traffic),
}

impl TrafficProjection {
    fn network(self) -> Network {
        match self {
            Self::Network(network) => network,
            Self::Classified(traffic) => traffic.network,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Dependencies {
    pub hostname: bool,
    pub ip: bool,
    pub network: bool,
    pub protocol: bool,
    pub tcp_protocol: bool,
    pub udp_protocol: bool,
}

#[derive(Debug)]
pub struct Predicate {
    pub dependencies: Dependencies,
    pub(crate) kind: Kind,
    pub(crate) evaluation_work: usize,
}

#[derive(Debug)]
pub(crate) enum Kind {
    Constant(bool),
    Domains(Names, DomainKind),
    Keywords(aho_corasick::AhoCorasick),
    Regex(regex_automata::meta::Regex),
    Ips(IpRanges, bool),
    Ports(Box<[(u16, u16)]>),
    Networks(u8),
    Protocols(u8),
    ByPort(Box<[(u16, Arc<Predicate>)]>),
    Any(Box<[Arc<Predicate>]>),
    All(Box<[Arc<Predicate>]>),
    Not(Arc<Predicate>),
}

impl Predicate {
    pub fn evaluation_work(&self) -> usize {
        self.evaluation_work
    }

    pub fn is_constant_false(&self) -> bool {
        matches!(self.kind, Kind::Constant(false))
    }

    pub fn supports_address_only(&self) -> bool {
        match &self.kind {
            Kind::Constant(_) | Kind::Ips(..) => true,
            Kind::Any(children) | Kind::All(children) => children
                .iter()
                .all(|predicate| predicate.supports_address_only()),
            Kind::Not(predicate) => predicate.supports_address_only(),
            _ => false,
        }
    }

    pub fn retained_bytes(&self) -> usize {
        core::mem::size_of::<Self>()
            + 32
            + match &self.kind {
                Kind::Domains(names, _) => names.retained_bytes(),
                Kind::Keywords(matcher) => matcher.memory_usage(),
                Kind::Regex(matcher) => matcher.memory_usage(),
                Kind::Ips(ranges, _) => ranges.v4.capacity() * 8 + ranges.v6.capacity() * 32,
                Kind::Ports(ports) => ports.len() * 4,
                Kind::ByPort(children) => {
                    children.iter().map(|(_, p)| p.retained_bytes() + 16).sum()
                }
                Kind::Any(children) | Kind::All(children) => {
                    children.iter().map(|p| p.retained_bytes() + 8).sum()
                }
                Kind::Not(p) => p.retained_bytes(),
                Kind::Constant(_) | Kind::Networks(_) | Kind::Protocols(_) => 0,
            }
    }

    pub fn any(children: Vec<Arc<Self>>) -> Arc<Self> {
        if children.len() == 1 {
            return children.into_iter().next().unwrap();
        }
        Self::new(Kind::Any(children.into()))
    }

    pub fn has_no_resolve_ip(&self) -> bool {
        match &self.kind {
            Kind::Ips(_, no_resolve) => *no_resolve,
            Kind::Any(ps) | Kind::All(ps) => ps.iter().any(|p| p.has_no_resolve_ip()),
            Kind::ByPort(ps) => ps.iter().any(|(_, p)| p.has_no_resolve_ip()),
            Kind::Not(p) => p.has_no_resolve_ip(),
            _ => false,
        }
    }
    pub(crate) fn new(kind: Kind) -> Arc<Self> {
        // Count repeated references, not unique allocations: matching traverses the DAG.
        let evaluation_work = match &kind {
            Kind::Any(ps) | Kind::All(ps) => ps
                .iter()
                .fold(1usize, |work, p| work.saturating_add(p.evaluation_work)),
            Kind::ByPort(ps) => ps.iter().fold(1usize, |work, (_, p)| {
                work.saturating_add(p.evaluation_work)
            }),
            Kind::Not(p) => p.evaluation_work.saturating_add(1),
            _ => 1,
        };
        let dependencies = match &kind {
            Kind::Domains(..) | Kind::Keywords(..) | Kind::Regex(..) => Dependencies {
                hostname: true,
                ..Dependencies::default()
            },
            Kind::Ips(..) => Dependencies {
                ip: true,
                ..Dependencies::default()
            },
            Kind::Networks(_) => Dependencies {
                network: true,
                ..Dependencies::default()
            },
            Kind::Protocols(protocols) => Dependencies {
                protocol: true,
                tcp_protocol: protocols & TCP_PROTOCOLS != 0,
                udp_protocol: protocols & UDP_PROTOCOLS != 0,
                ..Dependencies::default()
            },
            Kind::Not(p) => p.dependencies,
            Kind::Any(ps) | Kind::All(ps) => Self::union(ps.iter().map(|p| p.dependencies)),
            Kind::ByPort(ps) => Self::union(ps.iter().map(|(_, p)| p.dependencies)),
            _ => Dependencies::default(),
        };
        Arc::new(Self {
            kind,
            dependencies,
            evaluation_work,
        })
    }

    fn union(values: impl Iterator<Item = Dependencies>) -> Dependencies {
        values.fold(Dependencies::default(), |a, b| Dependencies {
            hostname: a.hostname || b.hostname,
            ip: a.ip || b.ip,
            network: a.network || b.network,
            protocol: a.protocol || b.protocol,
            tcp_protocol: a.tcp_protocol || b.tcp_protocol,
            udp_protocol: a.udp_protocol || b.udp_protocol,
        })
    }

    pub fn any_destination() -> Arc<Self> {
        Self::new(Kind::Constant(true))
    }

    pub fn evaluate(&self, name: Option<&str>, ip: Option<IpAddr>, port: u16) -> Outcome {
        self.evaluate_with_traffic(name, ip, port, None)
    }

    /// False only when the predicate cannot match a possible classification on this network.
    pub fn may_match_network(&self, network: Network) -> bool {
        self.traffic_outcome(TrafficProjection::Network(network)) != Outcome::Miss
    }

    /// False only when the predicate cannot match this classification for any destination.
    pub fn may_match_traffic(&self, traffic: Traffic) -> bool {
        self.traffic_outcome(TrafficProjection::Classified(traffic)) != Outcome::Miss
    }

    fn traffic_outcome(&self, traffic: TrafficProjection) -> Outcome {
        let unknown = Outcome::Unknown { may_resolve: false };
        let matched = match &self.kind {
            Kind::Constant(value) => *value,
            Kind::Networks(values) => values & (1 << traffic.network() as u8) != 0,
            Kind::Protocols(values) => match traffic {
                TrafficProjection::Classified(traffic) => traffic
                    .protocol
                    .is_some_and(|protocol| values & (1 << protocol as u8) != 0),
                TrafficProjection::Network(network) => {
                    let protocols = match network {
                        Network::Tcp => TCP_PROTOCOLS,
                        Network::Udp => UDP_PROTOCOLS,
                    };
                    return if values & protocols != 0 {
                        unknown
                    } else {
                        Outcome::Miss
                    };
                }
            },
            Kind::Any(children) => {
                return Outcome::any(children.iter().map(|p| p.traffic_outcome(traffic)));
            }
            Kind::All(children) => {
                return Outcome::all(children.iter().map(|p| p.traffic_outcome(traffic)));
            }
            Kind::Not(predicate) => return predicate.traffic_outcome(traffic).negate(),
            Kind::Domains(..)
            | Kind::Keywords(_)
            | Kind::Regex(_)
            | Kind::Ips(..)
            | Kind::Ports(_)
            | Kind::ByPort(_) => return unknown,
        };
        if matched {
            Outcome::Match
        } else {
            Outcome::Miss
        }
    }

    pub fn evaluate_with_traffic(
        &self,
        name: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        traffic: Option<Traffic>,
    ) -> Outcome {
        let matched = match &self.kind {
            Kind::Constant(value) => *value,
            Kind::Networks(values) => traffic.is_some_and(|t| values & (1 << t.network as u8) != 0),
            Kind::Protocols(values) => traffic
                .and_then(|t| t.protocol)
                .is_some_and(|p| values & (1 << p as u8) != 0),
            Kind::Domains(names, kind) => name.is_some_and(|name| names.matches(name, *kind)),
            Kind::Keywords(keywords) => name.is_some_and(|name| keywords.is_match(name)),
            Kind::Regex(regex) => name.is_some_and(|name| regex.is_match(name.as_bytes())),
            Kind::Ips(ranges, no_resolve) => match ip {
                Some(ip) => ranges.contains(ip),
                None => {
                    return Outcome::Unknown {
                        may_resolve: !no_resolve,
                    };
                }
            },
            Kind::Ports(ports) => contains_sorted(ports, port),
            Kind::ByPort(cases) => {
                let unrestricted = cases.first().filter(|(p, _)| *p == 0).map(|(_, p)| p);
                let selected = cases
                    .binary_search_by_key(&port, |(p, _)| *p)
                    .ok()
                    .filter(|i| cases[*i].0 != 0)
                    .map(|i| &cases[i].1);
                return Outcome::any(
                    unrestricted
                        .into_iter()
                        .chain(selected)
                        .map(|p| p.evaluate_with_traffic(name, ip, port, traffic)),
                );
            }
            Kind::Any(children) => {
                return Outcome::any(
                    children
                        .iter()
                        .map(|p| p.evaluate_with_traffic(name, ip, port, traffic)),
                );
            }
            Kind::All(children) => {
                return Outcome::all(
                    children
                        .iter()
                        .map(|p| p.evaluate_with_traffic(name, ip, port, traffic)),
                );
            }
            Kind::Not(p) => return p.evaluate_with_traffic(name, ip, port, traffic).negate(),
        };
        if matched {
            Outcome::Match
        } else {
            Outcome::Miss
        }
    }
}

pub(crate) fn contains_sorted<T: Ord>(ranges: &[(T, T)], value: T) -> bool {
    let i = ranges.partition_point(|(start, _)| start <= &value);
    i.checked_sub(1).is_some_and(|i| value <= ranges[i].1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_projection_matches_exact_protocol_and_absent_classifications() {
        let tls = Predicate::new(Kind::Protocols(1 << Protocol::Tls as u8));
        let http = Predicate::new(Kind::Protocols(1 << Protocol::Http as u8));
        let unclassified = Predicate::new(Kind::Not(Predicate::any(vec![tls.clone(), http])));
        let tcp = Predicate::new(Kind::Networks(1 << Network::Tcp as u8));
        let predicate = Predicate::new(Kind::All(
            vec![tcp, Predicate::any(vec![tls, unclassified])].into(),
        ));

        for (protocol, matches) in [
            (Some(Protocol::Tls), true),
            (Some(Protocol::Http), false),
            (None, true),
        ] {
            assert_eq!(
                predicate.may_match_traffic(Traffic {
                    network: Network::Tcp,
                    protocol
                }),
                matches
            );
        }
        assert!(!predicate.may_match_traffic(Traffic::UDP));
        assert!(predicate.may_match_network(Network::Tcp));
        assert!(!predicate.may_match_network(Network::Udp));
    }

    #[test]
    fn traffic_projection_preserves_unknown_destination_and_network_only_results() {
        let tls = Predicate::new(Kind::Protocols(1 << Protocol::Tls as u8));
        let not_tls = Predicate::new(Kind::Not(tls.clone()));
        let impossible = Predicate::new(Kind::All(vec![tls.clone(), not_tls].into()));
        assert!(impossible.may_match_network(Network::Tcp));
        for protocol in [Some(Protocol::Tls), Some(Protocol::Http), None] {
            assert!(!impossible.may_match_traffic(Traffic {
                network: Network::Tcp,
                protocol
            }));
        }

        let port = Predicate::new(Kind::Ports(vec![(443, 443)].into()));
        let by_port = Predicate::new(Kind::ByPort(vec![(443, tls)].into()));
        for kind in [port, by_port] {
            assert!(kind.may_match_traffic(Traffic::TCP));
            assert!(Predicate::new(Kind::Not(kind)).may_match_traffic(Traffic::TCP));
        }
    }

    #[test]
    fn range_lookup_handles_boundaries_and_gaps() {
        let ranges = [(0, 0), (80, 90), (u16::MAX, u16::MAX)];
        for port in [0, 80, 85, 90, u16::MAX] {
            assert!(contains_sorted(&ranges, port));
        }
        for port in [1, 79, 91, u16::MAX - 1] {
            assert!(!contains_sorted(&ranges, port));
        }
        assert!(!contains_sorted(&[], 0u16));
    }
}
