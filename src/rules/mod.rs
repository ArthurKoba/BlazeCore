mod compile;
mod config;
pub mod domain;
pub mod ip;

use serde::Serialize;
use std::io;

pub(crate) use blazecore_matching::budget::{MAX_DEPTH, MAX_ENTRIES, MAX_STRING_BYTES};
pub use blazecore_matching::{Dependencies, Network, Outcome, Predicate, Protocol, Traffic};
pub use compile::Compiler;
pub(crate) use compile::{CompilerEffects, RuleCompileError};
pub use ip::IpRanges;

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub(crate) fn invalid_error(error: impl std::fmt::Display) -> io::Error {
    invalid(error.to_string())
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Expression {
    AnyDestination(bool),
    Domain(Vec<String>),
    DomainSuffix(Vec<String>),
    Subdomains(Vec<String>),
    DomainPattern(Vec<String>),
    DomainKeyword(Vec<String>),
    DomainRegex(Vec<String>),
    IpCidr(Vec<String>),
    DestinationPort(Vec<u16>),
    DestinationPortRange(Vec<String>),
    #[serde(serialize_with = "config::serialize_networks")]
    Network(Vec<Network>),
    #[serde(serialize_with = "config::serialize_protocols")]
    Protocol(Vec<Protocol>),
    RuleSourceGroup(String),
    All(Vec<Expression>),
    Any(Vec<Expression>),
    Not(Box<Expression>),
    #[serde(skip)]
    Ranges(IpRanges, bool),
    #[serde(skip)]
    PortRanges(Vec<(u16, u16)>),
    #[serde(skip)]
    Never,
    #[serde(rename = "masks")]
    Legacy(crate::option_util::OneOrSome<crate::address::NetLocationMask>),
    #[serde(untagged)]
    Source(crate::rule_set::RuleSource),
}

impl Expression {
    pub fn or(mut children: Vec<Self>) -> Self {
        match children.len() {
            0 => Self::Never,
            1 => children.pop().unwrap(),
            _ => Self::Any(children),
        }
    }
    pub fn and(mut children: Vec<Self>) -> Self {
        match children.len() {
            0 => Self::AnyDestination(true),
            1 => children.pop().unwrap(),
            _ => Self::All(children),
        }
    }
    pub fn inverted(self, invert: bool) -> Self {
        if invert {
            Self::Not(Box::new(self))
        } else {
            self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn combinations_keep_empty_identities_and_short_circuit() {
        assert_eq!(Outcome::any(std::iter::empty()), Outcome::Miss);
        assert_eq!(Outcome::all(std::iter::empty()), Outcome::Match);
        let unreachable = || panic!("evaluated after a decisive outcome");
        assert_eq!(
            Outcome::any(std::iter::once(Outcome::Match).chain(std::iter::once_with(unreachable))),
            Outcome::Match
        );
        assert_eq!(
            Outcome::all(std::iter::once(Outcome::Miss).chain(std::iter::once_with(unreachable))),
            Outcome::Miss
        );
    }

    #[test]
    fn unavailable_truth_table() {
        use Outcome::*;
        for unknown in [
            Unknown { may_resolve: false },
            Unknown { may_resolve: true },
        ] {
            assert_eq!(unknown.negate(), unknown);
            assert_eq!(Outcome::combine([unknown, Match].into_iter(), false), Match);
            assert_eq!(Outcome::combine([unknown, Miss].into_iter(), true), Miss);
            assert_eq!(
                Outcome::combine([unknown, Match].into_iter(), true),
                unknown
            );
            assert_eq!(
                Outcome::combine([unknown, Miss].into_iter(), false),
                unknown
            );
        }
        assert_eq!(
            Outcome::combine(
                [
                    Unknown { may_resolve: false },
                    Unknown { may_resolve: true }
                ]
                .into_iter(),
                true
            ),
            Unknown { may_resolve: true }
        );
        let p = Compiler::default()
            .compile(Expression::Not(Box::new(Expression::Domain(vec![
                "a.example".into(),
            ]))))
            .unwrap();
        assert_eq!(
            p.evaluate(None, Some("1.2.3.4".parse().unwrap()), 80),
            Match
        );
    }
}
