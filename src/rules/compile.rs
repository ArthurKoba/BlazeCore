use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use blazecore_application::rule_source::{
    self, GroupError, SourceCache, SourceCacheOwner, SourceError, SourceGroupOwner, SourceGroups,
};
use blazecore_matching::budget::{BudgetError, Charge, CompileBudget};
use blazecore_matching::compile::{
    CompileError, Effects, Form, LegacyAddress, LegacyMask, LegacyMasks, Project,
};
use blazecore_matching::ip::LegacyIpNotice;

use super::{Expression, Predicate, invalid_error};
use crate::address::{Address, NetLocationMask};
use crate::option_util::OneOrSome;
use crate::rule_set::{Format, MemorySources, RuleSource, SourceKey};

#[derive(Default)]
pub struct Compiler {
    budget: CompileBudget,
    pub(crate) groups: SourceGroups<Expression>,
    pub(crate) sources: SourceCache<SourceKey>,
    // Some(memory) is authoritative, even when empty: missing sources never fall back to disk.
    pub(crate) memory: Option<MemorySources>,
    pub(crate) remote_files: HashMap<PathBuf, Option<Format>>,
}

impl Compiler {
    #[cfg(any(test, unix))]
    pub(crate) fn charged_bytes(&self) -> usize {
        self.budget.charged_bytes()
    }

    pub fn charge(&mut self, bytes: usize, entries: usize) -> io::Result<()> {
        self.budget.charge(bytes, entries).map_err(invalid_error)
    }

    pub fn compile(&mut self, expression: Expression) -> io::Result<Arc<Predicate>> {
        self.with_effects(|budget, effects| budget.compile(expression, effects))
    }

    /// Registers a compiled rule source group and returns any previous compiled predicate.
    pub fn register_compiled_group(
        &mut self,
        name: String,
        predicate: Arc<Predicate>,
    ) -> Option<Arc<Predicate>> {
        self.groups.register_compiled(name, predicate)
    }

    pub fn legacy(&mut self, masks: Vec<NetLocationMask>) -> io::Result<Arc<Predicate>> {
        self.with_effects(|budget, effects| budget.legacy::<Expression, _>(masks, effects))
    }

    pub(crate) fn with_effects<T>(
        &mut self,
        run: impl FnOnce(&mut CompileBudget, &mut CompilerEffects<'_>) -> Result<T, RuleCompileError>,
    ) -> io::Result<T> {
        run(
            &mut self.budget,
            &mut CompilerEffects {
                groups: &mut self.groups,
                sources: &mut self.sources,
                memory: self.memory.as_ref(),
                remote_files: &self.remote_files,
            },
        )
        .map_err(|error| error.0)
    }
}

impl Charge for Compiler {
    fn charge(&mut self, bytes: usize, entries: usize) -> Result<(), BudgetError> {
        self.budget.charge(bytes, entries)
    }
}

pub(crate) struct CompilerEffects<'a> {
    groups: &'a mut SourceGroups<Expression>,
    sources: &'a mut SourceCache<SourceKey>,
    pub(crate) memory: Option<&'a MemorySources>,
    pub(crate) remote_files: &'a HashMap<PathBuf, Option<Format>>,
}

#[derive(Debug)]
pub(crate) struct RuleCompileError(pub(crate) io::Error);

impl From<io::Error> for RuleCompileError {
    fn from(error: io::Error) -> Self {
        Self(error)
    }
}

impl From<CompileError> for RuleCompileError {
    fn from(error: CompileError) -> Self {
        Self(invalid_error(error))
    }
}

impl From<GroupError> for RuleCompileError {
    fn from(error: GroupError) -> Self {
        Self(invalid_error(error))
    }
}

impl From<SourceError> for RuleCompileError {
    fn from(error: SourceError) -> Self {
        Self(invalid_error(error))
    }
}

impl Project for Expression {
    type Source = RuleSource;
    type Mask = NetLocationMask;

    fn project(self) -> Form<Self> {
        match self {
            Self::AnyDestination(value) => Form::AnyDestination(value),
            Self::Domain(value) => Form::Domain(value),
            Self::DomainSuffix(value) => Form::DomainSuffix(value),
            Self::Subdomains(value) => Form::Subdomains(value),
            Self::DomainPattern(value) => Form::DomainPattern(value),
            Self::DomainKeyword(value) => Form::DomainKeyword(value),
            Self::DomainRegex(value) => Form::DomainRegex(value),
            Self::IpCidr(value) => Form::IpCidr(value),
            Self::DestinationPort(value) => Form::DestinationPort(value),
            Self::DestinationPortRange(value) => Form::DestinationPortRange(value),
            Self::Network(value) => Form::Network(value),
            Self::Protocol(value) => Form::Protocol(value),
            Self::RuleSourceGroup(value) => Form::RuleSourceGroup(value),
            Self::All(value) => Form::All(value),
            Self::Any(value) => Form::Any(value),
            Self::Not(value) => Form::Not(value),
            Self::PortRanges(value) => Form::PortRanges(value),
            Self::Source(value) => Form::Source(value),
            Self::Legacy(OneOrSome::One(mask)) => Form::Legacy(LegacyMasks::One(mask)),
            Self::Legacy(OneOrSome::Some(masks)) => Form::Legacy(LegacyMasks::Many(masks)),
            Self::Ranges(ranges, no_resolve) => Form::Ranges(ranges, no_resolve),
            Self::Never => Form::Never,
        }
    }
}

impl From<NetLocationMask> for LegacyMask {
    fn from(value: NetLocationMask) -> Self {
        let value = value.into_value();
        let mask = value.address_mask.netmask;
        let address = match value.address_mask.address {
            _ if mask == 0 => LegacyAddress::Any,
            Address::Hostname(name) => LegacyAddress::Name(name),
            Address::Ipv4(ip) => LegacyAddress::Ip(ip.into(), mask),
            Address::Ipv6(ip) => LegacyAddress::Ip(ip.into(), mask),
        };
        Self {
            port: value.port,
            address,
        }
    }
}

impl Effects<Expression> for CompilerEffects<'_> {
    type Error = RuleCompileError;

    fn source(
        &mut self,
        source: RuleSource,
        budget: &mut CompileBudget,
    ) -> Result<Arc<Predicate>, Self::Error> {
        crate::rule_set::compile_source(&source, self, budget)
    }

    fn group(
        &mut self,
        name: String,
        depth: usize,
        budget: &mut CompileBudget,
    ) -> Result<Arc<Predicate>, Self::Error> {
        rule_source::resolve_group(self, name, depth, budget)
    }

    fn notice(&mut self, notice: LegacyIpNotice) {
        match notice {
            LegacyIpNotice::MappedV6NormalizedToV4 => {
                log::warn!("legacy mapped IPv6 mask is normalized to IPv4; prefer an IPv4 CIDR")
            }
            LegacyIpNotice::V6Only => log::warn!(
                "legacy IPv6 mask now matches IPv6 only; add an IPv4 predicate when needed"
            ),
        }
    }
}

impl SourceGroupOwner<Expression> for CompilerEffects<'_> {
    fn source_groups(&mut self) -> &mut SourceGroups<Expression> {
        self.groups
    }

    fn group_context(error: Self::Error, name: &str) -> Self::Error {
        io::Error::new(
            error.0.kind(),
            format!("rule source group {name}: {}", error.0),
        )
        .into()
    }
}

impl SourceCacheOwner<Expression> for CompilerEffects<'_> {
    type SourceKey = SourceKey;

    fn source_cache(&mut self) -> &mut SourceCache<SourceKey> {
        self.sources
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Outcome;
    use blazecore_matching::budget::MAX_BYTES;

    #[test]
    fn legacy_rule_config_keeps_its_compilation_budget() {
        let mut rule: crate::config::RuleConfig =
            serde_yaml::from_str("masks: 0.0.0.0/0\naction: block").unwrap();
        let mut compiler = Compiler::default();
        rule.compile(&mut compiler).unwrap();
        assert_eq!(compiler.charged_bytes(), 256);
        rule.compile(&mut compiler).unwrap();
        assert_eq!(compiler.charged_bytes(), 256);
    }

    #[test]
    fn mixed_mask_lists_keep_legacy_entries_in_one_index() {
        let masks = ["example.com:443", "192.0.2.0/24", "0.0.0.0/0:80"];
        let mut expressions: Vec<_> = masks
            .iter()
            .map(|value| {
                Expression::Legacy(crate::option_util::OneOrSome::One(
                    NetLocationMask::from(value).unwrap(),
                ))
            })
            .collect();
        expressions.push(Expression::Domain(vec!["exact.example".into()]));
        let predicate = Compiler::default()
            .compile(Expression::Any(expressions))
            .unwrap();
        for (name, ip, port, expected) in [
            (Some("sub.example.com"), None, 443, Outcome::Match),
            (Some("other.example"), None, 80, Outcome::Match),
            (
                Some("other.example"),
                None,
                443,
                Outcome::Unknown { may_resolve: true },
            ),
            (
                Some("other.example"),
                Some("198.51.100.1".parse().unwrap()),
                443,
                Outcome::Miss,
            ),
            (
                None,
                Some("192.0.2.1".parse().unwrap()),
                443,
                Outcome::Match,
            ),
        ] {
            assert_eq!(predicate.evaluate(name, ip, port), expected);
        }
    }

    #[test]
    fn port_buckets_preserve_pairs_and_dns_permissions() {
        let mut compiler = Compiler::default();
        let p = compiler
            .legacy(
                ["a.example:80", "b.example:443", "10.0.0.0/8:443"]
                    .into_iter()
                    .map(|s| NetLocationMask::from(s).unwrap())
                    .collect(),
            )
            .unwrap();
        assert_eq!(p.evaluate(Some("a.example"), None, 80), Outcome::Match);
        assert_eq!(p.evaluate(Some("b.example"), None, 80), Outcome::Miss);
        assert_eq!(p.evaluate(Some("b.example"), None, 443), Outcome::Match);
        assert_eq!(
            p.evaluate(Some("a.example"), None, 443),
            Outcome::Unknown { may_resolve: true }
        );
        assert_eq!(p.evaluate(None, None, 22), Outcome::Miss);
        assert!(
            compiler
                .legacy(vec![NetLocationMask::from("*.x").unwrap()])
                .is_err()
        );
    }

    #[test]
    fn compiled_matches_linear_legacy_membership() {
        let raw: Vec<_> = (0..100)
            .flat_map(|i| [format!("h{i}.example:443"), format!("10.0.{i}.0/24:80")])
            .map(|s| NetLocationMask::from(&s).unwrap())
            .collect();
        let indexed = Compiler::default().legacy(raw.clone()).unwrap();
        for i in 0..200 {
            for port in [0, 80, 443, 9000] {
                for ip in [None, Some(format!("10.0.{i}.7").parse().unwrap())] {
                    let name = format!("a.h{i}.example");
                    let expected = Outcome::combine(
                        raw.iter().map(|m| {
                            if m.port != 0 && m.port != port {
                                return Outcome::Miss;
                            }
                            let matched = match &m.address_mask.address {
                                Address::Hostname(base) => {
                                    name == *base
                                        || name
                                            .strip_suffix(base)
                                            .is_some_and(|prefix| prefix.ends_with('.'))
                                }
                                Address::Ipv4(base) => match ip {
                                    None => return Outcome::Unknown { may_resolve: true },
                                    Some(std::net::IpAddr::V4(ip)) => {
                                        (u32::from(ip) & m.address_mask.netmask as u32)
                                            == (u32::from(*base) & m.address_mask.netmask as u32)
                                    }
                                    _ => false,
                                },
                                Address::Ipv6(_) => unreachable!(),
                            };
                            if matched {
                                Outcome::Match
                            } else {
                                Outcome::Miss
                            }
                        }),
                        false,
                    );
                    assert_eq!(indexed.evaluate(Some(&name), ip, port), expected);
                }
            }
        }
    }

    #[test]
    fn limits_patterns_and_empty_sets() {
        let mut c = Compiler::default();
        let p = c
            .compile(Expression::Any(vec![
                Expression::DomainKeyword(vec!["EXAMPLE".into()]),
                Expression::DomainRegex(vec!["(?i)^HELLO$".into()]),
            ]))
            .unwrap();
        assert_eq!(p.evaluate(Some("hello"), None, 443), Outcome::Match);
        assert_eq!(p.evaluate(Some("a.example"), None, 443), Outcome::Match);
        assert_eq!(
            c.compile(Expression::IpCidr(vec![]))
                .unwrap()
                .evaluate(None, None, 0),
            Outcome::Miss
        );
        assert!(
            c.compile(Expression::DomainRegex(vec!["(?=a)".into()]))
                .is_err()
        );
        assert!(
            c.compile(Expression::RuleSourceGroup("missing".into()))
                .is_err()
        );
        assert!(c.compile(Expression::All(vec![])).is_err());
        let deep = (0..102).fold(Expression::AnyDestination(true), |e, _| {
            Expression::Not(Box::new(e))
        });
        assert!(c.compile(deep).is_err());
        assert!(c.charge(MAX_BYTES, 0).is_err());
    }

    #[test]
    fn universal_keeps_real_dependencies_but_empty_sets_add_none() {
        for (masks, hostname, ip) in [
            (vec!["0.0.0.0/0"], false, false),
            (vec!["10.0.0.0/8"], false, true),
            (vec!["example.com", "0.0.0.0/0"], true, false),
            (vec!["10.0.0.0/8", "example.com", "0.0.0.0/0"], true, true),
        ] {
            let p = Compiler::default()
                .legacy(
                    masks
                        .into_iter()
                        .map(|m| NetLocationMask::from(m).unwrap())
                        .collect(),
                )
                .unwrap();
            assert_eq!(p.dependencies.hostname, hostname);
            assert_eq!(p.dependencies.ip, ip);
        }
    }

    #[test]
    fn many_small_regex_leaves_charge_retained_memory_not_each_size_limit() {
        let mut compiler = Compiler::default();
        for _ in 0..128 {
            let p = compiler
                .compile(Expression::DomainPattern(vec!["*.example.com".into()]))
                .unwrap();
            assert_eq!(p.evaluate(Some("a.example.com"), None, 80), Outcome::Match);
        }
        assert!(compiler.charged_bytes() < 16 * 1024 * 1024);
    }

    #[test]
    fn regex_syntax_reserve_precedes_building() {
        let patterns = vec![format!("(?i){}", "a".repeat(60_000)); 8];
        let mut compiler = Compiler::default();
        compiler.charge(300 * 1024 * 1024, 0).unwrap();
        let error = compiler
            .compile(Expression::DomainRegex(patterns))
            .unwrap_err();
        assert!(error.to_string().contains("budget"));
    }
}
