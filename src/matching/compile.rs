use core::fmt;
use core::net::IpAddr;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::budget::{BudgetError, Charge, CompileBudget, MAX_DEPTH, MAX_STRING_BYTES};
use crate::ip::{IpRangeError, IpRanges, LegacyIpNotice};
use crate::names::{self, DomainKind, NameError, Names};
use crate::predicate::Kind;
use crate::{Network, Predicate, Protocol};

#[cfg(test)]
mod tests;

const MAX_REGEX_MATCHER_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum CompileError {
    Budget(BudgetError),
    Name(NameError),
    IpRange(IpRangeError),
    Keywords(aho_corasick::BuildError),
    Regex(Box<regex_automata::meta::BuildError>),
    LegacyWildcard(String),
    FalseAnyDestination,
    InvalidString,
    InvalidPort,
    DescendingPortRange,
    MissingPortRangeSeparator,
    InvalidPortStart,
    InvalidPortEnd,
    InvalidPortRange,
    EmptyKeyword,
    KeywordPatternLimit,
    RegexPatternLimit,
    CompiledRegexLimit,
    NestingLimit,
    EmptyAll,
    EmptyAny,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Budget(error) => fmt::Display::fmt(error, f),
            Self::Name(error) => fmt::Display::fmt(error, f),
            Self::IpRange(error) => fmt::Display::fmt(error, f),
            Self::Keywords(error) => write!(f, "keywords: {error}"),
            Self::Regex(error) => write!(f, "unsupported or oversized regex: {error}"),
            Self::LegacyWildcard(name) => write!(
                f,
                "legacy wildcard mask {name:?} is unsupported; use subdomains or domain_pattern"
            ),
            Self::FalseAnyDestination => f.write_str("any_destination must be true"),
            Self::InvalidString => f.write_str("rule strings must be ASCII and at most 64 KiB"),
            Self::InvalidPort => f.write_str("typed destination ports must be 1-65535"),
            Self::DescendingPortRange => f.write_str("descending port range"),
            Self::MissingPortRangeSeparator => f.write_str("port range requires start:end"),
            Self::InvalidPortStart => f.write_str("invalid port range start"),
            Self::InvalidPortEnd => f.write_str("invalid port range end"),
            Self::InvalidPortRange => {
                f.write_str("port range must be within 1-65535 and ascending")
            }
            Self::EmptyKeyword => f.write_str("empty domain keyword"),
            Self::KeywordPatternLimit => f.write_str("keyword pattern budget exceeded"),
            Self::RegexPatternLimit => f.write_str("regex pattern budget exceeded"),
            Self::CompiledRegexLimit => f.write_str("compiled regex exceeds 16 MiB"),
            Self::NestingLimit => f.write_str("rule nesting exceeds 100 levels"),
            Self::EmptyAll => f.write_str("empty all expression"),
            Self::EmptyAny => f.write_str("empty any expression"),
        }
    }
}

impl core::error::Error for CompileError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Budget(error) => Some(error),
            Self::Name(error) => Some(error),
            Self::IpRange(error) => Some(error),
            Self::Keywords(error) => Some(error),
            Self::Regex(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

impl From<BudgetError> for CompileError {
    fn from(value: BudgetError) -> Self {
        Self::Budget(value)
    }
}

impl From<NameError> for CompileError {
    fn from(value: NameError) -> Self {
        Self::Name(value)
    }
}

impl From<IpRangeError> for CompileError {
    fn from(value: IpRangeError) -> Self {
        Self::IpRange(value)
    }
}

/// A consuming projection of one node. Child nodes and source descriptions keep
/// their original representations until the compiler reaches them.
pub trait Project: Sized {
    type Source;
    type Mask: Into<LegacyMask>;

    fn project(self) -> Form<Self>;
}

pub enum Form<E: Project> {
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
    Network(Vec<Network>),
    Protocol(Vec<Protocol>),
    RuleSourceGroup(String),
    All(Vec<E>),
    Any(Vec<E>),
    Not(Box<E>),
    Ranges(IpRanges, bool),
    PortRanges(Vec<(u16, u16)>),
    Never,
    Legacy(LegacyMasks<E::Mask>),
    Source(E::Source),
}

pub enum LegacyMasks<M> {
    One(M),
    Many(Vec<M>),
}

impl<M> LegacyMasks<M> {
    fn into_iter(self) -> impl Iterator<Item = M> {
        let (one, many) = match self {
            Self::One(mask) => (Some(mask), Vec::new()),
            Self::Many(masks) => (None, masks),
        };
        one.into_iter().chain(many)
    }
}

pub struct LegacyMask {
    pub port: u16,
    pub address: LegacyAddress,
}

pub enum LegacyAddress {
    Any,
    Name(String),
    Ip(IpAddr, u128),
}

/// Use-case effects for source/group resolution and operator diagnostics.
/// Decoders invoked by the source use case receive only [`Charge`].
pub trait Effects<E: Project> {
    type Error: From<CompileError>;

    fn source(
        &mut self,
        source: E::Source,
        budget: &mut CompileBudget,
    ) -> Result<Arc<Predicate>, Self::Error>;

    fn group(
        &mut self,
        name: String,
        depth: usize,
        budget: &mut CompileBudget,
    ) -> Result<Arc<Predicate>, Self::Error>;

    fn notice(&mut self, notice: LegacyIpNotice);
}

fn compile_any_destination(value: bool) -> Result<Kind, CompileError> {
    if value {
        Ok(Kind::Constant(true))
    } else {
        Err(CompileError::FalseAnyDestination)
    }
}

impl CompileBudget {
    pub fn compile<E: Project, T: Effects<E>>(
        &mut self,
        expression: E,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        let predicate = self.visit_at_depth(expression, 0, effects)?;
        self.charge_evaluation(predicate.evaluation_work)
            .map_err(CompileError::from)?;
        Ok(predicate)
    }

    pub fn visit_at_depth<E: Project, T: Effects<E>>(
        &mut self,
        expression: E,
        depth: usize,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        self.visit(expression.project(), depth, effects)
    }

    fn strings(&mut self, values: &[String]) -> Result<(), CompileError> {
        for value in values {
            if value.len() > MAX_STRING_BYTES || !value.is_ascii() {
                return Err(CompileError::InvalidString);
            }
            self.charge(value.capacity().saturating_mul(4).saturating_add(96), 1)?;
        }
        Ok(())
    }

    fn visit<E: Project, T: Effects<E>>(
        &mut self,
        form: Form<E>,
        depth: usize,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        if depth > MAX_DEPTH {
            return Err(CompileError::NestingLimit.into());
        }
        self.charge(128, 0).map_err(CompileError::from)?;
        let kind = match form {
            scalar @ (Form::AnyDestination(_)
            | Form::Never
            | Form::Network(_)
            | Form::Protocol(_)
            | Form::DestinationPort(_)
            | Form::PortRanges(_)
            | Form::DestinationPortRange(_)) => self.compile_scalar(scalar)?,
            name @ (Form::Domain(_) | Form::DomainSuffix(_) | Form::Subdomains(_)) => {
                return self.visit_child(name, depth, effects);
            }
            Form::DomainPattern(patterns) => {
                self.strings(&patterns)?;
                let regexes = patterns
                    .iter()
                    .map(|pattern| names::wildcard(pattern))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(CompileError::from)?;
                return self.visit(Form::<E>::DomainRegex(regexes), depth + 1, effects);
            }
            Form::DomainKeyword(patterns) => self.compile_keywords(patterns)?,
            Form::DomainRegex(patterns) => self.compile_regex(patterns)?,
            Form::IpCidr(values) => self.compile_cidrs(values)?,
            Form::Ranges(ranges, no_resolve) => self.compile_ranges(ranges, no_resolve)?,
            Form::Legacy(masks) => return self.legacy::<E, T>(masks.into_iter(), effects),
            Form::Source(source) => return effects.source(source, self),
            Form::RuleSourceGroup(name) => return effects.group(name, depth, self),
            Form::All(values) => self.compile_all(values, depth, effects)?,
            Form::Any(values) => self.compile_any(values, depth, effects)?,
            Form::Not(child) => Kind::Not(self.visit_child(child.project(), depth + 1, effects)?),
        };
        Ok(Predicate::new(kind))
    }

    fn compile_scalar<E: Project>(&mut self, expression: Form<E>) -> Result<Kind, CompileError> {
        Ok(match expression {
            Form::AnyDestination(value) => compile_any_destination(value)?,
            Form::Never => Kind::Constant(false),
            Form::Network(values) => {
                self.charge(values.len(), values.len())?;
                Kind::Networks(
                    values
                        .into_iter()
                        .fold(0, |mask, value| mask | (1 << value as u8)),
                )
            }
            Form::Protocol(values) => {
                self.charge(values.len(), values.len())?;
                Kind::Protocols(
                    values
                        .into_iter()
                        .fold(0, |mask, value| mask | (1 << value as u8)),
                )
            }
            Form::DestinationPort(values) => self.compile_ports(values)?,
            Form::PortRanges(values) => self.compile_numeric_port_ranges(values)?,
            Form::DestinationPortRange(values) => self.compile_port_ranges(values)?,
            _ => unreachable!("non-scalar expression entered scalar compiler"),
        })
    }

    fn compile_ports(&mut self, values: Vec<u16>) -> Result<Kind, CompileError> {
        if values.contains(&0) {
            return Err(CompileError::InvalidPort);
        }
        self.charge(values.len() * 8, values.len())?;
        Ok(Kind::Ports(
            merge_ports(values.into_iter().map(|port| (port, port)).collect()).into(),
        ))
    }

    fn compile_numeric_port_ranges(
        &mut self,
        values: Vec<(u16, u16)>,
    ) -> Result<Kind, CompileError> {
        self.charge(values.capacity() * 8, values.len())?;
        if values.iter().any(|(start, end)| start > end) {
            return Err(CompileError::DescendingPortRange);
        }
        Ok(Kind::Ports(merge_ports(values).into()))
    }

    fn compile_cidrs(&mut self, values: Vec<String>) -> Result<Kind, CompileError> {
        self.strings(&values)?;
        let mut ranges = IpRanges::default();
        for cidr in values {
            ranges.add_cidr(&cidr)?;
        }
        Ok(if ranges.is_empty() {
            Kind::Constant(false)
        } else {
            Kind::Ips(ranges.finish(), false)
        })
    }

    fn compile_ranges(&mut self, ranges: IpRanges, no_resolve: bool) -> Result<Kind, CompileError> {
        self.charge(
            ranges.v4.capacity() * 16 + ranges.v6.capacity() * 64,
            ranges.v4.len() + ranges.v6.len(),
        )?;
        Ok(if ranges.is_empty() {
            Kind::Constant(false)
        } else {
            Kind::Ips(ranges.finish(), no_resolve)
        })
    }

    fn compile_port_ranges(&mut self, values: Vec<String>) -> Result<Kind, CompileError> {
        self.strings(&values)?;
        let ranges = values
            .into_iter()
            .map(|text| {
                let (start, end) = text
                    .split_once(':')
                    .ok_or(CompileError::MissingPortRangeSeparator)?;
                let start = start
                    .parse::<u16>()
                    .map_err(|_| CompileError::InvalidPortStart)?;
                let end = end
                    .parse::<u16>()
                    .map_err(|_| CompileError::InvalidPortEnd)?;
                if start == 0 || start > end {
                    return Err(CompileError::InvalidPortRange);
                }
                Ok((start, end))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Kind::Ports(merge_ports(ranges).into()))
    }

    fn compile_all<E: Project, T: Effects<E>>(
        &mut self,
        values: Vec<E>,
        depth: usize,
        effects: &mut T,
    ) -> Result<Kind, T::Error> {
        if values.is_empty() {
            return Err(CompileError::EmptyAll.into());
        }
        let children = values
            .into_iter()
            .map(|value| self.visit_child(value.project(), depth + 1, effects))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Kind::All(children.into()))
    }

    fn compile_any<E: Project, T: Effects<E>>(
        &mut self,
        values: Vec<E>,
        depth: usize,
        effects: &mut T,
    ) -> Result<Kind, T::Error> {
        if values.is_empty() {
            return Err(CompileError::EmptyAny.into());
        }
        let children = group_literals(values)
            .into_iter()
            .map(|value| self.visit_child(value, depth + 1, effects))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Kind::Any(children.into()))
    }

    fn compile_keywords(&mut self, patterns: Vec<String>) -> Result<Kind, CompileError> {
        self.strings(&patterns)?;
        if patterns.is_empty() {
            return Ok(Kind::Constant(false));
        }
        if patterns.iter().any(String::is_empty) {
            return Err(CompileError::EmptyKeyword);
        }
        let pattern_bytes = patterns.iter().map(String::len).sum::<usize>();
        if pattern_bytes > 4 * 1024 * 1024 {
            return Err(CompileError::KeywordPatternLimit);
        }
        let before = self.bytes;
        self.charge(pattern_bytes.saturating_mul(256).saturating_add(4096), 0)?;
        let patterns: Vec<_> = patterns
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let matcher = aho_corasick::AhoCorasick::builder()
            .kind(Some(aho_corasick::AhoCorasickKind::ContiguousNFA))
            .build(&patterns)
            .map_err(CompileError::Keywords)?;
        self.bytes = before;
        self.charge(matcher.memory_usage(), 0)?;
        Ok(Kind::Keywords(matcher))
    }

    fn compile_regex(&mut self, patterns: Vec<String>) -> Result<Kind, CompileError> {
        self.strings(&patterns)?;
        if patterns.is_empty() {
            return Ok(Kind::Constant(false));
        }
        let pattern_bytes = patterns.iter().map(String::len).sum::<usize>();
        if pattern_bytes > 512 * 1024 {
            return Err(CompileError::RegexPatternLimit);
        }
        let before = self.bytes;
        // AST/HIR construction precedes the NFA size limit. ASCII
        // case-folded classes can cost hundreds of bytes per character.
        self.charge(pattern_bytes * 512 + 64 * 1024 * 1024, 0)?;
        let matcher = regex_automata::meta::Regex::builder()
            .configure(
                regex_automata::meta::Regex::config()
                    .which_captures(regex_automata::nfa::thompson::WhichCaptures::None)
                    .hybrid_cache_capacity(256 * 1024)
                    .nfa_size_limit(Some(MAX_REGEX_MATCHER_BYTES))
                    .dfa_size_limit(Some(MAX_REGEX_MATCHER_BYTES))
                    .onepass_size_limit(Some(MAX_REGEX_MATCHER_BYTES)),
            )
            .syntax(
                regex_automata::util::syntax::Config::new()
                    .unicode(false)
                    .utf8(false),
            )
            .build_many(&patterns)
            .map_err(|error| CompileError::Regex(Box::new(error)))?;
        self.bytes = before;
        if matcher.memory_usage() > MAX_REGEX_MATCHER_BYTES {
            return Err(CompileError::CompiledRegexLimit);
        }
        self.charge(matcher.memory_usage(), 0)?;
        Ok(Kind::Regex(matcher))
    }

    // Domain leaves share their parent's node charge.
    fn visit_child<E: Project, T: Effects<E>>(
        &mut self,
        form: Form<E>,
        depth: usize,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        let (names, kind) = match form {
            Form::Domain(names) => (names, DomainKind::Exact),
            Form::DomainSuffix(names) => (names, DomainKind::Suffix),
            Form::Subdomains(names) => (names, DomainKind::Subdomains),
            other => return self.visit(other, depth, effects),
        };
        if depth > MAX_DEPTH {
            return Err(CompileError::NestingLimit.into());
        }
        Ok(self.compile_names(names, kind)?)
    }

    fn compile_names(
        &mut self,
        names: Vec<String>,
        kind: DomainKind,
    ) -> Result<Arc<Predicate>, CompileError> {
        self.strings(&names)?;
        let kind = if names.is_empty() {
            Kind::Constant(false)
        } else {
            Kind::Domains(Names::new(names)?, kind)
        };
        Ok(Predicate::new(kind))
    }

    pub fn legacy<E: Project, T: Effects<E>>(
        &mut self,
        masks: impl IntoIterator<Item = E::Mask>,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        let mut buckets: BTreeMap<u16, LegacyBucket> = BTreeMap::new();
        for mask in masks {
            let LegacyMask { port, address } = mask.into();
            self.charge(128, 0).map_err(CompileError::from)?;
            if let Some(notice) = buckets.entry(port).or_default().add(address)? {
                effects.notice(notice);
            }
        }
        let mut cases = Vec::with_capacity(buckets.len());
        for (port, bucket) in buckets {
            cases.push((port, self.compile_legacy_bucket(bucket)?));
        }
        if cases.len() == 1 && cases[0].0 == 0 {
            return Ok(cases.pop().unwrap().1);
        }
        Ok(Predicate::new(Kind::ByPort(cases.into())))
    }

    fn compile_legacy_bucket(
        &mut self,
        bucket: LegacyBucket,
    ) -> Result<Arc<Predicate>, CompileError> {
        // Validate every entry even when another alternative is universal.
        let names = self.compile_names(bucket.names, DomainKind::Suffix)?;
        let has_ip = !bucket.ips.is_empty();
        self.charge(128, 0)?;
        let ips = Predicate::new(self.compile_ranges(bucket.ips, false)?);
        Ok(if bucket.any {
            // Sniff eligibility is observable before matching.
            let mut children = vec![Predicate::any_destination()];
            if names.dependencies.hostname {
                children.push(names);
            }
            if has_ip {
                children.push(ips);
            }
            Predicate::any(children)
        } else if has_ip {
            Predicate::new(Kind::Any(vec![names, ips].into()))
        } else {
            names
        })
    }
}

#[derive(Default)]
struct LegacyBucket {
    names: Vec<String>,
    ips: IpRanges,
    any: bool,
}

impl LegacyBucket {
    fn add(&mut self, address: LegacyAddress) -> Result<Option<LegacyIpNotice>, CompileError> {
        match address {
            LegacyAddress::Any => self.any = true,
            LegacyAddress::Name(name) => {
                if name.starts_with('.') || name.contains('*') {
                    return Err(CompileError::LegacyWildcard(name));
                }
                self.names.push(name);
            }
            LegacyAddress::Ip(ip, mask) => return Ok(self.ips.add_legacy(ip, mask)),
        }
        Ok(None)
    }
}

fn merge_ports(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    ranges.sort_unstable();
    let mut result: Vec<(u16, u16)> = Vec::new();
    for (a, b) in ranges {
        if let Some(last) = result.last_mut()
            && a <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(b);
        } else {
            result.push((a, b));
        }
    }
    result
}

fn group_literals<E: Project>(expressions: Vec<E>) -> Vec<Form<E>> {
    let mut result = Vec::new();
    let mut masks = Vec::new();
    let mut resolving_ranges = IpRanges::default();
    let mut no_resolve_ranges = IpRanges::default();
    let mut ports = Vec::new();
    let mut exact = Vec::new();
    let mut suffixes = Vec::new();
    let mut subdomains = Vec::new();
    let mut patterns = Vec::new();
    let mut keywords = Vec::new();
    let mut regexes = Vec::new();
    let mut cidrs = Vec::new();
    for expression in expressions {
        let (group, mut values) = match expression.project() {
            Form::Legacy(values) => {
                masks.extend(values.into_iter());
                continue;
            }
            Form::Domain(values) => (&mut exact, values),
            Form::DomainSuffix(values) => (&mut suffixes, values),
            Form::Subdomains(values) => (&mut subdomains, values),
            Form::DomainPattern(values) => (&mut patterns, values),
            Form::DomainKeyword(values) => (&mut keywords, values),
            Form::DomainRegex(values) => (&mut regexes, values),
            Form::IpCidr(values) => (&mut cidrs, values),
            Form::Ranges(ranges, true) => {
                no_resolve_ranges.append(ranges);
                continue;
            }
            Form::Ranges(ranges, false) => {
                resolving_ranges.append(ranges);
                continue;
            }
            Form::PortRanges(mut v) => {
                ports.append(&mut v);
                continue;
            }
            other => {
                result.push(other);
                continue;
            }
        };
        group.append(&mut values);
    }
    for (ranges, no_resolve) in [(resolving_ranges, false), (no_resolve_ranges, true)] {
        if !ranges.is_empty() {
            result.push(Form::Ranges(ranges, no_resolve));
        }
    }
    if !ports.is_empty() {
        result.push(Form::PortRanges(ports));
    }
    if !masks.is_empty() {
        result.push(Form::Legacy(LegacyMasks::Many(masks)));
    }
    let mut push_literals = |values: Vec<String>, expression: fn(Vec<String>) -> Form<E>| {
        if !values.is_empty() {
            result.push(expression(values));
        }
    };
    push_literals(exact, Form::Domain);
    push_literals(suffixes, Form::DomainSuffix);
    push_literals(subdomains, Form::Subdomains);
    push_literals(patterns, Form::DomainPattern);
    push_literals(keywords, Form::DomainKeyword);
    push_literals(regexes, Form::DomainRegex);
    push_literals(cidrs, Form::IpCidr);
    if result.is_empty() {
        result.push(Form::Never);
    }
    result
}
