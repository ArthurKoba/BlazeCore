use super::*;
use crate::Outcome;
use core::convert::Infallible;

struct Node(Form<Node>);

impl Project for Node {
    type Source = Infallible;
    type Mask = LegacyMask;

    fn project(self) -> Form<Self> {
        self.0
    }
}

struct NoEffects;

impl Effects<Node> for NoEffects {
    type Error = CompileError;

    fn source(
        &mut self,
        source: Infallible,
        _: &mut CompileBudget,
    ) -> Result<Arc<Predicate>, Self::Error> {
        match source {}
    }

    fn group(
        &mut self,
        _: String,
        _: usize,
        _: &mut CompileBudget,
    ) -> Result<Arc<Predicate>, Self::Error> {
        panic!("unexpected source group")
    }

    fn notice(&mut self, _: LegacyIpNotice) {}
}

#[test]
fn matcher_builders_preserve_empty_predicates_and_budget_charges() {
    for expression in [
        Form::DomainKeyword(Vec::new()),
        Form::DomainRegex(Vec::new()),
    ] {
        let mut compiler = CompileBudget::default();
        let predicate = compiler.compile(Node(expression), &mut NoEffects).unwrap();
        assert_eq!(predicate.evaluate(None, None, 443), Outcome::Miss);
        assert!(!predicate.dependencies.hostname);
        assert_eq!((compiler.bytes, compiler.charged_entries()), (128, 0));
    }
    for regex in [false, true] {
        let pattern = String::from("example");
        let string_bytes = pattern.capacity() * 4 + 96;
        let expression = if regex {
            Form::DomainRegex(vec![pattern])
        } else {
            Form::DomainKeyword(vec![pattern])
        };
        let mut compiler = CompileBudget::default();
        let predicate = compiler.compile(Node(expression), &mut NoEffects).unwrap();
        let retained = match &predicate.kind {
            Kind::Keywords(matcher) => matcher.memory_usage(),
            Kind::Regex(matcher) => matcher.memory_usage(),
            other => panic!("unexpected matcher: {other:?}"),
        };
        assert_eq!(compiler.bytes, 128 + string_bytes + retained);
        assert_eq!(compiler.charged_entries(), 1);
    }
}

#[test]
fn literal_groups_preserve_kinds_order_and_resolution_permissions() {
    let mut resolving = IpRanges::default();
    resolving.add_cidr("192.0.2.0/24").unwrap();
    let mut no_resolve = IpRanges::default();
    no_resolve.add_cidr("198.51.100.0/24").unwrap();
    let forms = vec![
        Form::Domain(vec!["first.example".into()]),
        Form::DomainSuffix(vec!["suffix.example".into()]),
        Form::Subdomains(vec!["strict.example".into()]),
        Form::DomainPattern(vec!["*.pattern.example".into()]),
        Form::DomainKeyword(vec!["keyword".into()]),
        Form::DomainRegex(vec!["^regex$".into()]),
        Form::IpCidr(vec!["203.0.113.0/24".into()]),
        Form::Ranges(no_resolve, true),
        Form::Ranges(resolving, false),
        Form::PortRanges(vec![(80, 80)]),
        Form::Never,
        Form::Domain(vec!["second.example".into()]),
        Form::PortRanges(vec![(443, 443)]),
        Form::Domain(Vec::new()),
    ];
    let grouped = group_literals(forms.into_iter().map(Node).collect());
    let [
        Form::Never,
        Form::Ranges(resolving, false),
        Form::Ranges(no_resolve, true),
        Form::PortRanges(ports),
        Form::Domain(exact),
        Form::DomainSuffix(suffixes),
        Form::Subdomains(subdomains),
        Form::DomainPattern(patterns),
        Form::DomainKeyword(keywords),
        Form::DomainRegex(regexes),
        Form::IpCidr(cidrs),
    ] = grouped.as_slice()
    else {
        panic!("unexpected literal groups");
    };
    assert!(resolving.contains("192.0.2.1".parse().unwrap()));
    assert!(!resolving.contains("198.51.100.1".parse().unwrap()));
    assert!(no_resolve.contains("198.51.100.1".parse().unwrap()));
    assert!(!no_resolve.contains("192.0.2.1".parse().unwrap()));
    assert_eq!(ports, &[(80, 80), (443, 443)]);
    assert_eq!(exact, &["first.example", "second.example"]);
    assert_eq!(suffixes, &["suffix.example"]);
    assert_eq!(subdomains, &["strict.example"]);
    assert_eq!(patterns, &["*.pattern.example"]);
    assert_eq!(keywords, &["keyword"]);
    assert_eq!(regexes, &["^regex$"]);
    assert_eq!(cidrs, &["203.0.113.0/24"]);
    assert!(matches!(
        group_literals(vec![Node(Form::Domain(Vec::new()))]).as_slice(),
        [Form::Never]
    ));
}

#[test]
fn merged_regexes_have_no_quadratic_capture_cache() {
    let patterns = (0..4096)
        .map(|i| format!(r"^([^.]+)\.host{i}\.example$"))
        .collect();
    let predicate = CompileBudget::default()
        .compile(Node(Form::DomainRegex(patterns)), &mut NoEffects)
        .unwrap();
    let Kind::Regex(matcher) = &predicate.kind else {
        panic!("expected regex")
    };
    // Check this before creating a cache: default capture slots would make
    // the PikeVM allocation quadratic in the number of patterns.
    assert_eq!(matcher.group_info().slot_len(), 0);
    let cache = matcher.create_cache();
    assert!(cache.memory_usage() < 16 * 1024 * 1024);
    assert!(matcher.is_match("a-long-label-that-exceeds-the-backtracker-limit.host4095.example"));
}

#[test]
fn legacy_literals_share_a_port_index_and_preserve_nonlegacy_literals() {
    let mask = |port| LegacyMask {
        port,
        address: LegacyAddress::Any,
    };
    let forms = vec![
        Node(Form::Legacy(LegacyMasks::One(mask(80)))),
        Node(Form::Legacy(LegacyMasks::One(mask(443)))),
        Node(Form::Domain(vec!["a.example".into()])),
    ];
    let grouped = group_literals(forms);
    assert!(
        matches!(&grouped[..], [Form::Legacy(LegacyMasks::Many(masks)), Form::Domain(_)] if masks.len() == 2)
    );
}
