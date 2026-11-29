use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use blazecore_domain::routing::Outcome;

use super::*;

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Normalize(String),
    Restore(IpAddr),
    Outbound(IpAddr),
    ReadCache,
    WriteCache(RuleKey),
    Evaluate(Option<String>, Option<IpAddr>),
    Resolve(Endpoint),
}

type Error = &'static str;
const FAKE: &str = "198.18.0.1";
const REAL: &str = "192.0.2.1";

#[derive(Default)]
struct Effects {
    events: Mutex<Vec<Event>>,
    intercepts: bool,
    restore: bool,
    needs_ip: bool,
    cached: Option<RuleKey>,
    replacement: Option<Endpoint>,
    answer: Option<IpAddr>,
}

impl Effects {
    fn record(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }

    fn take_events(&self) -> Vec<Event> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }
}

impl TargetEffects for Effects {
    type Error = Error;

    fn normalize<'a>(&self, hostname: &'a str) -> Result<impl AsRef<str> + Send + 'a, Error> {
        self.record(Event::Normalize(hostname.into()));
        if hostname.contains(' ') {
            return Err("invalid hostname");
        }
        Ok(hostname)
    }

    fn check_outbound(&self, address: IpAddr) -> Result<(), Error> {
        self.record(Event::Outbound(address));
        Ok(())
    }

    fn is_synthetic(&self, address: IpAddr) -> bool {
        address == FAKE.parse::<IpAddr>().unwrap()
    }

    fn destination_error(&self, error: DestinationError) -> Error {
        match error {
            DestinationError::SyntheticOutbound => "synthetic outbound",
            DestinationError::SniffedHostnameRequiresIpOrigin => "invalid hint origin",
        }
    }
}

impl PrepareEffects for Effects {
    fn intercepts_dns(&self) -> bool {
        self.intercepts
    }

    fn restore_fake(&self, address: IpAddr) -> Result<Option<String>, Error> {
        self.record(Event::Restore(address));
        Ok((self.restore && self.is_synthetic(address)).then(|| "restored.example".into()))
    }
}

impl RouteEffects<Endpoint, ()> for Effects {
    fn rule_count(&self) -> usize {
        1
    }

    fn evaluate_rule(&self, index: usize, facts: MatchFacts<'_, ()>) -> RuleEvaluation {
        assert_eq!(index, 0);
        self.record(Event::Evaluate(facts.hostname.map(str::to_owned), facts.ip));
        RuleEvaluation {
            outcome: if self.needs_ip && facts.ip.is_none() {
                Outcome::Unknown { may_resolve: true }
            } else {
                Outcome::Match
            },
            no_resolve: false,
        }
    }

    async fn resolve_target(&self, target: &Endpoint) -> Result<SocketAddr, Error> {
        self.record(Event::Resolve(target.clone()));
        Ok(SocketAddr::new(
            self.answer.unwrap_or_else(|| REAL.parse().unwrap()),
            target.port(),
        ))
    }

    fn cached_rule(&self, _: &Endpoint) -> Option<RuleKey> {
        self.record(Event::ReadCache);
        self.cached
    }

    fn remember_rule(&self, _: &Endpoint, key: RuleKey) {
        self.record(Event::WriteCache(key));
    }

    fn action(&self, index: usize) -> RuleAction<'_> {
        assert_eq!(index, 0);
        RuleAction::Forward {
            override_target: self.replacement.as_ref(),
        }
    }
}

fn hostname(name: &str, port: u16) -> Endpoint {
    Endpoint::new(Address::Hostname(name.into()), port)
}

fn forwarded(effects: &Effects, endpoint: ResolvedEndpoint) -> PreparedDestination<Endpoint> {
    let IngressTarget::Forward(prepared) = prepare(effects, endpoint).unwrap() else {
        panic!("expected a forwarding target");
    };
    prepared
}

fn poll_route(
    effects: &Effects,
    cache: CachePolicy,
    target: PreparedDestination<Endpoint>,
    hint: Option<&str>,
) -> Result<RoutedDestination<Endpoint>, Error> {
    let mut future = std::pin::pin!(route(effects, cache, target, hint, ()));
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("synchronous effects suspended"),
    }
}

#[test]
fn local_dns_keeps_numeric_wire_hostname_without_restoring_or_validating_ip() {
    let effects = Effects {
        intercepts: true,
        restore: true,
        ..Default::default()
    };
    let wire = hostname(FAKE, 53);
    let result = prepare(&effects, ResolvedEndpoint::new(wire.clone())).unwrap();
    assert!(
        matches!(result, IngressTarget::LocalDns { wire_destination } if wire_destination == wire)
    );
    assert!(effects.take_events().is_empty());

    let error = prepare(
        &effects,
        ResolvedEndpoint::new(hostname("invalid name", 53)),
    )
    .unwrap_err();
    assert_eq!(error, "invalid hostname");
    assert_eq!(
        effects.take_events(),
        [Event::Normalize("invalid name".into())]
    );
}

#[test]
fn valid_hint_bypasses_cache_and_resolution_uses_the_restored_target_once() {
    let effects = Effects {
        restore: true,
        needs_ip: true,
        ..Default::default()
    };
    let wire = hostname(FAKE, 8443);
    let target = forwarded(&effects, ResolvedEndpoint::new(wire.clone()));
    assert_eq!(target.origin(), DestinationOrigin::FakeDns);
    assert!(target.should_sniff(true, true));
    assert!(!target.should_sniff(true, false));
    assert_eq!(
        effects.take_events(),
        [Event::Restore(FAKE.parse().unwrap())]
    );

    let cache = CachePolicy::new(1, 10, true, false, false);
    let result = poll_route(&effects, cache, target, Some("hint.example")).unwrap();
    assert_eq!(result.wire_destination, wire);
    let RoutingDecision::Forward {
        rule_index: 0,
        target,
    } = result.decision
    else {
        panic!("the first rule should forward");
    };
    let restored = hostname("restored.example", 8443);
    let real = REAL.parse::<IpAddr>().unwrap();
    assert_eq!(target.endpoint(), &restored);
    assert_eq!(target.resolved_addr(), Some(SocketAddr::new(real, 8443)));
    assert_eq!(
        effects.take_events(),
        [
            Event::Normalize("hint.example".into()),
            Event::Evaluate(Some("hint.example".into()), None),
            Event::Resolve(restored),
            Event::Evaluate(Some("hint.example".into()), Some(real)),
            Event::Outbound(real),
        ],
    );
}

#[test]
fn cache_hit_reuses_rule_index_and_keeps_current_pin_until_override() {
    for replacement in [None, Some(hostname("override.example", 0))] {
        let effects = Effects {
            cached: Some(RuleKey::Match(0)),
            replacement,
            ..Default::default()
        };
        let wire = hostname("supplied.example", 443);
        let pin = SocketAddr::new(REAL.parse().unwrap(), 443);
        let target = forwarded(&effects, ResolvedEndpoint::with_resolved(wire.clone(), pin));
        assert!(!target.should_sniff(true, true));
        effects.take_events();

        let result = poll_route(
            &effects,
            CachePolicy::new(17, 10, false, false, false),
            target,
            None,
        )
        .unwrap();
        assert_eq!(result.wire_destination, wire);
        let RoutingDecision::Forward {
            rule_index: 0,
            target,
        } = result.decision
        else {
            panic!("cached rule should forward");
        };
        if effects.replacement.is_some() {
            assert_eq!(target.endpoint(), &hostname("override.example", 443));
            assert_eq!(target.resolved_addr(), None);
            assert_eq!(effects.take_events(), [Event::ReadCache]);
        } else {
            assert_eq!(target.endpoint(), &wire);
            assert_eq!(target.resolved_addr(), Some(pin));
            assert_eq!(
                effects.take_events(),
                [Event::ReadCache, Event::Outbound(pin.ip())]
            );
        }
    }
}

#[test]
fn synthetic_ip_answers_fail_preparation_or_outbound_validation() {
    let fake = FAKE.parse::<IpAddr>().unwrap();
    let effects = Effects {
        answer: Some(fake),
        needs_ip: true,
        ..Default::default()
    };
    let wire = hostname("supplied.example", 443);
    let pinned = ResolvedEndpoint::with_resolved(wire.clone(), SocketAddr::new(fake, 443));
    assert_eq!(prepare(&effects, pinned).unwrap_err(), "synthetic outbound");
    let target = forwarded(&effects, ResolvedEndpoint::new(wire));
    effects.take_events();

    let cache = CachePolicy::new(17, 10, false, false, true);
    assert_eq!(
        poll_route(&effects, cache, target, None).unwrap_err(),
        "synthetic outbound"
    );
    assert_eq!(
        effects.take_events(),
        [
            Event::Normalize("supplied.example".into()),
            Event::Evaluate(Some("supplied.example".into()), None),
            Event::Resolve(hostname("supplied.example", 443)),
            Event::Evaluate(Some("supplied.example".into()), Some(fake)),
            Event::Outbound(fake),
        ],
    );
}

#[test]
fn cache_enablement_obeys_rule_threshold_force_capacity_and_traffic() {
    let endpoint = Endpoint::from_ip_addr(REAL.parse().unwrap(), 443);
    for (rules, capacity, force, traffic, enabled) in [
        (16, 10, false, false, false),
        (17, 10, false, false, true),
        (1, 10, true, false, true),
        (17, 0, true, false, false),
        (17, 10, true, true, false),
    ] {
        let policy = CachePolicy::new(rules, capacity, force, traffic, false);
        assert_eq!(policy.capacity().is_some(), enabled);
        assert_eq!(policy.use_for(&endpoint, false), enabled);
    }
}
