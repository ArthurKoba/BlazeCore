use super::*;
use std::task::{Context, Poll, Waker};

#[derive(Clone, Copy)]
struct Rule {
    before: Outcome,
    after: Outcome,
    no_resolve: bool,
}
impl Rule {
    fn known(outcome: Outcome) -> Self {
        Self {
            before: outcome,
            after: outcome,
            no_resolve: false,
        }
    }
    fn unknown(no_resolve: bool, may_resolve: bool, after: Outcome) -> Self {
        Self {
            before: Outcome::Unknown { may_resolve },
            after,
            no_resolve,
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
enum Event {
    Evaluate(usize, bool),
    Resolve,
}
struct FakeContext {
    rules: Vec<Rule>,
    resolved: bool,
    fail: bool,
    events: Vec<Event>,
}
impl FakeContext {
    fn new(rules: Vec<Rule>) -> Self {
        Self {
            rules,
            resolved: false,
            fail: false,
            events: Vec::new(),
        }
    }
}
impl RouteContext for FakeContext {
    type Error = &'static str;
    fn rule_count(&self) -> usize {
        self.rules.len()
    }
    fn evaluate_rule(&mut self, index: usize) -> RuleEvaluation {
        self.events.push(Event::Evaluate(index, self.resolved));
        let rule = self.rules[index];
        RuleEvaluation {
            outcome: if self.resolved {
                rule.after
            } else {
                rule.before
            },
            no_resolve: rule.no_resolve,
        }
    }
    async fn resolve_target(&mut self) -> Result<(), Self::Error> {
        self.events.push(Event::Resolve);
        if self.fail {
            return Err("dns error");
        }
        self.resolved = true;
        Ok(())
    }
}
fn run(context: &mut FakeContext) -> Result<Option<usize>, &'static str> {
    let mut future = std::pin::pin!(match_rule(context));
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("fake resolution unexpectedly suspended"),
    }
}
#[test]
fn first_match_stops_without_evaluating_later_rules() {
    let mut context = FakeContext::new(vec![
        Rule::known(Outcome::Miss),
        Rule::known(Outcome::Match),
        Rule::known(Outcome::Match),
    ]);
    assert_eq!(run(&mut context), Ok(Some(1)));
    assert_eq!(
        context.events,
        [Event::Evaluate(0, false), Event::Evaluate(1, false)]
    );
}
#[test]
fn unresolved_rules_fall_through_until_a_later_rule_permits_resolution() {
    let mut context = FakeContext::new(vec![
        Rule::unknown(true, true, Outcome::Match),
        Rule::unknown(false, false, Outcome::Match),
        Rule::unknown(false, true, Outcome::Miss),
        Rule::unknown(false, true, Outcome::Match),
    ]);
    assert_eq!(run(&mut context), Ok(Some(3)));
    assert_eq!(
        context.events,
        [
            Event::Evaluate(0, false),
            Event::Evaluate(1, false),
            Event::Evaluate(2, false),
            Event::Resolve,
            Event::Evaluate(2, true),
            Event::Evaluate(3, true),
        ]
    );
}
#[test]
fn resolved_match_rechecks_the_same_rule_once() {
    let mut context = FakeContext::new(vec![
        Rule::unknown(false, true, Outcome::Match),
        Rule::known(Outcome::Match),
    ]);
    assert_eq!(run(&mut context), Ok(Some(0)));
    assert_eq!(
        context.events,
        [
            Event::Evaluate(0, false),
            Event::Resolve,
            Event::Evaluate(0, true)
        ]
    );
}
#[test]
fn no_matching_rule_returns_none_without_resolution() {
    let mut context = FakeContext::new(vec![
        Rule::known(Outcome::Miss),
        Rule::unknown(false, false, Outcome::Miss),
    ]);
    assert_eq!(run(&mut context), Ok(None));
    assert_eq!(
        context.events,
        [Event::Evaluate(0, false), Event::Evaluate(1, false)]
    );
    assert_eq!(run(&mut FakeContext::new(vec![])), Ok(None));
}
#[test]
fn resolution_error_stops_before_reevaluation_and_preserves_error() {
    let mut context = FakeContext::new(vec![
        Rule::unknown(false, true, Outcome::Match),
        Rule::known(Outcome::Match),
    ]);
    context.fail = true;
    assert_eq!(run(&mut context), Err("dns error"));
    assert_eq!(context.events, [Event::Evaluate(0, false), Event::Resolve]);
}
