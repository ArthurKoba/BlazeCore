use super::*;
use blazecore_domain::graph::{ChoiceKind, Layout, LeafRestrictions};

fn leaf(key: usize) -> Node {
    Node::leaf(
        LeafKey(key),
        LeafRestrictions {
            direct: false,
            initial_only: false,
        },
    )
}
fn choice(key: usize, name: &str, kind: ChoiceKind, members: Vec<Node>) -> Node {
    Node::Choice(Choice {
        key: ChoiceKey(key),
        name: name.into(),
        kind,
        labels: (0..members.len()).map(|i| i.to_string()).collect(),
        members,
        static_eligible: None,
    })
}
#[derive(Default)]
struct Effects {
    counters: Vec<(ChoiceKey, bool)>,
    automatic: Vec<bool>,
}
impl ChoiceEffects for Effects {
    fn next(&mut self, key: ChoiceKey, udp: bool) -> u32 {
        let count = self
            .counters
            .iter()
            .filter(|value| **value == (key, udp))
            .count();
        self.counters.push((key, udp));
        count as u32
    }
    fn automatic(&mut self, _: &Choice, eligible: &[usize], udp: bool) -> Option<usize> {
        self.automatic.push(udp);
        eligible.last().copied()
    }
}
#[derive(Default)]
struct Sink {
    keys: Vec<LeafKey>,
    names: Vec<String>,
}
impl LeafSink for Sink {
    fn checkpoint(&self) -> usize {
        self.keys.len()
    }
    fn push(&mut self, key: LeafKey, _: LeafCapabilities) {
        self.keys.push(key);
    }
    fn report_choice(&mut self, _: usize, name: &str) {
        self.names.push(name.to_owned());
    }
}
#[test]
fn unsupported_udp_preflight_does_not_advance_earlier_rr() {
    let root = Node::sequence(vec![
        choice(0, "", ChoiceKind::RoundRobin, vec![leaf(0), leaf(1)]),
        leaf(2),
    ]);
    let graph = Layout::new(root)
        .unwrap()
        .finalize(&[true, true, false])
        .unwrap();
    let mut effects = Effects::default();
    let mut sink = Sink::default();
    assert_eq!(
        select(&graph, &Choices::new(), &mut effects, &mut sink, true),
        Err(SelectionUnavailable)
    );
    assert!(effects.counters.is_empty());
    assert!(sink.keys.is_empty());
}
#[test]
fn rr_counters_distinguish_occurrences_and_flow_network() {
    let graph = Layout::new(Node::sequence(vec![
        choice(0, "", ChoiceKind::RoundRobin, vec![leaf(0), leaf(1)]),
        choice(1, "", ChoiceKind::RoundRobin, vec![leaf(2), leaf(3)]),
    ]))
    .unwrap()
    .finalize(&[true; 4])
    .unwrap();
    let mut effects = Effects::default();
    for udp in [false, true, false] {
        let mut sink = Sink::default();
        select(&graph, &Choices::new(), &mut effects, &mut sink, udp).unwrap();
        let expected = if effects.counters.len() > 4 {
            [LeafKey(1), LeafKey(3)]
        } else {
            [LeafKey(0), LeafKey(2)]
        };
        assert_eq!(sink.keys, expected);
    }
}
#[test]
fn manual_selection_pins_an_entire_unequal_alternative() {
    let graph = Layout::new(choice(
        0,
        "route",
        ChoiceKind::Manual,
        vec![leaf(0), Node::sequence(vec![leaf(1), leaf(2)])],
    ))
    .unwrap()
    .finalize(&[false, false, true])
    .unwrap();
    let mut effects = Effects::default();
    let mut choices = Choices::from([("route".into(), "1".into())]);
    let mut sink = Sink::default();
    select(&graph, &choices, &mut effects, &mut sink, true).unwrap();
    assert_eq!(sink.keys, [LeafKey(1), LeafKey(2)]);
    choices.insert("route".into(), "0".into());
    assert_eq!(sink.keys, [LeafKey(1), LeafKey(2)]);
    assert_eq!(
        select(&graph, &choices, &mut effects, &mut Sink::default(), true),
        Err(SelectionUnavailable)
    );
}
#[test]
fn automatic_health_uses_flow_network_even_on_nonterminal_branch() {
    let root = Node::sequence(vec![
        choice(0, "auto", ChoiceKind::Automatic, vec![leaf(0), leaf(1)]),
        leaf(2),
    ]);
    let graph = Layout::new(root)
        .unwrap()
        .finalize(&[false, false, true])
        .unwrap();
    let mut effects = Effects::default();
    let mut sink = Sink::default();
    select(&graph, &Choices::new(), &mut effects, &mut sink, true).unwrap();
    assert_eq!(sink.keys, [LeafKey(1), LeafKey(2)]);
    assert_eq!(effects.automatic, [true]);
    assert!(effects.counters.is_empty());
}
