use super::*;
use blazecore_domain::source_plan::{Leaf, SourceLeaf};
#[derive(Debug, PartialEq, Eq)]
enum Event {
    Prepare(usize),
    Finish(usize),
    Fork(usize),
    Ready(usize),
    Position(usize, usize),
}
#[derive(Default)]
struct Compiler {
    events: Vec<Event>,
    fail_prepare: Option<usize>,
    fail_finish: Option<usize>,
}
impl LeafCompiler for Compiler {
    type Prepared = usize;
    type Binding = usize;
    type Error = &'static str;
    fn prepare(&mut self, id: SourceLeafId) -> Result<usize, Self::Error> {
        self.events.push(Event::Prepare(id.0));
        if self.fail_prepare == Some(id.0) {
            return Err("parent invalid");
        }
        Ok(id.0)
    }
    fn finish(&mut self, id: usize, _: Option<Chain<usize>>) -> Result<usize, Self::Error> {
        self.events.push(Event::Finish(id));
        if self.fail_finish == Some(id) {
            return Err("settings invalid");
        }
        Ok(id)
    }
    fn fork(&mut self, id: SourceLeafId) -> Result<SourceLeafId, Self::Error> {
        self.events.push(Event::Fork(id.0));
        Ok(id)
    }
    fn ready(&mut self, value: usize) -> SourceLeafId {
        self.events.push(Event::Ready(value));
        SourceLeafId(value + 1000)
    }
    fn position(&mut self, id: SourceLeafId, offset: usize) -> Result<(), Self::Error> {
        self.events.push(Event::Position(id.0, offset));
        Ok(())
    }
    fn prepend_origin(&mut self, _: SourceLeafId, _: &str, _: &str) {}
}
fn program(stages: Vec<Stage>) -> Program {
    Program {
        stages,
        is_list: false,
    }
}
fn source(id: usize, carrier: Option<Program>) -> Selection {
    Selection::Leaf(SourceLeaf {
        id: SourceLeafId(id),
        carrier,
    })
}
fn reference(name: &str) -> Selection {
    Selection::Reference(GroupKey(name.into()))
}
fn expanded_parent() -> ExpandedPlan<SourceLeafId> {
    let carrier = Chain {
        stages: vec![Node::Leaf(Leaf::new(SourceLeafId(1), None))],
        is_list: true,
    };
    ExpandedPlan::validate(Chain {
        stages: vec![Node::Leaf(Leaf::new(SourceLeafId(0), Some(carrier)))],
        is_list: false,
    })
    .unwrap()
}
#[test]
fn lower_parent_checks_then_carrier_then_parent_finish() {
    let mut compiler = Compiler::default();
    let output = lower(expanded_parent(), &mut compiler).unwrap();
    assert_eq!(
        compiler.events,
        [
            Event::Prepare(0),
            Event::Prepare(1),
            Event::Finish(1),
            Event::Finish(0)
        ]
    );
    assert!(!output.is_list);
    assert_eq!(output.stages[0].measure(0), Ok((2, 1)));
}
#[test]
fn invalid_parent_precedes_invalid_carrier_settings() {
    let mut compiler = Compiler {
        fail_prepare: Some(0),
        fail_finish: Some(1),
        ..Default::default()
    };
    assert_eq!(
        lower(expanded_parent(), &mut compiler).unwrap_err(),
        "parent invalid"
    );
    assert_eq!(compiler.events, [Event::Prepare(0)]);
}
#[test]
fn invalid_carrier_settings_stop_parent_finish() {
    let mut compiler = Compiler {
        fail_finish: Some(1),
        ..Default::default()
    };
    assert_eq!(
        lower(expanded_parent(), &mut compiler).unwrap_err(),
        "settings invalid"
    );
    assert_eq!(
        compiler.events,
        [Event::Prepare(0), Event::Prepare(1), Event::Finish(1)]
    );
}
#[test]
fn all_stage_carriers_expand_before_inline_settings() {
    let mut compiler = Compiler {
        fail_prepare: Some(0),
        ..Default::default()
    };
    let carrier = program(vec![Stage::Single(reference("missing"))]);
    let input = program(vec![Stage::Pool(vec![
        source(0, None),
        source(1, Some(carrier)),
    ])]);
    let error = expand(
        input,
        &HashMap::new(),
        &mut NodeBudget::default(),
        &mut compiler,
        true,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        CompileError::Plan(PlanError::UnknownGroup(_))
    ));
    assert!(compiler.events.is_empty());
}
#[test]
fn inline_settings_precede_unknown_reference_lookup() {
    let mut compiler = Compiler {
        fail_prepare: Some(0),
        ..Default::default()
    };
    let input = program(vec![Stage::Pool(vec![
        source(0, None),
        reference("missing"),
    ])]);
    let error = expand(
        input,
        &HashMap::new(),
        &mut NodeBudget::default(),
        &mut compiler,
        true,
    )
    .unwrap_err();
    assert!(matches!(error, CompileError::Leaf("parent invalid")));
    assert_eq!(compiler.events, [Event::Prepare(0)]);
}
#[test]
fn reference_is_charged_before_any_binding_clone() {
    let mut compiler = Compiler::default();
    let groups = HashMap::from([(
        GroupKey("a".into()),
        Node::Leaf(Leaf::new(SourceLeafId(0), None)),
    )]);
    let mut budget = NodeBudget::default();
    budget.charge(MAX_NODES).unwrap();
    let input = program(vec![Stage::Single(reference("a"))]);
    let error = expand(input, &groups, &mut budget, &mut compiler, false).unwrap_err();
    assert!(matches!(error, CompileError::Plan(PlanError::NodeLimit)));
    assert!(compiler.events.is_empty());
    assert_eq!(budget.cloned_nodes(), 0);
}

#[test]
fn named_group_budget_is_shared_before_forking_across_the_catalog() {
    let group = |name: &str, kind, value| {
        let key = GroupKey(name.into());
        (
            key.clone(),
            Group {
                key,
                kind,
                labels: vec!["member".into()],
                members: vec![program(vec![Stage::Single(value)])],
                annotate_origin: false,
            },
        )
    };
    let groups = HashMap::from([
        group("a", ChoiceKind::RoundRobin, source(0, None)),
        group("b", ChoiceKind::Manual, reference("a")),
        group("c", ChoiceKind::RoundRobin, reference("b")),
    ]);
    let mut compiler = Compiler::default();
    let error = expand_groups_with_limit(groups.clone(), &mut compiler, 4).unwrap_err();
    assert!(matches!(
        error,
        CompileError::Plan(PlanError::NamedGroupNodeLimit)
    ));
    assert_eq!(
        compiler
            .events
            .iter()
            .filter(|event| matches!(event, Event::Fork(_)))
            .count(),
        1,
    );
    let plans = expand_groups_with_limit(groups, &mut Compiler::default(), 5).unwrap();
    assert_eq!(plans.plans().len(), 3);
}
#[test]
fn all_named_expansion_precedes_leaf_lowering() {
    let key = |name: &str| GroupKey(name.into());
    let group = |name: &str, member| Group {
        key: key(name),
        kind: ChoiceKind::RoundRobin,
        labels: vec!["member".into()],
        members: vec![member],
        annotate_origin: true,
    };
    let groups = HashMap::from([
        (
            key("a"),
            group("a", program(vec![Stage::Single(source(0, None))])),
        ),
        (key("b"), group("b", program(vec![]))),
    ]);
    let mut compiler = Compiler::default();
    assert!(expand_groups(groups, &mut compiler).is_err());
    assert!(
        !compiler
            .events
            .iter()
            .any(|event| matches!(event, Event::Prepare(_) | Event::Finish(_)))
    );
}
#[test]
fn one_and_list_shapes_survive_expansion_and_lowering() {
    let mut compiler = Compiler::default();
    let input = Program {
        stages: vec![Stage::Single(source(0, None))],
        is_list: true,
    };
    let expanded = expand(
        input,
        &HashMap::new(),
        &mut NodeBudget::default(),
        &mut compiler,
        false,
    )
    .unwrap();
    assert!(expanded.chain().is_list);
    let output = lower(expanded, &mut compiler).unwrap();
    assert!(output.is_list);
}
