use super::*;
fn leaf(value: usize) -> Node<usize> {
    Node::Leaf(Leaf::new(value, None))
}
fn chain(stages: Vec<Node<usize>>) -> Chain<usize> {
    Chain {
        stages,
        is_list: false,
    }
}
fn choice(members: Vec<Chain<usize>>) -> Node<usize> {
    Node::Choice(Box::new(Choice {
        name: String::new(),
        kind: ChoiceKind::RoundRobin,
        labels: (0..members.len()).map(|i| i.to_string()).collect(),
        members,
    }))
}
fn nested_carrier(depth: usize) -> Node<usize> {
    let mut node = leaf(0);
    for _ in 0..depth {
        node = Node::Leaf(Leaf::new(0, Some(chain(vec![node]))));
    }
    node
}
#[test]
fn cached_ready_carrier_keeps_relative_depth() {
    let node = nested_carrier(64);
    assert_eq!(node.measure(0), Ok((65, 1)));
    let ready = Node::Leaf(Leaf::ready(1, node.metrics()));
    assert_eq!(ready.measure(0), Ok((65, 1)));
    assert_eq!(
        choice(vec![chain(vec![ready])]).measure(0),
        Err(PlanError::DepthLimit)
    );
    assert_eq!(nested_carrier(65).measure(0), Err(PlanError::DepthLimit));
}
#[test]
fn cached_ready_carrier_keeps_node_charge() {
    let wide = choice((0..MAX_NODES).map(|i| chain(vec![leaf(i)])).collect());
    let metrics = wide.metrics();
    assert_eq!(metrics.nodes(), MAX_NODES + 1);
    assert_eq!(
        Node::Leaf(Leaf::ready(0, metrics)).measure(0),
        Err(PlanError::NodeLimit)
    );
}
#[test]
fn carrier_hops_do_not_extend_the_main_logical_leaf() {
    let carrier = chain((0..MAX_HOPS).map(leaf).collect());
    let parent = chain(vec![Node::Leaf(Leaf::new(0, Some(carrier)))]);
    assert_eq!(parent.measure(0), Ok((MAX_HOPS + 1, 1)));
}
#[test]
fn longest_branch_sets_the_following_physical_offset() {
    let plan = chain(vec![
        choice(vec![
            chain(vec![leaf(1)]),
            chain(vec![leaf(2), leaf(3), leaf(4)]),
        ]),
        leaf(5),
    ]);
    let mut offsets = Vec::new();
    plan.visit_positions(0, &mut |value, offset| {
        offsets.push((*value, offset));
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(offsets, [(1, 0), (2, 0), (3, 1), (4, 2), (5, 3)]);
    assert_eq!(plan.measure(0), Ok((6, 4)));
}
#[test]
fn validation_rejects_empty_and_unlabeled_shapes() {
    assert!(matches!(
        ExpandedPlan::validate(chain(vec![])),
        Err(PlanError::EmptyChain)
    ));
    let mut node = choice(vec![chain(vec![leaf(0)])]);
    let Node::Choice(choice) = &mut node else {
        unreachable!()
    };
    choice.labels.clear();
    assert_eq!(node.measure(0), Err(PlanError::InvalidChoice));
}
#[test]
fn topological_order_only_promises_dependencies_first() {
    let key = |name: &str| GroupKey(name.into());
    let refs = HashMap::from([
        (key("a"), vec![key("b"), key("b")]),
        (key("b"), vec![]),
        (key("c"), vec![]),
    ]);
    let order = topological_order(&refs).unwrap();
    let index = |name| order.iter().position(|item| item == &key(name)).unwrap();
    assert!(index("b") < index("a"));
    assert_eq!(order.len(), 3);
}
#[test]
fn unknown_dependencies_and_cycles_are_typed() {
    let key = |name: &str| GroupKey(name.into());
    let refs = HashMap::from([(key("a"), vec![key("b")])]);
    assert_eq!(
        topological_order(&refs),
        Err(PlanError::UnknownDependency {
            group: key("a"),
            dependency: key("b")
        })
    );
    let refs = HashMap::from([(key("a"), vec![key("b")]), (key("b"), vec![key("a")])]);
    let Err(PlanError::Cycle(members)) = topological_order(&refs) else {
        panic!("cycle accepted")
    };
    assert_eq!(members.len(), 2);
}

#[test]
fn direct_aggregation_requires_single_stage_in_every_branch() {
    let fact = |leaf: &Leaf<usize>| leaf.value == 0;
    assert!(direct_only(chain(vec![leaf(0)]).stages.iter(), &fact));
    assert!(!direct_only(
        chain(vec![leaf(0), leaf(0)]).stages.iter(),
        &fact
    ));
    let all_direct = chain(vec![choice(vec![
        chain(vec![leaf(0)]),
        chain(vec![leaf(0)]),
    ])]);
    assert!(direct_only(all_direct.stages.iter(), &fact));
    let mixed = chain(vec![choice(vec![
        chain(vec![leaf(0)]),
        chain(vec![leaf(1)]),
    ])]);
    assert!(!direct_only(mixed.stages.iter(), &fact));
    assert!(!direct_only(chain(vec![]).stages.iter(), &fact));
}
fn terminal_fixture() -> Chain<usize> {
    chain(vec![
        leaf(99),
        choice(vec![
            chain(vec![leaf(1), leaf(2)]),
            chain(vec![
                leaf(3),
                choice(vec![chain(vec![leaf(4)]), chain(vec![leaf(5)])]),
            ]),
        ]),
    ])
}
#[test]
fn terminal_scan_preserves_nested_branch_order_without_prefix_leaves() {
    let plan = terminal_fixture();
    let mut values = Vec::new();
    visit_terminal(plan.stages.iter(), &mut |leaf| {
        values.push(leaf.value);
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(values, [2, 4, 5]);
}
#[test]
fn terminal_scan_stops_before_later_branch_effects_on_error() {
    let plan = terminal_fixture();
    let mut values = Vec::new();
    let error = visit_terminal(plan.stages.iter(), &mut |leaf| {
        values.push(leaf.value);
        Err("terminal rejected")
    })
    .unwrap_err();
    assert_eq!(error, "terminal rejected");
    assert_eq!(values, [2]);
}
