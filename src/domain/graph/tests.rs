use super::*;

fn leaf(key: usize, initial_only: bool) -> Node {
    Node::leaf(
        LeafKey(key),
        LeafRestrictions {
            initial_only,
            direct: initial_only,
        },
    )
}
fn choice(key: usize, members: Vec<Node>) -> Node {
    Node::Choice(Choice {
        key: ChoiceKey(key),
        name: "route".into(),
        kind: ChoiceKind::Manual,
        labels: (0..members.len()).map(|i| i.to_string()).collect(),
        members,
        static_eligible: None,
    })
}
#[test]
fn layout_validates_empty_labels_positions_and_generation_local_keys() {
    assert!(matches!(
        Layout::new(Node::Sequence(vec![])),
        Err(GraphError::EmptySequence)
    ));
    assert!(matches!(
        Layout::new(choice(0, vec![])),
        Err(GraphError::InvalidChoice)
    ));
    assert!(matches!(
        Layout::new(Node::Sequence(vec![Node::Sequence(vec![leaf(0, false)])])),
        Err(GraphError::NestedSequence)
    ));
    assert!(matches!(
        Layout::new(leaf(1, false)),
        Err(GraphError::InvalidLeafKey)
    ));
    assert!(matches!(
        Layout::new(choice(1, vec![leaf(0, false)])),
        Err(GraphError::InvalidChoiceKey)
    ));
    assert!(matches!(
        Layout::new(Node::sequence(vec![leaf(0, false), leaf(1, true)])),
        Err(GraphError::InitialOnly {
            leaf: LeafKey(1),
            offset: 1
        })
    ));
}
#[test]
fn alternatives_use_longest_hop_length_and_count_all_materialized_leaves() {
    let root = choice(
        0,
        vec![
            leaf(0, false),
            Node::sequence(vec![leaf(1, false), leaf(2, false)]),
        ],
    );
    let layout = Layout::new(root).unwrap();
    assert_eq!(layout.leaf_count(), 3);
    assert_eq!(layout.choice_count(), 1);
    assert!(matches!(
        layout.finalize(&[true]),
        Err(GraphError::IncompleteCapabilities)
    ));
    let valid = Layout::new(choice(
        0,
        vec![
            leaf(0, false),
            Node::sequence(vec![leaf(1, false), leaf(2, false)]),
        ],
    ))
    .unwrap()
    .finalize(&[false, false, true])
    .unwrap();
    assert_eq!(valid.root().num_hops(), 2);
    assert!(valid.root().supports_udp());
}
#[test]
fn hop_and_materialization_limits_are_checked_before_binding() {
    let nodes = (0..65).map(|key| leaf(key, false)).collect();
    assert!(matches!(
        Layout::new(Node::sequence(nodes)),
        Err(GraphError::SizeLimit)
    ));
    let nodes = (0..16_384).map(|key| leaf(key, false)).collect();
    assert!(matches!(
        Layout::new(choice(0, nodes)),
        Err(GraphError::SizeLimit)
    ));
}
#[test]
fn finalized_static_rr_eligibility_uses_terminal_udp_and_manual_dependencies() {
    let mut root = choice(
        0,
        vec![
            Node::sequence(vec![leaf(0, false), leaf(1, false)]),
            leaf(2, false),
        ],
    );
    let Node::Choice(ref mut outer) = root else {
        unreachable!()
    };
    outer.kind = ChoiceKind::RoundRobin;
    let graph = Layout::new(root)
        .unwrap()
        .finalize(&[false, true, false])
        .unwrap();
    let Node::Choice(outer) = graph.root() else {
        unreachable!()
    };
    assert_eq!(outer.static_eligible.as_ref().unwrap()[1], [0]);
}
#[test]
fn path_capabilities_keep_terminal_udp_and_single_direct_semantics() {
    let direct = LeafCapabilities {
        direct: true,
        udp: true.into(),
    };
    let tcp = LeafCapabilities {
        direct: false,
        udp: false.into(),
    };
    let path = PathCapabilities::from_leaves([direct].into_iter());
    assert!(path.direct_only && path.udp);
    let path = PathCapabilities::from_leaves([direct, tcp].into_iter());
    assert!(!path.direct_only && !path.udp);
    assert_eq!(path.hops, 2);
}

#[test]
fn root_udp_capability_accounts_for_a_relay_prefix() {
    use DatagramSupport::{Independent, RequiresPrefix, Unavailable};

    let fixed = |prefix| {
        Layout::new(Node::sequence(vec![leaf(0, false), leaf(1, false)]))
            .unwrap()
            .finalize(&[prefix, RequiresPrefix])
            .unwrap()
    };
    assert!(!fixed(Unavailable).root().supports_udp());
    assert!(fixed(Independent).root().supports_udp());
    let first_hop = Layout::new(leaf(0, false))
        .unwrap()
        .finalize(&[RequiresPrefix])
        .unwrap();
    assert!(first_hop.root().supports_udp());
}

#[test]
fn finalize_derives_direct_capability_instead_of_trusting_unbound_leaf_data() {
    let mut node = leaf(0, false);
    let Node::Leaf(ref mut leaf) = node else {
        unreachable!()
    };
    leaf.capabilities.direct = true;
    let graph = Layout::new(node).unwrap().finalize(&[true]).unwrap();
    assert!(!graph.root().direct_only());
}

#[test]
fn choice_depth_keeps_the_existing_sixty_four_level_boundary() {
    fn nested(depth: usize) -> Node {
        let mut node = leaf(0, false);
        for key in (0..depth).rev() {
            node = choice(key, vec![node]);
        }
        node
    }
    assert!(Layout::new(nested(64)).is_ok());
    assert!(matches!(
        Layout::new(nested(65)),
        Err(GraphError::DepthLimit)
    ));
}
