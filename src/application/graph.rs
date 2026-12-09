//! Complete-path selection over an immutable domain graph.
use blazecore_domain::graph::{
    Choice, ChoiceKey, ChoiceKind, LeafCapabilities, LeafKey, MAX_PATH_HOPS, Node, RuntimeGraph,
};
use blazecore_domain::manual_selection::Choices;

pub trait ChoiceEffects {
    fn next(&mut self, key: ChoiceKey, udp_flow: bool) -> u32;
    fn automatic(&mut self, choice: &Choice, eligible: &[usize], udp_flow: bool) -> Option<usize>;
}

pub trait LeafSink {
    fn checkpoint(&self) -> usize;
    fn push(&mut self, key: LeafKey, capabilities: LeafCapabilities);
    fn report_choice(&mut self, start: usize, name: &str);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectionUnavailable;

pub fn select(
    graph: &RuntimeGraph,
    choices: &Choices,
    effects: &mut impl ChoiceEffects,
    sink: &mut impl LeafSink,
    udp_flow: bool,
) -> Result<(), SelectionUnavailable> {
    if !eligible(graph.root(), udp_flow, true, choices) {
        return Err(SelectionUnavailable);
    }
    select_node(
        graph.root(),
        udp_flow,
        true,
        udp_flow,
        choices,
        effects,
        sink,
    )
    .map(|_| ())
}

fn eligible(node: &Node, require_udp: bool, prefix_udp: bool, choices: &Choices) -> bool {
    node.required_input(require_udp, &|choice, index| {
        member_allowed(choice, index, choices)
    })
    .is_some_and(|required| !required || prefix_udp)
}

fn member_allowed(choice: &Choice, index: usize, choices: &Choices) -> bool {
    choice.kind != ChoiceKind::Manual || choices.get(&choice.name) == Some(&choice.labels[index])
}

fn choice_index(
    choice: &Choice,
    require_udp: bool,
    prefix_udp: bool,
    udp_flow: bool,
    choices: &Choices,
    effects: &mut impl ChoiceEffects,
) -> Result<usize, SelectionUnavailable> {
    if let Some(eligible) = choice.static_members(require_udp, prefix_udp) {
        return round_robin(choice.key, eligible, udp_flow, effects);
    }
    let eligible: Vec<_> = choice
        .members
        .iter()
        .enumerate()
        .filter_map(|(index, member)| {
            (member_allowed(choice, index, choices)
                && eligible(member, require_udp, prefix_udp, choices))
            .then_some(index)
        })
        .collect();
    if eligible.is_empty() {
        return Err(SelectionUnavailable);
    }
    if choice.kind == ChoiceKind::Automatic {
        return effects
            .automatic(choice, &eligible, udp_flow)
            .filter(|index| eligible.contains(index))
            .ok_or(SelectionUnavailable);
    }
    round_robin(choice.key, &eligible, udp_flow, effects)
}

fn round_robin(
    key: ChoiceKey,
    eligible: &[usize],
    udp_flow: bool,
    effects: &mut impl ChoiceEffects,
) -> Result<usize, SelectionUnavailable> {
    if eligible.is_empty() {
        return Err(SelectionUnavailable);
    }
    Ok(eligible[effects.next(key, udp_flow) as usize % eligible.len()])
}

fn select_node(
    node: &Node,
    require_udp: bool,
    prefix_udp: bool,
    udp_flow: bool,
    choices: &Choices,
    effects: &mut impl ChoiceEffects,
    sink: &mut impl LeafSink,
) -> Result<bool, SelectionUnavailable> {
    match node {
        Node::Leaf(leaf) => {
            sink.push(leaf.key, leaf.capabilities);
            Ok(leaf.capabilities.udp.available(prefix_udp))
        }
        Node::Sequence(nodes) => select_sequence(
            nodes,
            require_udp,
            prefix_udp,
            udp_flow,
            choices,
            effects,
            sink,
        ),
        Node::Choice(choice) => {
            let selected =
                choice_index(choice, require_udp, prefix_udp, udp_flow, choices, effects)?;
            let start = sink.checkpoint();
            let udp = select_node(
                &choice.members[selected],
                require_udp,
                prefix_udp,
                udp_flow,
                choices,
                effects,
                sink,
            )?;
            if !choice.name.is_empty() {
                sink.report_choice(start, &choice.name);
            }
            Ok(udp)
        }
    }
}

fn select_sequence(
    nodes: &[Node],
    mut require_udp: bool,
    mut prefix_udp: bool,
    udp_flow: bool,
    choices: &Choices,
    effects: &mut impl ChoiceEffects,
    sink: &mut impl LeafSink,
) -> Result<bool, SelectionUnavailable> {
    // Propagate the required carrier backwards before selecting branches forwards.
    let mut required_after = [false; MAX_PATH_HOPS];
    let requirements = &mut required_after[..nodes.len()];
    let manual_member = |choice: &Choice, index| member_allowed(choice, index, choices);
    for (node, required) in nodes.iter().zip(requirements.iter_mut()).rev() {
        *required = require_udp;
        require_udp = node
            .required_input(require_udp, &manual_member)
            .ok_or(SelectionUnavailable)?;
    }
    for (node, &required) in nodes.iter().zip(requirements.iter()) {
        prefix_udp = select_node(node, required, prefix_udp, udp_flow, choices, effects, sink)?;
    }
    Ok(prefix_udp)
}

#[cfg(test)]
mod tests;
