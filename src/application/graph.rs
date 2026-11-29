//! Complete-path selection over an immutable domain graph.
use blazecore_domain::graph::{
    Choice, ChoiceKey, ChoiceKind, LeafCapabilities, LeafKey, Node, RuntimeGraph,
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
    if !eligible(graph.root(), udp_flow, choices) {
        return Err(SelectionUnavailable);
    }
    select_node(graph.root(), udp_flow, udp_flow, choices, effects, sink)
}

fn eligible(node: &Node, require_udp: bool, choices: &Choices) -> bool {
    match node {
        Node::Leaf(leaf) => !require_udp || leaf.capabilities.udp,
        Node::Sequence(nodes) => nodes
            .iter()
            .enumerate()
            .all(|(index, node)| eligible(node, require_udp && index + 1 == nodes.len(), choices)),
        Node::Choice(choice) => choice.members.iter().enumerate().any(|(index, node)| {
            member_allowed(choice, index, choices) && eligible(node, require_udp, choices)
        }),
    }
}

fn member_allowed(choice: &Choice, index: usize, choices: &Choices) -> bool {
    choice.kind != ChoiceKind::Manual || choices.get(&choice.name) == Some(&choice.labels[index])
}

fn choice_index(
    choice: &Choice,
    require_udp: bool,
    udp_flow: bool,
    choices: &Choices,
    effects: &mut impl ChoiceEffects,
) -> Result<usize, SelectionUnavailable> {
    if let Some(eligible) = &choice.static_eligible {
        return round_robin(
            choice.key,
            &eligible[usize::from(require_udp)],
            udp_flow,
            effects,
        );
    }
    let eligible: Vec<_> = choice
        .members
        .iter()
        .enumerate()
        .filter_map(|(index, member)| {
            (member_allowed(choice, index, choices) && eligible(member, require_udp, choices))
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
    udp_flow: bool,
    choices: &Choices,
    effects: &mut impl ChoiceEffects,
    sink: &mut impl LeafSink,
) -> Result<(), SelectionUnavailable> {
    match node {
        Node::Leaf(leaf) => sink.push(leaf.key, leaf.capabilities),
        Node::Sequence(nodes) => {
            for (index, node) in nodes.iter().enumerate() {
                select_node(
                    node,
                    require_udp && index + 1 == nodes.len(),
                    udp_flow,
                    choices,
                    effects,
                    sink,
                )?;
            }
        }
        Node::Choice(choice) => {
            let selected = choice_index(choice, require_udp, udp_flow, choices, effects)?;
            let start = sink.checkpoint();
            select_node(
                &choice.members[selected],
                require_udp,
                udp_flow,
                choices,
                effects,
                sink,
            )?;
            if !choice.name.is_empty() {
                sink.report_choice(start, &choice.name);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
