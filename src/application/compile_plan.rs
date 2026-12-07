//! Source compilation effects: adapters own leaf settings; this module owns traversal/order.
use blazecore_domain::source_plan::{Chain, ExpandedPlan, Node, SourceLeafId};

pub trait LeafCompiler {
    type Prepared;
    type Binding;
    type Error;

    /// Performs the parent leaf checks that precede carrier settings lowering.
    fn prepare(&mut self, leaf: SourceLeafId) -> Result<Self::Prepared, Self::Error>;
    /// Receives the already lowered carrier, never an entire source config/program.
    fn finish(
        &mut self,
        prepared: Self::Prepared,
        carrier: Option<Chain<Self::Binding>>,
    ) -> Result<Self::Binding, Self::Error>;
    /// A referenced subtree is charged by the domain budget before these concrete clones.
    fn fork(&mut self, leaf: SourceLeafId) -> Result<SourceLeafId, Self::Error>;
    /// Cache a validated inline binding for use by later expansion phases.
    fn ready(&mut self, binding: Self::Binding) -> SourceLeafId;
    /// Wire-specific checks receive physical offsets decided by the pure plan.
    fn position(&mut self, leaf: SourceLeafId, offset: usize) -> Result<(), Self::Error>;
    /// Only generation metadata changes here; graph traversal is owned by application.
    fn prepend_origin(&mut self, leaf: SourceLeafId, group: &str, member: &str);
}

pub fn lower<C: LeafCompiler>(
    plan: ExpandedPlan<SourceLeafId>,
    compiler: &mut C,
) -> Result<Chain<C::Binding>, C::Error> {
    lower_chain(plan.into_chain(), compiler)
}
fn lower_chain<C: LeafCompiler>(
    chain: Chain<SourceLeafId>,
    compiler: &mut C,
) -> Result<Chain<C::Binding>, C::Error> {
    let stages = chain
        .stages
        .into_iter()
        .map(|node| lower_node(node, compiler))
        .collect::<Result<_, _>>()?;
    Ok(Chain {
        stages,
        is_list: chain.is_list,
    })
}
fn lower_node<C: LeafCompiler>(
    node: Node<SourceLeafId>,
    compiler: &mut C,
) -> Result<Node<C::Binding>, C::Error> {
    use blazecore_domain::source_plan::{Choice, Leaf};
    match node {
        Node::Leaf(leaf) => {
            let metrics = leaf.metrics();
            let prepared = compiler.prepare(leaf.value)?;
            let carrier = leaf
                .carrier
                .map(|chain| lower_chain(chain, compiler))
                .transpose()?;
            Ok(Node::Leaf(Leaf::ready(
                compiler.finish(prepared, carrier)?,
                metrics,
            )))
        }
        Node::Choice(choice) => {
            let members = choice
                .members
                .into_iter()
                .map(|chain| lower_chain(chain, compiler))
                .collect::<Result<_, _>>()?;
            Ok(Node::Choice(Box::new(Choice {
                name: choice.name,
                kind: choice.kind,
                labels: choice.labels,
                members,
            })))
        }
    }
}

use blazecore_domain::graph::ChoiceKind;
use blazecore_domain::source_plan::{
    Choice, Group, GroupKey, Leaf, MAX_HOPS, MAX_NAMED_GROUP_NODES, MAX_NODES, NodeBudget,
    PlanError, Program, Selection, Stage,
};
use std::collections::HashMap;

#[derive(Debug)]
pub enum CompileError<E> {
    Plan(PlanError),
    Leaf(E),
}
impl<E> From<PlanError> for CompileError<E> {
    fn from(error: PlanError) -> Self {
        Self::Plan(error)
    }
}
enum Pending {
    Leaf(Node<SourceLeafId>),
    Reference(GroupKey, usize),
}
struct PendingStage {
    pool: bool,
    values: Vec<Pending>,
}

pub fn expand<C: LeafCompiler>(
    program: Program,
    groups: &HashMap<GroupKey, Node<SourceLeafId>>,
    budget: &mut NodeBudget,
    compiler: &mut C,
    compile_inline: bool,
) -> Result<ExpandedPlan<SourceLeafId>, CompileError<C::Error>> {
    let chain = expand_chain(program, groups, budget, compiler, compile_inline)?;
    let validated = ExpandedPlan::validate(chain)?;
    validated
        .chain()
        .visit_positions(0, &mut |id, offset| compiler.position(*id, offset))
        .map_err(CompileError::Leaf)?;
    Ok(validated)
}
fn expand_chain<C: LeafCompiler>(
    program: Program,
    groups: &HashMap<GroupKey, Node<SourceLeafId>>,
    budget: &mut NodeBudget,
    compiler: &mut C,
    compile_inline: bool,
) -> Result<Chain<SourceLeafId>, CompileError<C::Error>> {
    let mut pending = Vec::with_capacity(program.stages.len());
    for stage in program.stages {
        pending.push(prepare_stage(
            stage,
            groups,
            budget,
            compiler,
            compile_inline,
        )?);
    }
    charge_references(&mut pending, groups, budget)?;
    let stages = pending
        .into_iter()
        .map(|stage| materialize_stage(stage, groups, budget, compiler))
        .collect::<Result<_, _>>()
        .map_err(CompileError::Leaf)?;
    Ok(Chain {
        stages,
        is_list: program.is_list,
    })
}
fn prepare_stage<C: LeafCompiler>(
    stage: Stage,
    groups: &HashMap<GroupKey, Node<SourceLeafId>>,
    budget: &mut NodeBudget,
    compiler: &mut C,
    compile_inline: bool,
) -> Result<PendingStage, CompileError<C::Error>> {
    let (pool, values) = match stage {
        Stage::Single(value) => (false, vec![value]),
        Stage::Pool(values) => {
            budget.charge(1)?;
            (true, values)
        }
    };
    let mut pending = Vec::with_capacity(values.len());
    // All carriers in this stage expand before any inline settings are validated.
    for value in values {
        pending.push(prepare_selection(value, groups, budget, compiler)?);
    }
    if compile_inline {
        for value in &mut pending {
            compile_pending(value, compiler).map_err(CompileError::Leaf)?;
        }
    }
    for value in &pending {
        if let Pending::Reference(key, _) = value
            && !groups.contains_key(key)
        {
            return Err(PlanError::UnknownGroup(key.clone()).into());
        }
    }
    Ok(PendingStage {
        pool,
        values: pending,
    })
}
fn prepare_selection<C: LeafCompiler>(
    value: Selection,
    groups: &HashMap<GroupKey, Node<SourceLeafId>>,
    budget: &mut NodeBudget,
    compiler: &mut C,
) -> Result<Pending, CompileError<C::Error>> {
    match value {
        Selection::Reference(key) => Ok(Pending::Reference(key, 0)),
        Selection::Leaf(leaf) => {
            budget.charge(1)?;
            let carrier = leaf
                .carrier
                .map(|program| {
                    // Carrier source expansion defers settings until its parent's checks run.
                    expand(program, groups, budget, compiler, false).map(ExpandedPlan::into_chain)
                })
                .transpose()?;
            Ok(Pending::Leaf(Node::Leaf(Leaf::new(leaf.id, carrier))))
        }
    }
}
fn compile_pending<C: LeafCompiler>(value: &mut Pending, compiler: &mut C) -> Result<(), C::Error> {
    let Pending::Leaf(Node::Leaf(leaf)) = value else {
        return Ok(());
    };
    let metrics = leaf.metrics();
    let prepared = compiler.prepare(leaf.value)?;
    let carrier = leaf
        .carrier
        .take()
        .map(|chain| lower_chain(chain, compiler))
        .transpose()?;
    let binding = compiler.finish(prepared, carrier)?;
    *leaf = Leaf::ready(compiler.ready(binding), metrics);
    Ok(())
}
fn charge_references(
    stages: &mut [PendingStage],
    groups: &HashMap<GroupKey, Node<SourceLeafId>>,
    budget: &mut NodeBudget,
) -> Result<(), PlanError> {
    let mut nodes = 0usize;
    let mut length = 0usize;
    for stage in stages {
        let mut longest = 0usize;
        nodes = nodes.saturating_add(usize::from(stage.pool));
        for value in &mut stage.values {
            let (count, hops) = match value {
                Pending::Leaf(node) => node.measure(usize::from(stage.pool))?,
                Pending::Reference(key, count) => {
                    let size = groups
                        .get(&*key)
                        .expect("reference checked")
                        .measure(usize::from(stage.pool))?;
                    budget.charge(size.0)?;
                    *count = size.0;
                    size
                }
            };
            nodes = nodes.saturating_add(count);
            longest = longest.max(hops);
            if nodes > MAX_NODES {
                return Err(PlanError::NodeLimit);
            }
        }
        length = length.saturating_add(longest);
        if length > MAX_HOPS {
            return Err(PlanError::NodeOrHopLimit);
        }
    }
    Ok(())
}
fn materialize_stage<C: LeafCompiler>(
    stage: PendingStage,
    groups: &HashMap<GroupKey, Node<SourceLeafId>>,
    budget: &mut NodeBudget,
    compiler: &mut C,
) -> Result<Node<SourceLeafId>, C::Error> {
    let mut values = stage.values.into_iter().map(|value| match value {
        Pending::Leaf(node) => Ok(node),
        Pending::Reference(key, count) => {
            let node = &groups[&key];
            budget.record_clone(count);
            fork_node(node, compiler)
        }
    });
    if !stage.pool {
        return values.next().expect("single stage has one selection");
    }
    let members: Vec<_> = values
        .map(|node| {
            Ok(Chain {
                stages: vec![node?],
                is_list: false,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Node::Choice(Box::new(Choice {
        name: String::new(),
        kind: ChoiceKind::RoundRobin,
        labels: (0..members.len()).map(|index| index.to_string()).collect(),
        members,
    })))
}
fn fork_node<C: LeafCompiler>(
    node: &Node<SourceLeafId>,
    compiler: &mut C,
) -> Result<Node<SourceLeafId>, C::Error> {
    Ok(match node {
        Node::Leaf(leaf) => {
            let mut copy = Leaf::ready(compiler.fork(leaf.value)?, leaf.embedded_metrics());
            copy.carrier = leaf
                .carrier
                .as_ref()
                .map(|chain| fork_chain(chain, compiler))
                .transpose()?;
            Node::Leaf(copy)
        }
        Node::Choice(choice) => Node::Choice(Box::new(Choice {
            name: choice.name.clone(),
            kind: choice.kind,
            labels: choice.labels.clone(),
            members: choice
                .members
                .iter()
                .map(|chain| fork_chain(chain, compiler))
                .collect::<Result<_, _>>()?,
        })),
    })
}
fn fork_chain<C: LeafCompiler>(
    chain: &Chain<SourceLeafId>,
    compiler: &mut C,
) -> Result<Chain<SourceLeafId>, C::Error> {
    Ok(Chain {
        stages: chain
            .stages
            .iter()
            .map(|node| fork_node(node, compiler))
            .collect::<Result<_, _>>()?,
        is_list: chain.is_list,
    })
}

use blazecore_domain::source_plan::{ExpandedGroups, extend_dependencies, topological_order};
pub fn expand_groups<C: LeafCompiler>(
    source: HashMap<GroupKey, Group>,
    compiler: &mut C,
) -> Result<ExpandedGroups, CompileError<C::Error>> {
    expand_groups_with_limit(source, compiler, MAX_NAMED_GROUP_NODES)
}

fn expand_groups_with_limit<C: LeafCompiler>(
    mut source: HashMap<GroupKey, Group>,
    compiler: &mut C,
    mut remaining: usize,
) -> Result<ExpandedGroups, CompileError<C::Error>> {
    let refs = source
        .iter()
        .map(|(key, group)| (key.clone(), group_dependencies(group)))
        .collect();
    let mut expanded = HashMap::new();
    for key in topological_order(&refs)? {
        let group = source.remove(&key).expect("sorted source group exists");
        let mut budget =
            NodeBudget::with_aggregate_limit(remaining, PlanError::NamedGroupNodeLimit);
        let node = expand_group(group, &expanded, compiler, &mut budget)?;
        remaining -= budget.nodes();
        expanded.insert(key, node);
    }
    Ok(ExpandedGroups::validate(expanded)?)
}
fn group_dependencies(group: &Group) -> Vec<GroupKey> {
    let mut refs = Vec::new();
    for member in &group.members {
        extend_dependencies(member, &mut refs);
    }
    refs
}
fn expand_group<C: LeafCompiler>(
    group: Group,
    expanded: &HashMap<GroupKey, Node<SourceLeafId>>,
    compiler: &mut C,
    budget: &mut NodeBudget,
) -> Result<Node<SourceLeafId>, CompileError<C::Error>> {
    if group.labels.len() != group.members.len() || group.members.is_empty() {
        return Err(PlanError::InvalidChoice.into());
    }
    let single = group.kind == ChoiceKind::RoundRobin
        && group.members.len() == 1
        && group.members[0].stages.len() == 1;
    if !single {
        budget.charge(1)?;
    }
    let mut members = Vec::new();
    for (source, label) in group.members.into_iter().zip(&group.labels) {
        let member = expand(source, expanded, budget, compiler, false)?.into_chain();
        if group.annotate_origin {
            for node in &member.stages {
                prepend_origin(node, &group.key.0, label, compiler);
            }
        }
        members.push(member);
    }
    let node = if single {
        members.remove(0).stages.remove(0)
    } else {
        Node::Choice(Box::new(Choice {
            name: group.key.0,
            kind: group.kind,
            labels: group.labels,
            members,
        }))
    };
    node.measure(0)?;
    Ok(node)
}
fn prepend_origin<C: LeafCompiler>(
    node: &Node<SourceLeafId>,
    group: &str,
    label: &str,
    compiler: &mut C,
) {
    match node {
        Node::Leaf(leaf) => compiler.prepend_origin(leaf.value, group, label),
        Node::Choice(choice) => {
            for member in &choice.members {
                for node in &member.stages {
                    prepend_origin(node, group, label, compiler);
                }
            }
        }
    }
}
pub fn lower_groups<C: LeafCompiler>(
    groups: ExpandedGroups,
    compiler: &mut C,
) -> Result<ExpandedGroups, CompileError<C::Error>> {
    let mut ready = HashMap::new();
    // Every named group was expanded before any leaf settings are lowered.
    for (key, node) in groups.into_plans() {
        let binding = lower_node(node, compiler).map_err(CompileError::Leaf)?;
        ready.insert(key, cache_node(binding, compiler));
    }
    Ok(ExpandedGroups::validate(ready)?)
}
fn cache_node<C: LeafCompiler>(node: Node<C::Binding>, compiler: &mut C) -> Node<SourceLeafId> {
    match node {
        Node::Leaf(leaf) => {
            let metrics = leaf.metrics();
            Node::Leaf(Leaf::ready(compiler.ready(leaf.value), metrics))
        }
        Node::Choice(choice) => Node::Choice(Box::new(Choice {
            name: choice.name,
            kind: choice.kind,
            labels: choice.labels,
            members: choice
                .members
                .into_iter()
                .map(|chain| Chain {
                    stages: chain
                        .stages
                        .into_iter()
                        .map(|node| cache_node(node, compiler))
                        .collect(),
                    is_list: chain.is_list,
                })
                .collect(),
        })),
    }
}

#[cfg(test)]
mod tests;
