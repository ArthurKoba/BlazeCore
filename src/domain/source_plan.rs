//! Neutral source and expanded route plans. Concrete settings remain in a leaf catalog.
use crate::graph::ChoiceKind;
use std::collections::{HashMap, HashSet};
pub const MAX_NODES: usize = 16_384;
pub const MAX_NAMED_GROUP_NODES: usize = 65_536;
pub const MAX_DEPTH: usize = 64;
pub const MAX_HOPS: usize = 64;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceLeafId(pub usize);
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GroupKey(pub String);

#[derive(Debug, Clone)]
pub struct SourceLeaf {
    pub id: SourceLeafId,
    pub carrier: Option<Program>,
}
#[derive(Debug, Clone)]
pub enum Selection {
    Leaf(SourceLeaf),
    Reference(GroupKey),
}
#[derive(Debug, Clone)]
pub enum Stage {
    Single(Selection),
    Pool(Vec<Selection>),
}
#[derive(Debug, Clone)]
pub struct Program {
    pub stages: Vec<Stage>,
    pub is_list: bool,
}
#[derive(Debug, Clone)]
pub struct Group {
    pub key: GroupKey,
    pub kind: ChoiceKind,
    pub labels: Vec<String>,
    pub members: Vec<Program>,
    pub annotate_origin: bool,
}
#[derive(Debug, Clone)]
pub struct Leaf<L> {
    pub value: L,
    pub carrier: Option<Chain<L>>,
    embedded: LeafMetrics,
}
#[derive(Debug, Clone, Copy)]
pub struct LeafMetrics {
    nodes: usize,
    extra_depth: usize,
}
impl LeafMetrics {
    pub fn nodes(self) -> usize {
        self.nodes
    }
    pub fn extra_depth(self) -> usize {
        self.extra_depth
    }
}
impl<L> Leaf<L> {
    pub fn new(value: L, carrier: Option<Chain<L>>) -> Self {
        Self {
            value,
            carrier,
            embedded: LeafMetrics {
                nodes: 1,
                extra_depth: 0,
            },
        }
    }
    pub fn ready(value: L, metrics: LeafMetrics) -> Self {
        Self {
            value,
            carrier: None,
            embedded: metrics,
        }
    }
    /// Derives compact metrics before the carrier is moved into an opaque binding.
    pub fn embedded_metrics(&self) -> LeafMetrics {
        self.embedded
    }
    pub fn metrics(&self) -> LeafMetrics {
        leaf_metrics(self)
    }
}
#[derive(Debug, Clone)]
pub struct Choice<L> {
    pub name: String,
    pub kind: ChoiceKind,
    pub labels: Vec<String>,
    pub members: Vec<Chain<L>>,
}
#[derive(Debug, Clone)]
pub enum Node<L> {
    Leaf(Leaf<L>),
    Choice(Box<Choice<L>>),
}
#[derive(Debug, Clone)]
pub struct Chain<L> {
    pub stages: Vec<Node<L>>,
    pub is_list: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    EmptyChain,
    InvalidChoice,
    DepthLimit,
    NodeLimit,
    NamedGroupNodeLimit,
    DnsClientNodeLimit,
    NodeOrHopLimit,
    UnknownGroup(GroupKey),
    UnknownDependency {
        group: GroupKey,
        dependency: GroupKey,
    },
    Cycle(Vec<GroupKey>),
}
#[derive(Debug, Default)]
pub struct NodeBudget {
    nodes: usize,
    cloned_nodes: usize,
    aggregate: Option<(usize, PlanError)>,
}
impl NodeBudget {
    pub fn with_aggregate_limit(remaining: usize, overflow: PlanError) -> Self {
        Self {
            aggregate: Some((remaining, overflow)),
            ..Self::default()
        }
    }

    pub fn nodes(&self) -> usize {
        self.nodes
    }

    pub fn cloned_nodes(&self) -> usize {
        self.cloned_nodes
    }
    pub fn record_clone(&mut self, nodes: usize) {
        self.cloned_nodes = self.cloned_nodes.saturating_add(nodes);
    }
    pub fn charge(&mut self, nodes: usize) -> Result<(), PlanError> {
        self.nodes = self.nodes.saturating_add(nodes);
        if self.nodes > MAX_NODES {
            return Err(PlanError::NodeLimit);
        }
        if let Some((remaining, overflow)) = &self.aggregate
            && self.nodes > *remaining
        {
            return Err(overflow.clone());
        }
        Ok(())
    }
}
impl<L> Node<L> {
    pub fn metrics(&self) -> LeafMetrics {
        node_metrics(self)
    }
    pub fn measure(&self, depth: usize) -> Result<(usize, usize), PlanError> {
        measure_node(self, depth)
    }
}
impl<L> Chain<L> {
    pub fn metrics(&self) -> LeafMetrics {
        chain_metrics(self)
    }
    pub fn measure(&self, depth: usize) -> Result<(usize, usize), PlanError> {
        measure_chain(self, depth)
    }
    pub fn visit_positions<E>(
        &self,
        offset: usize,
        visit: &mut impl FnMut(&L, usize) -> Result<(), E>,
    ) -> Result<usize, E> {
        visit_positions(self, offset, &mut |leaf, offset| visit(&leaf.value, offset))
    }
}

pub fn dependencies(program: &Program) -> Vec<GroupKey> {
    let mut values = Vec::new();
    extend_dependencies(program, &mut values);
    values
}
pub fn extend_dependencies(program: &Program, values: &mut Vec<GroupKey>) {
    for stage in &program.stages {
        match stage {
            Stage::Single(selection) => collect_dependencies(selection, values),
            Stage::Pool(selections) => {
                for selection in selections {
                    collect_dependencies(selection, values);
                }
            }
        }
    }
}
fn collect_dependencies(selection: &Selection, values: &mut Vec<GroupKey>) {
    match selection {
        Selection::Reference(key) => values.push(key.clone()),
        Selection::Leaf(leaf) => {
            if let Some(carrier) = &leaf.carrier {
                extend_dependencies(carrier, values);
            }
        }
    }
}
pub fn topological_order(
    dependencies: &HashMap<GroupKey, Vec<GroupKey>>,
) -> Result<Vec<GroupKey>, PlanError> {
    let mut degree: HashMap<_, _> = dependencies
        .keys()
        .cloned()
        .map(|key| (key, 0usize))
        .collect();
    let mut reverse: HashMap<GroupKey, Vec<GroupKey>> = HashMap::new();
    for (group, refs) in dependencies {
        for dependency in refs {
            if !dependencies.contains_key(dependency) {
                return Err(PlanError::UnknownDependency {
                    group: group.clone(),
                    dependency: dependency.clone(),
                });
            }
            *degree.get_mut(group).unwrap() += 1;
            reverse
                .entry(dependency.clone())
                .or_default()
                .push(group.clone());
        }
    }
    let mut queue: Vec<_> = degree
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(key, _)| key.clone())
        .collect();
    let mut result = Vec::new();
    while let Some(key) = queue.pop() {
        result.push(key.clone());
        for dependent in reverse.get(&key).into_iter().flatten() {
            let count = degree.get_mut(dependent).unwrap();
            *count -= 1;
            if *count == 0 {
                queue.push(dependent.clone());
            }
        }
    }
    if result.len() != dependencies.len() {
        let processed: HashSet<_> = result.iter().collect();
        return Err(PlanError::Cycle(
            dependencies
                .keys()
                .filter(|key| !processed.contains(key))
                .cloned()
                .collect(),
        ));
    }
    Ok(result)
}

#[derive(Debug)]
pub struct ExpandedPlan<L> {
    chain: Chain<L>,
}
impl<L> ExpandedPlan<L> {
    pub fn validate(chain: Chain<L>) -> Result<Self, PlanError> {
        chain.measure(0)?;
        Ok(Self { chain })
    }
    pub fn chain(&self) -> &Chain<L> {
        &self.chain
    }
    pub fn into_chain(self) -> Chain<L> {
        self.chain
    }
}

#[derive(Debug)]
pub struct ExpandedGroups {
    plans: HashMap<GroupKey, Node<SourceLeafId>>,
}
impl ExpandedGroups {
    pub fn validate(plans: HashMap<GroupKey, Node<SourceLeafId>>) -> Result<Self, PlanError> {
        let mut remaining = MAX_NAMED_GROUP_NODES;
        for node in plans.values() {
            remaining = remaining
                .checked_sub(node.measure(0)?.0)
                .ok_or(PlanError::NamedGroupNodeLimit)?;
        }
        Ok(Self { plans })
    }
    pub fn plans(&self) -> &HashMap<GroupKey, Node<SourceLeafId>> {
        &self.plans
    }
    pub fn into_plans(self) -> HashMap<GroupKey, Node<SourceLeafId>> {
        self.plans
    }
}

pub trait PlanLeaf: Sized {
    type Chain: PlanChain<Leaf = Self>;
    fn embedded_metrics(&self) -> LeafMetrics;
    fn carrier(&self) -> Option<&Self::Chain>;
}
pub trait PlanNode: Sized {
    type Leaf: PlanLeaf<Chain = Self::Chain>;
    type Chain: PlanChain<Leaf = Self::Leaf, Node = Self>;
    fn leaf(&self) -> Option<&Self::Leaf>;
    fn choice(&self) -> Option<(&[String], &[Self::Chain])>;
}
pub trait PlanChain: Sized {
    type Leaf: PlanLeaf<Chain = Self>;
    type Node: PlanNode<Leaf = Self::Leaf, Chain = Self>;
    fn stages(&self) -> impl Iterator<Item = &Self::Node>;
}
impl LeafMetrics {
    pub fn unit() -> Self {
        Self {
            nodes: 1,
            extra_depth: 0,
        }
    }
}
impl<L> PlanLeaf for Leaf<L> {
    type Chain = Chain<L>;
    fn embedded_metrics(&self) -> LeafMetrics {
        self.embedded
    }
    fn carrier(&self) -> Option<&Self::Chain> {
        self.carrier.as_ref()
    }
}
impl<L> PlanNode for Node<L> {
    type Leaf = Leaf<L>;
    type Chain = Chain<L>;
    fn leaf(&self) -> Option<&Leaf<L>> {
        match self {
            Self::Leaf(leaf) => Some(leaf),
            _ => None,
        }
    }
    fn choice(&self) -> Option<(&[String], &[Self::Chain])> {
        match self {
            Self::Choice(choice) => Some((&choice.labels, &choice.members)),
            _ => None,
        }
    }
}
impl<L> PlanChain for Chain<L> {
    type Leaf = Leaf<L>;
    type Node = Node<L>;
    fn stages(&self) -> impl Iterator<Item = &Self::Node> {
        self.stages.iter()
    }
}
pub fn measure_leaf<L: PlanLeaf>(leaf: &L, depth: usize) -> Result<usize, PlanError> {
    let embedded = leaf.embedded_metrics();
    if depth.saturating_add(embedded.extra_depth) > MAX_DEPTH {
        return Err(PlanError::DepthLimit);
    }
    let mut nodes = embedded.nodes;
    if let Some(carrier) = leaf.carrier() {
        nodes = nodes.saturating_add(measure_chain(carrier, depth + 1)?.0);
    }
    if nodes > MAX_NODES {
        return Err(PlanError::NodeLimit);
    }
    Ok(nodes)
}
pub fn measure_node<N: PlanNode>(node: &N, depth: usize) -> Result<(usize, usize), PlanError> {
    if depth > MAX_DEPTH {
        return Err(PlanError::DepthLimit);
    }
    if let Some(leaf) = node.leaf() {
        return Ok((measure_leaf(leaf, depth)?, 1));
    }
    let (labels, members) = node.choice().expect("a node is a leaf or choice");
    if members.is_empty() || members.len() != labels.len() {
        return Err(PlanError::InvalidChoice);
    }
    measure_members(members, depth)
}
fn measure_members<C: PlanChain>(members: &[C], depth: usize) -> Result<(usize, usize), PlanError> {
    let mut nodes = 1usize;
    let mut longest = 0usize;
    for member in members {
        let (count, hops) = measure_chain(member, depth + 1)?;
        nodes = nodes.saturating_add(count);
        longest = longest.max(hops);
    }
    if nodes > MAX_NODES || longest > MAX_HOPS {
        return Err(PlanError::NodeOrHopLimit);
    }
    Ok((nodes, longest))
}
pub fn measure_chain<C: PlanChain>(chain: &C, depth: usize) -> Result<(usize, usize), PlanError> {
    measure_nodes(chain.stages(), depth)
}
pub fn measure_nodes<'a, N: PlanNode + 'a>(
    stages: impl Iterator<Item = &'a N>,
    depth: usize,
) -> Result<(usize, usize), PlanError> {
    let mut nodes = 0usize;
    let mut longest = 0usize;
    let mut empty = true;
    for node in stages {
        empty = false;
        let (count, hops) = measure_node(node, depth)?;
        nodes = nodes.saturating_add(count);
        longest = longest.saturating_add(hops);
    }
    if empty {
        return Err(PlanError::EmptyChain);
    }
    if nodes > MAX_NODES || longest > MAX_HOPS {
        return Err(PlanError::NodeOrHopLimit);
    }
    Ok((nodes, longest))
}
pub fn visit_positions<C: PlanChain, E>(
    chain: &C,
    offset: usize,
    visit: &mut impl FnMut(&C::Leaf, usize) -> Result<(), E>,
) -> Result<usize, E> {
    visit_node_positions(chain.stages(), offset, visit)
}
pub fn visit_node_positions<'a, N: PlanNode + 'a, E>(
    stages: impl Iterator<Item = &'a N>,
    mut offset: usize,
    visit: &mut impl FnMut(&N::Leaf, usize) -> Result<(), E>,
) -> Result<usize, E> {
    for node in stages {
        if let Some(leaf) = node.leaf() {
            visit(leaf, offset)?;
            offset += 1;
            continue;
        }
        let (_, members) = node.choice().expect("a node is a leaf or choice");
        let mut end = offset;
        for member in members {
            end = end.max(visit_positions(member, offset, visit)?);
        }
        offset = end;
    }
    Ok(offset)
}

/// Returns the adapter's first applicable reason without knowing protocol identities.
pub fn first_hop_violation<R>(
    offset: usize,
    restrictions: impl IntoIterator<Item = (bool, R)>,
) -> Option<R> {
    if offset == 0 {
        return None;
    }
    restrictions
        .into_iter()
        .find_map(|(restricted, reason)| restricted.then_some(reason))
}

pub fn leaf_metrics<L: PlanLeaf>(leaf: &L) -> LeafMetrics {
    let mut metrics = leaf.embedded_metrics();
    if let Some(carrier) = leaf.carrier() {
        let nested = chain_metrics(carrier);
        metrics.nodes = metrics.nodes.saturating_add(nested.nodes);
        metrics.extra_depth = metrics
            .extra_depth
            .max(nested.extra_depth.saturating_add(1));
    }
    metrics
}
pub fn node_metrics<N: PlanNode>(node: &N) -> LeafMetrics {
    if let Some(leaf) = node.leaf() {
        return leaf_metrics(leaf);
    }
    let (_, members) = node.choice().expect("a node is a leaf or choice");
    let mut metrics = LeafMetrics {
        nodes: 1,
        extra_depth: 0,
    };
    for member in members {
        let nested = chain_metrics(member);
        metrics.nodes = metrics.nodes.saturating_add(nested.nodes);
        metrics.extra_depth = metrics
            .extra_depth
            .max(nested.extra_depth.saturating_add(1));
    }
    metrics
}
pub fn chain_metrics<C: PlanChain>(chain: &C) -> LeafMetrics {
    let mut metrics = LeafMetrics {
        nodes: 0,
        extra_depth: 0,
    };
    for stage in chain.stages() {
        let nested = node_metrics(stage);
        metrics.nodes = metrics.nodes.saturating_add(nested.nodes);
        metrics.extra_depth = metrics.extra_depth.max(nested.extra_depth);
    }
    metrics
}

#[cfg(test)]
mod tests;

/// A direct-only alternative must contain exactly one logical stage in every branch.
pub fn direct_only<'a, N: PlanNode + 'a>(
    mut stages: impl Iterator<Item = &'a N>,
    fact: &impl Fn(&N::Leaf) -> bool,
) -> bool {
    let Some(node) = stages.next() else {
        return false;
    };
    if stages.next().is_some() {
        return false;
    }
    if let Some(leaf) = node.leaf() {
        return fact(leaf);
    }
    let (_, members) = node.choice().expect("a node is a leaf or choice");
    members
        .iter()
        .all(|member| direct_only(member.stages(), fact))
}
/// Visits terminal leaves in branch order without allocating an iterator tree.
pub fn visit_terminal<'a, N: PlanNode + 'a, E>(
    stages: impl Iterator<Item = &'a N>,
    visit: &mut impl FnMut(&N::Leaf) -> Result<(), E>,
) -> Result<(), E> {
    let Some(node) = stages.last() else {
        return Ok(());
    };
    if let Some(leaf) = node.leaf() {
        return visit(leaf);
    }
    let (_, members) = node.choice().expect("a node is a leaf or choice");
    for member in members {
        visit_terminal(member.stages(), visit)?;
    }
    Ok(())
}
