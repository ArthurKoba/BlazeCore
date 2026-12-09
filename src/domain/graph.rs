//! Immutable runtime route topology and neutral capability validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeafKey(pub usize);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChoiceKey(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChoiceKind {
    RoundRobin,
    Manual,
    Automatic,
}

#[derive(Debug, Clone, Copy)]
pub struct LeafRestrictions {
    pub initial_only: bool,
    pub direct: bool,
}

/// A native datagram carrier opens at the start of a path without a stream wrapper.
pub fn native_datagram_placement_allowed(
    initial_hop: bool,
    native_datagram_transport: bool,
    has_stream_settings: bool,
) -> bool {
    initial_hop && native_datagram_transport && !has_stream_settings
}

pub const MAX_PATH_HOPS: usize = 64;

/// How a hop exposes datagrams after a TCP connection to that hop is available.
#[derive(Debug, Clone, Copy)]
pub enum DatagramSupport {
    Unavailable,
    Independent,
    RequiresPrefix,
}

impl From<bool> for DatagramSupport {
    fn from(available: bool) -> Self {
        if available {
            Self::Independent
        } else {
            Self::Unavailable
        }
    }
}

impl DatagramSupport {
    pub fn available(self, prefix_udp: bool) -> bool {
        match self {
            Self::Unavailable => false,
            Self::Independent => true,
            Self::RequiresPrefix => prefix_udp,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LeafCapabilities {
    pub direct: bool,
    pub udp: DatagramSupport,
}

#[derive(Debug)]
pub struct Leaf {
    pub key: LeafKey,
    pub restrictions: LeafRestrictions,
    pub capabilities: LeafCapabilities,
}

#[derive(Debug)]
pub struct Choice {
    pub key: ChoiceKey,
    pub name: String,
    pub kind: ChoiceKind,
    pub labels: Vec<String>,
    pub members: Vec<Node>,
    pub static_eligible: Option<[Vec<usize>; 3]>,
}

impl Choice {
    pub fn static_members(&self, require_udp: bool, prefix_udp: bool) -> Option<&[usize]> {
        self.static_eligible.as_ref().map(|members| {
            let index = if require_udp {
                1 + usize::from(prefix_udp)
            } else {
                0
            };
            members[index].as_slice()
        })
    }

    fn required_input(
        &self,
        require_udp: bool,
        manual_member: &impl Fn(&Self, usize) -> bool,
    ) -> Option<bool> {
        if let Some(members) = self.static_members(require_udp, false) {
            if !members.is_empty() {
                return Some(false);
            }
            return self
                .static_members(require_udp, true)
                .filter(|members| !members.is_empty())
                .map(|_| true);
        }
        let mut required = None;
        for (index, member) in self.members.iter().enumerate() {
            if self.kind == ChoiceKind::Manual && !manual_member(self, index) {
                continue;
            }
            let candidate = member.required_input(require_udp, manual_member);
            if candidate == Some(false) {
                return candidate;
            }
            required = required.or(candidate);
        }
        required
    }
}

#[derive(Debug)]
pub enum Node {
    Leaf(Leaf),
    Sequence(Vec<Node>),
    Choice(Choice),
}

impl Node {
    pub fn leaf(key: LeafKey, restrictions: LeafRestrictions) -> Self {
        Self::Leaf(Leaf {
            key,
            restrictions,
            capabilities: LeafCapabilities {
                direct: restrictions.direct,
                udp: DatagramSupport::Unavailable,
            },
        })
    }

    pub fn sequence(mut nodes: Vec<Self>) -> Self {
        if nodes.len() == 1 {
            nodes.pop().unwrap()
        } else {
            Self::Sequence(nodes)
        }
    }

    pub fn num_hops(&self) -> usize {
        match self {
            Self::Leaf(_) => 1,
            Self::Sequence(nodes) => nodes.iter().map(Self::num_hops).sum(),
            Self::Choice(choice) => choice.members.iter().map(Self::num_hops).max().unwrap_or(0),
        }
    }

    pub fn supports_udp(&self) -> bool {
        self.required_input(true, &|_, _| true).is_some()
    }

    /// The minimum datagram capability required before this subtree.
    /// A false value accepts a stream-only prefix. None means no route is possible.
    pub fn required_input(
        &self,
        require_udp: bool,
        manual_member: &impl Fn(&Choice, usize) -> bool,
    ) -> Option<bool> {
        match self {
            Self::Leaf(_) if !require_udp => Some(false),
            Self::Leaf(leaf) => match leaf.capabilities.udp {
                DatagramSupport::Unavailable => None,
                DatagramSupport::Independent => Some(false),
                DatagramSupport::RequiresPrefix => Some(true),
            },
            Self::Sequence(nodes) => nodes.iter().rev().try_fold(require_udp, |required, node| {
                node.required_input(required, manual_member)
            }),
            Self::Choice(choice) => choice.required_input(require_udp, manual_member),
        }
    }

    pub fn direct_only(&self) -> bool {
        match self {
            Self::Leaf(leaf) => leaf.capabilities.direct,
            Self::Sequence(_) => false,
            Self::Choice(choice) => choice.members.iter().all(Self::direct_only),
        }
    }

    pub fn may_connect_directly(&self) -> bool {
        match self {
            Self::Leaf(leaf) => leaf.capabilities.direct,
            Self::Sequence(_) => false,
            Self::Choice(choice) => choice.members.iter().any(Self::may_connect_directly),
        }
    }

    fn contains_manual(&self) -> bool {
        match self {
            Self::Leaf(_) => false,
            Self::Sequence(nodes) => nodes.iter().any(Self::contains_manual),
            Self::Choice(choice) => {
                choice.kind == ChoiceKind::Manual
                    || choice.members.iter().any(Self::contains_manual)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphError {
    EmptySequence,
    NestedSequence,
    InvalidChoice,
    DepthLimit,
    SizeLimit,
    InvalidLeafKey,
    InvalidChoiceKey,
    InitialOnly { leaf: LeafKey, offset: usize },
    IncompleteCapabilities,
}

#[derive(Default)]
struct Validation {
    nodes: usize,
    leaves: usize,
    choices: usize,
}
impl Validation {
    fn charge(&mut self) -> Result<(), GraphError> {
        self.nodes += 1;
        if self.nodes > 16_384 {
            Err(GraphError::SizeLimit)
        } else {
            Ok(())
        }
    }

    fn node(&mut self, node: &Node, depth: usize, offset: usize) -> Result<usize, GraphError> {
        if depth > 64 {
            return Err(GraphError::DepthLimit);
        }
        match node {
            Node::Leaf(leaf) => self.leaf(leaf, offset),
            Node::Sequence(nodes) => self.sequence(nodes, depth, offset),
            Node::Choice(choice) => self.choice(choice, depth, offset),
        }
    }

    fn leaf(&mut self, leaf: &Leaf, offset: usize) -> Result<usize, GraphError> {
        self.charge()?;
        if leaf.key.0 != self.leaves {
            return Err(GraphError::InvalidLeafKey);
        }
        self.leaves += 1;
        if (leaf.restrictions.initial_only || leaf.restrictions.direct) && offset != 0 {
            return Err(GraphError::InitialOnly {
                leaf: leaf.key,
                offset,
            });
        }
        Ok(offset + 1)
    }

    fn sequence(
        &mut self,
        nodes: &[Node],
        depth: usize,
        offset: usize,
    ) -> Result<usize, GraphError> {
        if nodes.is_empty() {
            return Err(GraphError::EmptySequence);
        }
        let mut end = offset;
        for node in nodes {
            if matches!(node, Node::Sequence(_)) {
                return Err(GraphError::NestedSequence);
            }
            end = self.node(node, depth, end)?;
            if end > MAX_PATH_HOPS {
                return Err(GraphError::SizeLimit);
            }
        }
        Ok(end)
    }

    fn choice(
        &mut self,
        choice: &Choice,
        depth: usize,
        offset: usize,
    ) -> Result<usize, GraphError> {
        self.charge()?;
        if choice.key.0 != self.choices {
            return Err(GraphError::InvalidChoiceKey);
        }
        self.choices += 1;
        if choice.members.is_empty() || choice.members.len() != choice.labels.len() {
            return Err(GraphError::InvalidChoice);
        }
        let mut end = offset;
        for member in &choice.members {
            end = end.max(self.node(member, depth + 1, offset)?);
        }
        if end > MAX_PATH_HOPS {
            return Err(GraphError::SizeLimit);
        }
        Ok(end)
    }
}

pub struct Layout {
    root: Node,
    leaves: usize,
    choices: usize,
}
impl Layout {
    pub fn new(root: Node) -> Result<Self, GraphError> {
        let mut validation = Validation::default();
        validation.node(&root, 0, 0)?;
        Ok(Self {
            root,
            leaves: validation.leaves,
            choices: validation.choices,
        })
    }
    pub fn leaf_count(&self) -> usize {
        self.leaves
    }
    pub fn choice_count(&self) -> usize {
        self.choices
    }

    /// Consumes the layout; only this complete graph can be selected by application.
    pub fn finalize<T: Into<DatagramSupport> + Copy>(
        mut self,
        udp: &[T],
    ) -> Result<RuntimeGraph, GraphError> {
        if udp.len() != self.leaves {
            return Err(GraphError::IncompleteCapabilities);
        }
        bind_capabilities(&mut self.root, udp);
        Ok(RuntimeGraph {
            root: self.root,
            choices: self.choices,
        })
    }
}

fn bind_capabilities<T: Into<DatagramSupport> + Copy>(node: &mut Node, udp: &[T]) {
    match node {
        Node::Leaf(leaf) => {
            leaf.capabilities = LeafCapabilities {
                direct: leaf.restrictions.direct,
                udp: udp[leaf.key.0].into(),
            }
        }
        Node::Sequence(nodes) => {
            for node in nodes {
                bind_capabilities(node, udp);
            }
        }
        Node::Choice(choice) => {
            for node in &mut choice.members {
                bind_capabilities(node, udp);
            }
            choice.static_eligible = static_eligible(choice);
        }
    }
}

fn static_eligible(choice: &Choice) -> Option<[Vec<usize>; 3]> {
    if choice.kind != ChoiceKind::RoundRobin || choice.members.iter().any(Node::contains_manual) {
        return None;
    }
    let mut without_udp_prefix = Vec::new();
    let mut with_udp_prefix = Vec::new();
    for (index, member) in choice.members.iter().enumerate() {
        if let Some(required) = member.required_input(true, &|_, _| true) {
            with_udp_prefix.push(index);
            if !required {
                without_udp_prefix.push(index);
            }
        }
    }
    Some([
        (0..choice.members.len()).collect(),
        without_udp_prefix,
        with_udp_prefix,
    ])
}

pub struct RuntimeGraph {
    root: Node,
    choices: usize,
}
impl RuntimeGraph {
    pub fn root(&self) -> &Node {
        &self.root
    }
    pub fn choice_count(&self) -> usize {
        self.choices
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PathCapabilities {
    pub hops: usize,
    pub udp: bool,
    pub direct_only: bool,
}
impl PathCapabilities {
    pub fn from_leaves(leaves: impl Iterator<Item = LeafCapabilities>) -> Self {
        let mut path = Self::default();
        for leaf in leaves {
            path.direct_only = path.hops == 0 && leaf.direct;
            path.udp = leaf.udp.available(path.hops == 0 || path.udp);
            path.hops += 1;
        }
        path
    }
}

#[cfg(test)]
mod tests;
