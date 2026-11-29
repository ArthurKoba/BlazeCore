//! Rule source cache admission and temporary compilation sessions.

use core::fmt;
use core::hash::Hash;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use blazecore_matching::Predicate;
use blazecore_matching::budget::{Charge, CompileBudget, MAX_DEPTH};
use blazecore_matching::compile::{CompileError, Effects, Project};

const MAX_SOURCES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceError {
    UnavailableInMemory,
    TooManySources,
    EmptyRemote,
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnavailableInMemory => {
                "remote rules unavailable in memory; offline checks never download; daemon startup fetches remote sources"
            }
            Self::TooManySources => "rule source limit exceeded (1024 distinct sources)",
            Self::EmptyRemote => "refusing an empty remote rule set",
        })
    }
}

impl core::error::Error for SourceError {}

pub struct SourceCache<K> {
    predicates: HashMap<K, Arc<Predicate>>,
}

impl<K> Default for SourceCache<K> {
    fn default() -> Self {
        Self {
            predicates: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash> SourceCache<K> {
    pub fn len(&self) -> usize {
        self.predicates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.predicates.is_empty()
    }

    fn admit(&self) -> Result<(), SourceError> {
        if self.predicates.len() >= MAX_SOURCES {
            return Err(SourceError::TooManySources);
        }
        Ok(())
    }
}

pub trait SourceCacheOwner<E: Project>: Effects<E, Error: From<SourceError>> {
    type SourceKey: Eq + Hash;

    fn source_cache(&mut self) -> &mut SourceCache<Self::SourceKey>;
}

pub enum MemoryLookup<K, F> {
    Fallback,
    AuthoritativeMiss,
    Present {
        key: K,
        format: F,
        predicate: Arc<Predicate>,
        retained_bytes: usize,
    },
}

#[derive(Clone, Copy)]
pub enum InputExpansion {
    Json,
    Other,
}

impl InputExpansion {
    fn reserve(self, size: usize) -> usize {
        // JSON may retain doubled escape scratch alongside an owned map key.
        let multiplier = match self {
            Self::Json => 4,
            Self::Other => 2,
        };
        size.saturating_mul(multiplier).saturating_add(64)
    }
}

pub struct InspectedSource<K, F, I> {
    pub key: K,
    pub format: F,
    pub input: I,
    pub size: usize,
    pub remote: bool,
    pub expansion: InputExpansion,
}

pub type SourceInspection<K, F, I, E> = Result<InspectedSource<K, F, I>, E>;

/// Adapter for identity, input inspection, formats, and source diagnostics.
/// Peeking may open a file and read its format prefix. Full read and decoding
/// are deferred until after cache admission and input-budget reservation.
pub trait ReadSource<E: Project, T: SourceCacheOwner<E>> {
    type Format: Copy;
    type Input;

    fn memory(&mut self, owner: &T) -> MemoryLookup<T::SourceKey, Self::Format>;

    fn inspect(
        &mut self,
        owner: &T,
    ) -> SourceInspection<T::SourceKey, Self::Format, Self::Input, T::Error>;

    fn decode(
        &mut self,
        format: Self::Format,
        input: Self::Input,
        size: usize,
        charge: &mut dyn Charge,
    ) -> Result<E, T::Error>;

    fn redact_remote(&self, error: T::Error) -> T::Error;

    fn loaded(&self, format: Self::Format, size: usize);
}

pub fn load<E, T, R>(
    owner: &mut T,
    budget: &mut CompileBudget,
    reader: &mut R,
) -> Result<(R::Format, Arc<Predicate>), T::Error>
where
    E: Project,
    T: SourceCacheOwner<E>,
    R: ReadSource<E, T>,
{
    match reader.memory(owner) {
        MemoryLookup::Fallback => {}
        MemoryLookup::AuthoritativeMiss => return Err(SourceError::UnavailableInMemory.into()),
        MemoryLookup::Present {
            key,
            format,
            predicate,
            retained_bytes,
        } => {
            let cache = owner.source_cache();
            if let Some(cached) = cache.predicates.get(&key) {
                return Ok((format, cached.clone()));
            }
            cache.admit()?;
            budget
                .charge(retained_bytes, 0)
                .map_err(CompileError::from)?;
            cache.predicates.insert(key, predicate.clone());
            return Ok((format, predicate));
        }
    }

    load_inspected(owner, budget, reader)
}

fn load_inspected<E, T, R>(
    owner: &mut T,
    budget: &mut CompileBudget,
    reader: &mut R,
) -> Result<(R::Format, Arc<Predicate>), T::Error>
where
    E: Project,
    T: SourceCacheOwner<E>,
    R: ReadSource<E, T>,
{
    let InspectedSource {
        key,
        format,
        input,
        size,
        remote,
        expansion,
    } = reader.inspect(owner)?;
    let cache = owner.source_cache();
    if let Some(cached) = cache.predicates.get(&key) {
        require_nonempty_remote(cached, remote)?;
        return Ok((format, cached.clone()));
    }
    cache.admit()?;

    let predicate = compile_source(owner, budget, |charge| {
        charge
            .charge(expansion.reserve(size), 0)
            .map_err(CompileError::from)?;
        reader.decode(format, input, size, charge)
    })
    .map_err(|error| {
        if remote {
            reader.redact_remote(error)
        } else {
            error
        }
    })?;

    require_nonempty_remote(&predicate, remote)?;
    reader.loaded(format, size);
    owner
        .source_cache()
        .predicates
        .insert(key, predicate.clone());
    Ok((format, predicate))
}

fn require_nonempty_remote(predicate: &Predicate, remote: bool) -> Result<(), SourceError> {
    if remote && predicate.is_constant_false() {
        return Err(SourceError::EmptyRemote);
    }
    Ok(())
}

fn compile_source<E, T>(
    owner: &mut T,
    budget: &mut CompileBudget,
    decode: impl FnOnce(&mut dyn Charge) -> Result<E, T::Error>,
) -> Result<Arc<Predicate>, T::Error>
where
    E: Project,
    T: SourceCacheOwner<E>,
{
    // Nested loads share the parent byte count and save their own entry/work
    // counters. Restore the parent after any ordinary failure as well as success.
    let parent = budget.begin_source();
    let result = decode(budget).and_then(|node| {
        budget.begin_source_compile();
        budget.compile(node, owner)
    });
    budget.restore_source(parent);
    let predicate = result?;
    budget
        .charge(predicate.retained_bytes(), 0)
        .map_err(CompileError::from)?;
    Ok(predicate)
}

#[derive(Debug)]
pub enum GroupError {
    ContainsPolicies(String),
    Cyclic(String),
    Unknown(String),
    NestingLimit,
}

impl fmt::Display for GroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContainsPolicies(name) => write!(
                f,
                "rule group '{name}' contains policies with actions; use it in rules, not masks"
            ),
            Self::Cyclic(name) => write!(f, "cyclic rule source group: {name}"),
            Self::Unknown(name) => write!(f, "unknown rule source group: {name}"),
            Self::NestingLimit => fmt::Display::fmt(&CompileError::NestingLimit, f),
        }
    }
}

impl core::error::Error for GroupError {}

pub struct SourceGroups<E> {
    pending: HashMap<String, E>,
    depths: HashMap<String, usize>,
    policies: HashSet<String>,
    resolving: HashSet<String>,
    compiled: HashMap<String, Arc<Predicate>>,
}

impl<E> Default for SourceGroups<E> {
    fn default() -> Self {
        Self {
            pending: HashMap::new(),
            depths: HashMap::new(),
            policies: HashSet::new(),
            resolving: HashSet::new(),
            compiled: HashMap::new(),
        }
    }
}

impl<E> SourceGroups<E> {
    pub fn register(&mut self, name: String, expression: E) {
        self.pending.insert(name, expression);
    }

    pub fn policy_names(&self) -> &HashSet<String> {
        &self.policies
    }

    pub fn register_policy(&mut self, name: String) {
        self.policies.insert(name);
    }

    pub fn compiled(&self, name: &str) -> Option<&Arc<Predicate>> {
        self.compiled.get(name)
    }

    pub fn register_compiled(
        &mut self,
        name: String,
        predicate: Arc<Predicate>,
    ) -> Option<Arc<Predicate>> {
        self.compiled.insert(name, predicate)
    }
}

pub trait GroupStructure: Sized {
    fn group_shape(&self) -> GroupShape<'_, Self>;
}

pub enum GroupShape<'a, E> {
    Reference(&'a str),
    Children(&'a [E]),
    Negated(&'a E),
    Leaf,
}

impl<E: GroupStructure> SourceGroups<E> {
    pub fn validate_depths(&mut self) -> Result<(), GroupError> {
        let mut heights = GroupHeights {
            pending: &self.pending,
            memo: HashMap::new(),
            visiting: HashSet::new(),
        };
        for name in self.pending.keys() {
            heights.height(GroupShape::Reference(name), 0)?;
        }
        self.depths = heights.memo;
        Ok(())
    }
}

struct GroupHeights<'a, E> {
    pending: &'a HashMap<String, E>,
    memo: HashMap<String, usize>,
    visiting: HashSet<&'a str>,
}

impl<'a, E: GroupStructure> GroupHeights<'a, E> {
    fn height(&mut self, shape: GroupShape<'a, E>, depth: usize) -> Result<usize, GroupError> {
        if depth > MAX_DEPTH {
            return Err(GroupError::NestingLimit);
        }
        let height = match shape {
            GroupShape::Reference(name) => self.reference_height(name, depth)?,
            GroupShape::Children(children) => {
                let mut max = 0;
                for child in children {
                    max = max.max(1 + self.height(child.group_shape(), depth + 1)?);
                }
                max
            }
            GroupShape::Negated(child) => 1 + self.height(child.group_shape(), depth + 1)?,
            GroupShape::Leaf => 0,
        };
        if depth + height > MAX_DEPTH {
            return Err(GroupError::NestingLimit);
        }
        Ok(height)
    }

    fn reference_height(&mut self, name: &'a str, depth: usize) -> Result<usize, GroupError> {
        if let Some(height) = self.memo.get(name) {
            return Ok(*height);
        }
        let Some(expression) = self.pending.get(name) else {
            return Ok(0);
        };
        if !self.visiting.insert(name) {
            return Err(GroupError::Cyclic(name.to_owned()));
        }
        let height = 1 + self.height(expression.group_shape(), depth + 1)?;
        self.visiting.remove(name);
        self.memo.insert(name.to_owned(), height);
        Ok(height)
    }
}

pub trait SourceGroupOwner<E: Project>: Effects<E, Error: From<GroupError>> {
    fn source_groups(&mut self) -> &mut SourceGroups<E>;

    fn group_context(error: Self::Error, name: &str) -> Self::Error;
}

pub fn resolve_group<E, T>(
    owner: &mut T,
    name: String,
    depth: usize,
    budget: &mut CompileBudget,
) -> Result<Arc<Predicate>, T::Error>
where
    E: Project,
    T: SourceGroupOwner<E>,
{
    let groups = owner.source_groups();
    if depth + groups.depths.get(&name).copied().unwrap_or(0) > MAX_DEPTH {
        return Err(CompileError::NestingLimit.into());
    }
    if groups.policies.contains(&name) {
        return Err(GroupError::ContainsPolicies(name).into());
    }
    if let Some(predicate) = groups.compiled(&name) {
        return Ok(predicate.clone());
    }
    if !groups.resolving.insert(name.clone()) {
        return Err(GroupError::Cyclic(name).into());
    }
    let Some(expression) = groups.pending.remove(&name) else {
        return Err(GroupError::Unknown(name).into());
    };
    let predicate = budget
        .visit_at_depth(expression, depth + 1, owner)
        .map_err(|error| T::group_context(error, &name))?;
    let groups = owner.source_groups();
    groups.resolving.remove(&name);
    groups.register_compiled(name, predicate.clone());
    Ok(predicate)
}
