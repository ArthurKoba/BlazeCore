//! Manual selector membership and effective-choice rules.
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone)]
pub struct SelectorDefinition {
    pub members: Vec<String>,
    pub default: Option<String>,
}

pub type SelectorDefinitions = BTreeMap<String, SelectorDefinition>;
pub type Choices = BTreeMap<String, String>;
pub type ExplicitSelections = BTreeMap<String, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionError {
    InvalidDefinition,
    UnknownSelector,
    UnknownMember,
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control)
}

pub fn validate(definitions: &SelectorDefinitions) -> Result<(), SelectionError> {
    for (name, definition) in definitions {
        validate_definition(name, definition)?;
    }
    Ok(())
}

fn validate_definition(name: &str, definition: &SelectorDefinition) -> Result<(), SelectionError> {
    let mut members = HashSet::new();
    let invalid = !valid_name(name)
        || definition.members.is_empty()
        || definition
            .members
            .iter()
            .any(|member| !valid_name(member) || !members.insert(member))
        || definition
            .default
            .as_ref()
            .is_some_and(|value| !members.contains(value));
    if invalid {
        Err(SelectionError::InvalidDefinition)
    } else {
        Ok(())
    }
}

pub fn validate_member(
    definitions: &SelectorDefinitions,
    group: &str,
    member: &str,
) -> Result<(), SelectionError> {
    let definition = definitions
        .get(group)
        .ok_or(SelectionError::UnknownSelector)?;
    if definition.members.iter().any(|name| name == member) {
        Ok(())
    } else {
        Err(SelectionError::UnknownMember)
    }
}

/// Definitions must have passed validation before effective choices are calculated.
pub fn effective(definitions: &SelectorDefinitions, explicit: &ExplicitSelections) -> Choices {
    definitions
        .iter()
        .map(|(name, definition)| {
            let selected = explicit
                .get(name)
                .filter(|value| definition.members.contains(value))
                .or(definition.default.as_ref())
                .unwrap_or(&definition.members[0]);
            (name.clone(), selected.clone())
        })
        .collect()
}

#[cfg(test)]
mod tests;
