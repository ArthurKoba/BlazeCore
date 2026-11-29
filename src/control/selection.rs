#[cfg(test)]
use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::Arc;

use blazecore_application::selection::{SelectionError, SelectionState};
use blazecore_domain::manual_selection::SelectionError as RuleError;
pub use blazecore_domain::manual_selection::{Choices, SelectorDefinition, SelectorDefinitions};
use parking_lot::RwLock;

use super::store::{ExplicitSelections, SelectionStore};

#[derive(Debug, Default)]
pub struct SelectionView {
    definitions: SelectorDefinitions,
    choices: RwLock<Arc<Choices>>,
    pub automatic: super::url_test::AutomaticGroups,
}

impl SelectionView {
    pub fn snapshot(&self) -> Arc<Choices> {
        self.choices.read().clone()
    }

    pub fn definitions(&self) -> &SelectorDefinitions {
        &self.definitions
    }

    fn publish_choices(&self, choices: Arc<Choices>) {
        let mut previous = self.choices.write();
        // Preserves the snapshot identity when effective choices have not changed.
        if **previous == *choices {
            return;
        }
        self.automatic.choices_changed();
        *previous = choices;
    }
}

pub struct SelectionOwner {
    state: SelectionState,
    store: Option<SelectionStore>,
    active: Arc<SelectionView>,
}

impl SelectionOwner {
    pub fn new(path: Option<&Path>) -> io::Result<Self> {
        let (store, explicit) = match path {
            Some(path) => {
                let (store, explicit) = SelectionStore::open(path)?;
                (Some(store), explicit)
            }
            None => (None, ExplicitSelections::new()),
        };
        Ok(Self {
            state: SelectionState::new(explicit),
            store,
            active: Arc::default(),
        })
    }

    pub fn prepare(&self, definitions: SelectorDefinitions) -> io::Result<Arc<SelectionView>> {
        let choices = self
            .state
            .prepare(&definitions, &self.store)
            .map_err(selection_error)?;
        Ok(Arc::new(SelectionView {
            choices: RwLock::new(Arc::new(choices)),
            definitions,
            automatic: Default::default(),
        }))
    }

    pub fn activate(&mut self, candidate: Arc<SelectionView>) -> io::Result<()> {
        self.reconcile(&candidate)?;
        let stale = candidate
            .definitions
            .iter()
            .filter(|(name, definition)| {
                self.state
                    .explicit()
                    .get(*name)
                    .is_some_and(|member| !definition.members.contains(member))
            })
            .count();
        if stale != 0 {
            log::warn!(
                "Ignoring {stale} saved selector choices whose members are no longer configured"
            );
        }
        self.active = candidate;
        Ok(())
    }

    pub fn reconcile(&self, candidate: &SelectionView) -> io::Result<()> {
        let choices = self
            .state
            .reconcile(&candidate.definitions, &self.store)
            .map_err(selection_error)?;
        candidate.publish_choices(Arc::new(choices));
        Ok(())
    }

    pub fn select(&mut self, group: &str, member: &str) -> io::Result<()> {
        let choices = self
            .state
            .select(&self.active.definitions, group, member, &mut self.store)
            .map_err(selection_error)?;
        self.active.publish_choices(Arc::new(choices));
        Ok(())
    }
}

fn selection_error(error: SelectionError<io::Error>) -> io::Error {
    match error {
        SelectionError::Rule(RuleError::UnknownSelector) => {
            io::Error::new(io::ErrorKind::NotFound, "selector does not exist")
        }
        SelectionError::Rule(RuleError::UnknownMember) => io::Error::new(
            io::ErrorKind::InvalidInput,
            "member does not belong to selector",
        ),
        SelectionError::Rule(RuleError::InvalidDefinition) => io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid selector name, membership, or default",
        ),
        SelectionError::Persistence(error) => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definitions(default: &str) -> SelectorDefinitions {
        BTreeMap::from([(
            "outbound".into(),
            SelectorDefinition {
                members: vec!["east".into(), "west".into()],
                default: Some(default.into()),
            },
        )])
    }

    #[test]
    fn no_op_selection_and_reconciliation_preserve_snapshot_identity() {
        let mut owner = SelectionOwner::new(None).unwrap();
        let view = owner.prepare(definitions("east")).unwrap();
        owner.activate(view.clone()).unwrap();
        let snapshot = view.snapshot();
        owner.select("outbound", "east").unwrap();
        assert!(Arc::ptr_eq(&snapshot, &view.snapshot()));
        owner.reconcile(&view).unwrap();
        assert!(Arc::ptr_eq(&snapshot, &view.snapshot()));
        owner.select("outbound", "west").unwrap();
        assert!(!Arc::ptr_eq(&snapshot, &view.snapshot()));
        assert_eq!(snapshot["outbound"], "east");
    }

    #[test]
    fn defaults_remain_configuration_not_explicit_choices() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        let mut owner = SelectionOwner::new(Some(&path)).unwrap();
        let old = owner.prepare(definitions("east")).unwrap();
        owner.activate(old.clone()).unwrap();
        let new = owner.prepare(definitions("west")).unwrap();
        owner.activate(new.clone()).unwrap();
        assert_eq!(old.snapshot()["outbound"], "east");
        assert_eq!(new.snapshot()["outbound"], "west");
        assert!(!path.exists());
        owner.select("outbound", "west").unwrap();
        drop(owner);
        let owner = SelectionOwner::new(Some(&path)).unwrap();
        let restored = owner.prepare(definitions("east")).unwrap();
        assert_eq!(restored.snapshot()["outbound"], "west");
    }

    #[test]
    fn activation_reconciles_choices_acknowledged_during_preparation() {
        let mut owner = SelectionOwner::new(None).unwrap();
        let old = owner.prepare(definitions("east")).unwrap();
        owner.activate(old.clone()).unwrap();
        let candidate = owner.prepare(definitions("east")).unwrap();
        owner.select("outbound", "west").unwrap();
        owner.activate(candidate.clone()).unwrap();
        assert_eq!(candidate.snapshot()["outbound"], "west");
        owner.select("outbound", "east").unwrap();
        assert_eq!(old.snapshot()["outbound"], "west");
        assert_eq!(candidate.snapshot()["outbound"], "east");
    }

    #[test]
    fn removed_groups_keep_explicit_choices_without_reload_writes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        let mut owner = SelectionOwner::new(Some(&path)).unwrap();
        owner
            .activate(owner.prepare(definitions("east")).unwrap())
            .unwrap();
        owner.select("outbound", "west").unwrap();
        let before = std::fs::read(&path).unwrap();
        owner
            .activate(owner.prepare(BTreeMap::new()).unwrap())
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let restored = owner.prepare(definitions("east")).unwrap();
        owner.activate(restored.clone()).unwrap();
        assert_eq!(restored.snapshot()["outbound"], "west");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn removed_members_fall_back_without_overwriting_the_saved_choice() {
        for default in [None, Some("south")] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("cache.db");
            let mut owner = SelectionOwner::new(Some(&path)).unwrap();
            owner
                .activate(owner.prepare(definitions("east")).unwrap())
                .unwrap();
            owner.select("outbound", "west").unwrap();
            let saved = std::fs::read(&path).unwrap();

            let mut reduced = definitions("east");
            let group = reduced.get_mut("outbound").unwrap();
            group.members = vec!["north".into(), "south".into()];
            group.default = default.map(str::to_owned);
            let fallback = owner.prepare(reduced.clone()).unwrap();
            owner.activate(fallback.clone()).unwrap();
            assert_eq!(fallback.snapshot()["outbound"], default.unwrap_or("north"));
            assert_eq!(owner.state.explicit()["outbound"], "west");
            assert_eq!(std::fs::read(&path).unwrap(), saved);

            drop(owner);
            let mut owner = SelectionOwner::new(Some(&path)).unwrap();
            owner.activate(owner.prepare(reduced).unwrap()).unwrap();
            assert_eq!(
                owner.active.snapshot()["outbound"],
                default.unwrap_or("north")
            );
            let restored = owner.prepare(definitions("east")).unwrap();
            owner.activate(restored.clone()).unwrap();
            assert_eq!(restored.snapshot()["outbound"], "west");
            assert_eq!(std::fs::read(&path).unwrap(), saved);
        }
    }

    #[test]
    fn invalid_members_and_defaults_are_rejected() {
        let mut owner = SelectionOwner::new(None).unwrap();
        assert!(owner.prepare(definitions("missing")).is_err());
        owner
            .activate(owner.prepare(definitions("east")).unwrap())
            .unwrap();
        assert!(owner.select("outbound", "missing").is_err());
        assert_eq!(owner.active.snapshot()["outbound"], "east");
    }

    #[test]
    fn failed_save_never_publishes_and_same_choice_retry_rewrites() {
        use super::super::store::FailPoint;
        for fault in [
            FailPoint::Write,
            FailPoint::Rename,
            FailPoint::DirectorySync,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("cache.db");
            let mut owner = SelectionOwner::new(Some(&path)).unwrap();
            owner
                .activate(owner.prepare(definitions("east")).unwrap())
                .unwrap();
            owner.select("outbound", "east").unwrap();
            let snapshot = owner.active.snapshot();
            owner.store.as_mut().unwrap().fail_at = Some(fault);
            let error = owner.select("outbound", "west").unwrap_err();
            assert_eq!(
                error.to_string().contains("uncertain"),
                fault == FailPoint::DirectorySync
            );
            assert!(Arc::ptr_eq(&snapshot, &owner.active.snapshot()));
            assert_eq!(owner.active.snapshot()["outbound"], "east");
            assert_eq!(owner.state.explicit()["outbound"], "east");
            owner.select("outbound", "east").unwrap();
            drop(owner);
            let owner = SelectionOwner::new(Some(&path)).unwrap();
            assert_eq!(owner.state.explicit()["outbound"], "east");
        }
    }
}
