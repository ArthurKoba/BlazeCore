use super::*;
use std::collections::BTreeMap;

#[derive(Default)]
struct Persistence {
    saved: Vec<ExplicitSelections>,
    fail: bool,
}
impl SelectionPersistence for Persistence {
    type Error = &'static str;
    fn check_capacity(
        &self,
        _: &SelectorDefinitions,
        _: &ExplicitSelections,
    ) -> Result<(), Self::Error> {
        if self.fail { Err("capacity") } else { Ok(()) }
    }
    fn persist(&mut self, explicit: &ExplicitSelections) -> Result<(), Self::Error> {
        self.saved.push(explicit.clone());
        if self.fail { Err("write") } else { Ok(()) }
    }
}
fn definitions() -> SelectorDefinitions {
    BTreeMap::from([(
        "route".into(),
        manual_selection::SelectorDefinition {
            members: vec!["east".into(), "west".into()],
            default: None,
        },
    )])
}
#[test]
fn failed_persistence_preserves_explicit_and_retry_rewrites_same_choice() {
    let mut state = SelectionState::new(BTreeMap::from([("route".into(), "east".into())]));
    let mut persistence = Persistence {
        fail: true,
        ..Default::default()
    };
    assert_eq!(
        state.select(&definitions(), "route", "west", &mut persistence),
        Err(SelectionError::Persistence("write"))
    );
    assert_eq!(state.explicit()["route"], "east");
    assert_eq!(persistence.saved[0]["route"], "west");
    persistence.fail = false;
    assert_eq!(
        state
            .select(&definitions(), "route", "east", &mut persistence)
            .unwrap()["route"],
        "east"
    );
    assert_eq!(persistence.saved.len(), 2);
    assert_eq!(persistence.saved[1]["route"], "east");
}
#[test]
fn prepare_reconcile_preflight_without_writes_and_see_latest_selection() {
    let mut state = SelectionState::new(ExplicitSelections::new());
    let mut persistence = Persistence::default();
    let definitions = definitions();
    assert_eq!(
        state.prepare(&definitions, &persistence).unwrap()["route"],
        "east"
    );
    assert!(state.explicit().is_empty());
    assert!(persistence.saved.is_empty());
    state
        .select(&definitions, "route", "west", &mut persistence)
        .unwrap();
    assert_eq!(
        state.reconcile(&definitions, &persistence).unwrap()["route"],
        "west"
    );
    persistence.fail = true;
    assert_eq!(
        state.prepare(&definitions, &persistence),
        Err(SelectionError::Persistence("capacity"))
    );
    assert_eq!(persistence.saved.len(), 1);
}
#[test]
fn invalid_selection_never_reaches_persistence() {
    let mut state = SelectionState::new(ExplicitSelections::new());
    let mut persistence = Persistence::default();
    assert_eq!(
        state.select(&definitions(), "route", "absent", &mut persistence),
        Err(SelectionError::Rule(
            manual_selection::SelectionError::UnknownMember
        ))
    );
    assert!(persistence.saved.is_empty());
    assert!(state.explicit().is_empty());
}
