use super::*;

fn definitions() -> SelectorDefinitions {
    BTreeMap::from([(
        "route".into(),
        SelectorDefinition {
            members: vec!["east".into(), "west".into()],
            default: Some("west".into()),
        },
    )])
}

#[test]
fn explicit_default_and_first_member_have_ordered_precedence() {
    let mut definitions = definitions();
    let saved = BTreeMap::from([
        ("route".into(), "east".into()),
        ("removed".into(), "old".into()),
    ]);
    assert_eq!(effective(&definitions, &saved)["route"], "east");
    let stale = BTreeMap::from([("route".into(), "removed".into())]);
    assert_eq!(effective(&definitions, &stale)["route"], "west");
    definitions.get_mut("route").unwrap().default = None;
    assert_eq!(effective(&definitions, &stale)["route"], "east");
    assert!(!effective(&definitions, &saved).contains_key("removed"));
    assert_eq!(saved["removed"], "old");
}

#[test]
fn definitions_reject_empty_duplicate_invalid_members_and_defaults() {
    let mut candidates = Vec::new();
    for members in [vec![], vec!["east", "east"], vec!["east", "\n"]] {
        let mut definitions = definitions();
        definitions.get_mut("route").unwrap().members =
            members.into_iter().map(str::to_owned).collect();
        candidates.push(definitions);
    }
    let mut invalid_default = definitions();
    invalid_default.get_mut("route").unwrap().default = Some("missing".into());
    candidates.push(invalid_default);
    for definitions in candidates {
        assert_eq!(
            validate(&definitions),
            Err(SelectionError::InvalidDefinition)
        );
    }
}

#[test]
fn names_use_utf8_byte_limit_and_membership_errors_are_distinct() {
    assert!(valid_name(&"я".repeat(128)));
    assert!(!valid_name(&"я".repeat(129)));
    assert!(!valid_name(""));
    assert!(!valid_name("name\0suffix"));
    assert_eq!(
        validate_member(&definitions(), "absent", "east"),
        Err(SelectionError::UnknownSelector)
    );
    assert_eq!(
        validate_member(&definitions(), "route", "absent"),
        Err(SelectionError::UnknownMember)
    );
    assert_eq!(validate_member(&definitions(), "route", "east"), Ok(()));
}
