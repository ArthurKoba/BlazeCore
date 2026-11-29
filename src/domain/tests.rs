use super::*;

fn policy() -> Policy {
    Policy {
        interval: Duration::from_secs(10),
        timeout: Duration::from_secs(1),
        tolerance: 50,
        lazy: true,
    }
}

fn members() -> Vec<String> {
    vec!["a".into(), "b".into()]
}

#[test]
fn freshness_includes_exact_ttl_and_excludes_next_tick() {
    let mut state = SelectionState::default();
    let start = Instant::now();
    assert_eq!(state.health(policy(), "a", start), Health::Unprobed);
    state.record_if_current("a", 0, Some(10), start);
    let boundary = start + Duration::from_secs(21);
    assert_eq!(state.health(policy(), "a", boundary), Health::Healthy);
    assert_eq!(
        state.health(policy(), "a", boundary + Duration::from_nanos(1)),
        Health::Stale
    );
    state.record_if_current("a", 0, None, boundary);
    assert_eq!(state.health(policy(), "a", boundary), Health::Dead);
}

#[test]
fn tolerance_is_inclusive_and_protocol_incumbents_are_independent() {
    let mut state = SelectionState::default();
    let now = Instant::now();
    let members = members();
    let both = HashSet::from(["a", "b"]);
    state.record_if_current("a", 0, Some(100), now);
    assert_eq!(
        state
            .choose(policy(), &members, &both, false, now)
            .as_deref(),
        Some("a")
    );
    state.record_if_current("b", 0, Some(50), now);
    assert_eq!(
        state
            .choose(policy(), &members, &both, true, now)
            .as_deref(),
        Some("b")
    );
    assert_eq!(
        state
            .choose(policy(), &members, &both, false, now)
            .as_deref(),
        Some("a")
    );
    state.record_if_current("b", 0, Some(49), now);
    assert_eq!(
        state
            .choose(policy(), &members, &both, false, now)
            .as_deref(),
        Some("b")
    );
}

#[test]
fn stable_order_fallback_dead_samples_and_eligibility_remain_distinct() {
    let mut state = SelectionState::default();
    let now = Instant::now();
    let members = members();
    let both = HashSet::from(["a", "b"]);
    assert_eq!(
        state
            .choose(policy(), &members, &both, false, now)
            .as_deref(),
        Some("a")
    );
    state.record_if_current("a", 0, None, now);
    state.record_if_current("b", 0, None, now);
    assert_eq!(
        state
            .choose(policy(), &members, &both, false, now)
            .as_deref(),
        Some("a")
    );
    assert_eq!(
        state
            .choose(policy(), &members, &HashSet::from(["b"]), false, now)
            .as_deref(),
        Some("b")
    );
    assert_eq!(
        state.peek(policy(), &members, &both, false, now).as_deref(),
        Some("b")
    );
    assert!(
        state
            .peek(policy(), &members, &HashSet::new(), false, now)
            .is_none()
    );
    state.record_if_current("a", 0, Some(10), now);
    state.record_if_current("b", 0, Some(10), now);
    assert_eq!(
        state.peek(policy(), &members, &both, true, now).as_deref(),
        Some("a")
    );
}

#[test]
fn observation_does_not_change_either_forwarding_incumbent() {
    let mut state = SelectionState::default();
    let now = Instant::now();
    let members = members();
    let both = HashSet::from(["a", "b"]);
    state.record_if_current("a", 0, Some(100), now);
    state.record_if_current("b", 0, Some(140), now);
    for udp in [false, true] {
        assert_eq!(
            state
                .peek(policy(), &members, &HashSet::from(["b"]), udp, now)
                .as_deref(),
            Some("b")
        );
        assert_eq!(state.incumbent[usize::from(udp)], None);
        assert_eq!(
            state.choose(policy(), &members, &both, udp, now).as_deref(),
            Some("a")
        );
        assert!(
            state
                .peek(policy(), &members, &HashSet::new(), udp, now)
                .is_none()
        );
        assert_eq!(state.incumbent[usize::from(udp)].as_deref(), Some("a"));
    }
}

#[test]
fn invalidation_fences_results_resets_selection_and_allows_immediate_check() {
    let mut state = SelectionState::default();
    let now = Instant::now();
    let members = members();
    let both = HashSet::from(["a", "b"]);
    state.record_if_current("b", 0, Some(1), now);
    assert_eq!(
        state
            .choose(policy(), &members, &both, false, now)
            .as_deref(),
        Some("b")
    );
    assert!(state.check_due(policy(), now));
    state.touch(true, now);
    state.choices_changed();
    state.record_if_current("b", 0, Some(1), now);
    assert_eq!(state.revision(), 1);
    assert_eq!(state.health(policy(), "b", now), Health::Unprobed);
    assert_eq!(
        state
            .choose(policy(), &members, &both, false, now)
            .as_deref(),
        Some("a")
    );
    assert!(state.check_due(policy(), now));
    state.record_if_current("b", 1, Some(1), now);
    assert_eq!(state.health(policy(), "b", now), Health::Healthy);
}

#[test]
fn lazy_interval_recheck_and_cancel_have_exact_deadlines() {
    let mut state = SelectionState::default();
    let start = Instant::now();
    assert!(state.check_due(policy(), start));
    let interval = start + policy().interval;
    assert!(!state.check_due(policy(), interval));
    state.touch(false, interval);
    assert!(state.check_due(policy(), interval));
    state.touch(true, interval);
    assert!(!state.check_due(policy(), interval + Duration::from_millis(999)));
    assert!(state.check_due(policy(), interval + Duration::from_secs(1)));
    assert!(!state.check_due(policy(), interval + Duration::from_secs(11)));
    state.cancel_check();
    assert!(state.check_due(policy(), interval + Duration::from_secs(11)));
}

#[test]
fn nonlazy_checks_repeat_without_activity_at_interval_boundary() {
    let mut state = SelectionState::default();
    let policy = Policy {
        lazy: false,
        ..policy()
    };
    let start = Instant::now();
    assert!(state.check_due(policy, start));
    assert!(!state.check_due(policy, start + policy.interval - Duration::from_nanos(1)));
    assert!(state.check_due(policy, start + policy.interval));
}
