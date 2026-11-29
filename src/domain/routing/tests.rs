use super::*;

#[test]
fn identities_and_short_circuit_preserve_lazy_evaluation() {
    assert_eq!(Outcome::any(std::iter::empty()), Outcome::Miss);
    assert_eq!(Outcome::all(std::iter::empty()), Outcome::Match);
    let unreachable = || panic!("evaluated after decisive outcome");
    assert_eq!(
        Outcome::any(std::iter::once(Outcome::Match).chain(std::iter::once_with(unreachable))),
        Outcome::Match
    );
    assert_eq!(
        Outcome::all(std::iter::once(Outcome::Miss).chain(std::iter::once_with(unreachable))),
        Outcome::Miss
    );
}

#[test]
fn unavailable_truth_is_not_false_and_resolution_permission_combines_with_or() {
    use Outcome::*;
    for unknown in [
        Unknown { may_resolve: false },
        Unknown { may_resolve: true },
    ] {
        assert_eq!(unknown.negate(), unknown);
        assert_eq!(Outcome::any([unknown, Match].into_iter()), Match);
        assert_eq!(Outcome::all([unknown, Miss].into_iter()), Miss);
        assert_eq!(Outcome::all([unknown, Match].into_iter()), unknown);
        assert_eq!(Outcome::any([unknown, Miss].into_iter()), unknown);
    }
    for and in [false, true] {
        assert_eq!(
            Outcome::combine(
                [
                    Unknown { may_resolve: false },
                    Unknown { may_resolve: true }
                ]
                .into_iter(),
                and
            ),
            Unknown { may_resolve: true }
        );
    }
    assert_eq!(Match.negate(), Miss);
    assert_eq!(Miss.negate(), Match);
}

#[test]
fn rule_steps_resolve_only_permitted_unknown_and_select_only_matches() {
    for no_resolve in [false, true] {
        assert_eq!(
            RuleEvaluation {
                outcome: Outcome::Match,
                no_resolve
            }
            .step(),
            RuleStep::Select
        );
        assert_eq!(
            RuleEvaluation {
                outcome: Outcome::Miss,
                no_resolve
            }
            .step(),
            RuleStep::Skip
        );
        assert_eq!(
            RuleEvaluation {
                outcome: Outcome::Unknown { may_resolve: false },
                no_resolve
            }
            .step(),
            RuleStep::Skip
        );
    }
    assert_eq!(
        RuleEvaluation {
            outcome: Outcome::Unknown { may_resolve: true },
            no_resolve: true
        }
        .step(),
        RuleStep::Skip
    );
    assert_eq!(
        RuleEvaluation {
            outcome: Outcome::Unknown { may_resolve: true },
            no_resolve: false
        }
        .step(),
        RuleStep::ResolveSameRule
    );
}
