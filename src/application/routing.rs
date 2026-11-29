//! First-match orchestration over caller-owned routing facts and resolution.
use std::future::Future;

use blazecore_domain::routing::{Outcome, RuleEvaluation, RuleStep};

pub trait RouteContext {
    type Error;

    fn rule_count(&self) -> usize;
    fn evaluate_rule(&mut self, index: usize) -> RuleEvaluation;
    fn resolve_target(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

pub async fn match_rule<C: RouteContext>(context: &mut C) -> Result<Option<usize>, C::Error> {
    for index in 0..context.rule_count() {
        let evaluation = context.evaluate_rule(index);
        match evaluation.step() {
            RuleStep::Select => return Ok(Some(index)),
            RuleStep::Skip => {}
            RuleStep::ResolveSameRule => {
                context.resolve_target().await?;
                let evaluation = context.evaluate_rule(index);
                debug_assert!(!matches!(evaluation.outcome, Outcome::Unknown { .. }));
                if evaluation.outcome == Outcome::Match {
                    return Ok(Some(index));
                }
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
