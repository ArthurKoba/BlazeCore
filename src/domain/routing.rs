//! Three-valued predicate truth and ordered rule evaluation policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Match,
    Miss,
    Unknown { may_resolve: bool },
}

impl Outcome {
    pub fn any(values: impl Iterator<Item = Self>) -> Self {
        Self::combine(values, false)
    }

    pub fn all(values: impl Iterator<Item = Self>) -> Self {
        Self::combine(values, true)
    }

    pub fn negate(self) -> Self {
        match self {
            Self::Match => Self::Miss,
            Self::Miss => Self::Match,
            unknown => unknown,
        }
    }

    pub fn combine(values: impl Iterator<Item = Self>, and: bool) -> Self {
        let mut unknown = None;
        for value in values {
            match value {
                Self::Miss if and => return Self::Miss,
                Self::Match if !and => return Self::Match,
                Self::Unknown { may_resolve } => {
                    unknown = Some(unknown.unwrap_or(false) || may_resolve);
                }
                _ => {}
            }
        }
        unknown.map_or(if and { Self::Match } else { Self::Miss }, |may_resolve| {
            Self::Unknown { may_resolve }
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleEvaluation {
    pub outcome: Outcome,
    pub no_resolve: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleStep {
    Select,
    Skip,
    ResolveSameRule,
}

impl RuleEvaluation {
    pub fn step(self) -> RuleStep {
        match self.outcome {
            Outcome::Match => RuleStep::Select,
            Outcome::Unknown { may_resolve: true } if !self.no_resolve => RuleStep::ResolveSameRule,
            _ => RuleStep::Skip,
        }
    }
}

#[cfg(test)]
mod tests;
