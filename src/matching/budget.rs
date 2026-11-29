use core::fmt;

pub const MAX_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 2_000_000;
pub const MAX_DEPTH: usize = 100;
pub const MAX_STRING_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetError {
    ByteCountOverflow,
    EntryCountOverflow,
    CompilationLimit,
    EvaluationLimit,
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ByteCountOverflow => "rule compilation budget overflow",
            Self::EntryCountOverflow => "rule count overflow",
            Self::CompilationLimit => "rule compilation budget exceeded",
            Self::EvaluationLimit => "expanded rule evaluation budget exceeded",
        })
    }
}

impl core::error::Error for BudgetError {}

/// Accounting available to source decoders.
pub trait Charge {
    fn charge(&mut self, bytes: usize, entries: usize) -> Result<(), BudgetError>;
}

#[derive(Debug, Default)]
pub struct CompileBudget {
    pub(crate) bytes: usize,
    entries: usize,
    evaluation_work: usize,
}

/// Parent counters held while a source is decoded and compiled.
#[must_use]
pub struct SourceBudget {
    bytes: usize,
    entries: usize,
    evaluation_work: usize,
}

impl CompileBudget {
    #[cfg(test)]
    pub(crate) fn charged_entries(&self) -> usize {
        self.entries
    }

    pub fn charged_bytes(&self) -> usize {
        self.bytes
    }

    pub fn begin_source(&mut self) -> SourceBudget {
        SourceBudget {
            bytes: self.bytes,
            entries: core::mem::take(&mut self.entries),
            evaluation_work: core::mem::take(&mut self.evaluation_work),
        }
    }

    pub fn begin_source_compile(&mut self) {
        self.entries = 0;
    }

    pub fn restore_source(&mut self, parent: SourceBudget) {
        self.bytes = parent.bytes;
        self.entries = parent.entries;
        self.evaluation_work = parent.evaluation_work;
    }

    pub(crate) fn charge_evaluation(&mut self, work: usize) -> Result<(), BudgetError> {
        self.evaluation_work = self.evaluation_work.saturating_add(work);
        if self.evaluation_work > MAX_ENTRIES {
            return Err(BudgetError::EvaluationLimit);
        }
        Ok(())
    }
}

impl Charge for CompileBudget {
    fn charge(&mut self, bytes: usize, entries: usize) -> Result<(), BudgetError> {
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or(BudgetError::ByteCountOverflow)?;
        self.entries = self
            .entries
            .checked_add(entries)
            .ok_or(BudgetError::EntryCountOverflow)?;
        if self.bytes > MAX_BYTES || self.entries > MAX_ENTRIES {
            return Err(BudgetError::CompilationLimit);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_budget_preserves_parent_and_releases_decode_scratch() {
        let mut budget = CompileBudget::default();
        budget.charge(4_096, 7).unwrap();
        budget.charge_evaluation(11).unwrap();
        for _ in 0..8 {
            let parent = budget.begin_source();
            assert_eq!(
                (budget.bytes, budget.entries, budget.evaluation_work),
                (4_096, 0, 0)
            );
            budget.charge(400 * 1024 * 1024, MAX_ENTRIES).unwrap();
            budget.charge_evaluation(13).unwrap();
            budget.begin_source_compile();
            assert_eq!((budget.entries, budget.evaluation_work), (0, 13));
            budget.restore_source(parent);
        }
        assert_eq!(
            (budget.bytes, budget.entries, budget.evaluation_work),
            (4_096, 7, 11)
        );
    }
}
