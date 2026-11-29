//! Protocol-neutral setup reply checkpoints and phase classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReplyCheckpoint {
    #[default]
    Pending,
    Committed,
}
impl ReplyCheckpoint {
    /// Commit before attempting the first reply write, including partial failures.
    pub fn commit(&mut self) {
        *self = Self::Committed;
    }
    pub fn may_fail(self) -> bool {
        self == Self::Pending
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupPhase {
    Route,
    Connect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteBudgetStart {
    BeforePrepare,
    AfterEarlyAck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Forward,
    LocalDns,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupStage {
    Prepare,
    EarlyAck,
    Inspect,
    Evaluate,
    Connect,
    FinalAck,
    InitialData,
    FailureReply,
}

#[cfg(test)]
mod tests;
