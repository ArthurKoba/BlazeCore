use std::num::NonZeroUsize;

/// Number of executor workers selected by the runtime composition root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WorkerCount(NonZeroUsize);

impl WorkerCount {
    pub(crate) const STANDALONE: Self = Self(NonZeroUsize::MIN);

    pub(crate) const fn new(workers: usize) -> Self {
        match NonZeroUsize::new(workers) {
            Some(workers) => Self(workers),
            None => Self::STANDALONE,
        }
    }

    pub(crate) const fn get(self) -> usize {
        self.0.get()
    }
}
