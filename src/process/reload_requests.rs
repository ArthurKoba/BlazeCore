use tokio::sync::oneshot;

pub(crate) struct Request {
    pub expected_generation: u64,
    pub reply: oneshot::Sender<Outcome>,
}

pub(crate) enum Outcome {
    Applied(u64),
    Rejected,
    Stale,
}
