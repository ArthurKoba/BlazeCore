use std::{future::Future, io, time::Duration};
use tokio::time::Instant;

#[derive(Clone, Copy)]
pub(crate) struct Deadline {
    end: Instant,
    message: &'static str,
}
impl Deadline {
    pub(crate) fn after(duration: Duration, message: &'static str) -> Self {
        Self {
            end: Instant::now() + duration,
            message,
        }
    }
    pub(crate) async fn run<T>(self, future: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        tokio::time::timeout_at(self.end, future)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, PhaseTimeout(self.message)))?
    }
}
#[derive(Debug)]
struct PhaseTimeout(&'static str);
impl std::fmt::Display for PhaseTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for PhaseTimeout {}
pub(crate) fn is_phase_timeout(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|error| error.is::<PhaseTimeout>())
}
