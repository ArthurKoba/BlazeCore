use std::io;
use std::sync::Arc;
use std::time::SystemTime;

use parking_lot::RwLock;
use rustls::pki_types::UnixTime;
use rustls::time_provider::TimeProvider;

use super::Clock;

/// Stable time source for the services of one running core.
#[derive(Debug, Default)]
pub(crate) struct RuntimeClock {
    current: RwLock<Option<Arc<Publication>>>,
}

impl RuntimeClock {
    pub(crate) fn now(&self) -> io::Result<SystemTime> {
        let raw = SystemTime::now();
        match self.current.read().as_ref() {
            Some(current) => current.sample.at(raw),
            None => Ok(raw),
        }
    }

    pub(crate) fn unix_seconds(&self) -> io::Result<u64> {
        Ok(self
            .now()?
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs())
    }

    pub(crate) fn time_provider(self: &Arc<Self>) -> Arc<dyn TimeProvider> {
        self.clone()
    }

    pub(crate) fn publish(self: &Arc<Self>, sample: Arc<Clock>) -> Published {
        // Reload may reuse the previous sample, but each start owns its publication.
        let publication = Arc::new(Publication { sample });
        *self.current.write() = Some(publication.clone());
        Published {
            runtime: self.clone(),
            publication,
        }
    }
}

impl TimeProvider for RuntimeClock {
    fn current_time(&self) -> Option<UnixTime> {
        let since_epoch = self
            .now()
            .ok()?
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?;
        Some(UnixTime::since_unix_epoch(since_epoch))
    }
}

#[derive(Debug)]
struct Publication {
    sample: Arc<Clock>,
}

pub(crate) struct Published {
    runtime: Arc<RuntimeClock>,
    publication: Arc<Publication>,
}

impl Drop for Published {
    fn drop(&mut self) {
        let mut current = self.runtime.current.write();
        if current
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &self.publication))
        {
            *current = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_updates_only_its_runtime_and_existing_time_providers() {
        let runtime = Arc::new(RuntimeClock::default());
        let independent = Arc::new(RuntimeClock::default());
        let provider = runtime.time_provider();
        let independent_provider = independent.time_provider();
        let sample = Arc::new(Clock::default());
        let original = runtime.publish(sample.clone());

        sample.set_offset(600_000_000).unwrap();
        let replacement = runtime.publish(sample.clone());
        drop(original);
        assert!(
            runtime
                .unix_seconds()
                .unwrap()
                .abs_diff(independent.unix_seconds().unwrap() + 600)
                <= 1
        );
        assert!(
            provider
                .current_time()
                .unwrap()
                .as_secs()
                .abs_diff(independent_provider.current_time().unwrap().as_secs() + 600)
                <= 1
        );

        drop(replacement);
        assert!(
            provider
                .current_time()
                .unwrap()
                .as_secs()
                .abs_diff(independent_provider.current_time().unwrap().as_secs())
                <= 1
        );
    }
}
