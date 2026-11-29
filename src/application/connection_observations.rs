//! Bounded setup observations and runtime traffic and memory sampling.

use core::time::Duration;

#[derive(Debug, Default)]
pub struct TrafficSampler {
    upload_total: u64,
    download_total: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TrafficSample {
    pub upload_rate: u64,
    pub download_rate: u64,
    pub upload_total: u64,
    pub download_total: u64,
}

impl TrafficSampler {
    pub fn sample(
        &mut self,
        upload_total: u64,
        download_total: u64,
        elapsed: Duration,
    ) -> TrafficSample {
        let elapsed = elapsed.as_secs_f64();
        let sample = TrafficSample {
            upload_rate: (upload_total.saturating_sub(self.upload_total) as f64 / elapsed) as u64,
            download_rate: (download_total.saturating_sub(self.download_total) as f64 / elapsed)
                as u64,
            upload_total,
            download_total,
        };
        self.upload_total = upload_total;
        self.download_total = download_total;
        sample
    }
}

#[derive(Debug, Default)]
pub struct RssSampler {
    last_bytes: u64,
    failed: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RssSample {
    pub bytes: u64,
    pub entered_failure: bool,
}

impl RssSampler {
    pub fn sample(&mut self, bytes: Option<u64>) -> RssSample {
        if let Some(bytes) = bytes {
            self.last_bytes = bytes;
        }
        let was_failed = core::mem::replace(&mut self.failed, bytes.is_none());
        RssSample {
            bytes: self.last_bytes,
            entered_failure: self.failed && !was_failed,
        }
    }
}

pub const MAX_SETUP_OBSERVATIONS: usize = 32;

#[derive(Debug)]
pub struct SetupObservations<T> {
    retained: Vec<T>,
    omitted: u64,
}

impl<T> Default for SetupObservations<T> {
    fn default() -> Self {
        Self {
            retained: Vec::with_capacity(MAX_SETUP_OBSERVATIONS),
            omitted: 0,
        }
    }
}

impl<T> SetupObservations<T> {
    pub fn record(&mut self, observation: impl FnOnce() -> T) {
        if self.retained.len() == MAX_SETUP_OBSERVATIONS {
            self.omitted = self.omitted.saturating_add(1);
        } else {
            self.retained.push(observation());
        }
    }

    pub fn snapshot(&self) -> (&[T], u64) {
        (&self.retained, self.omitted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_and_rss_samples_advance_across_resets_and_read_failures() {
        let mut traffic = TrafficSampler::default();
        for (upload_total, download_total, elapsed, upload_rate, download_rate) in [
            (90, 21, Duration::from_millis(1500), 60, 14),
            (5, 23, Duration::from_millis(400), 0, 5),
            (10, 0, Duration::from_secs(2), 2, 0),
            (10, 1, Duration::ZERO, 0, u64::MAX),
            (14, 3, Duration::from_secs(2), 2, 1),
        ] {
            assert_eq!(
                traffic.sample(upload_total, download_total, elapsed),
                TrafficSample {
                    upload_rate,
                    download_rate,
                    upload_total,
                    download_total,
                }
            );
        }

        let mut rss = RssSampler::default();
        for (reading, bytes, entered_failure) in [
            (None, 0, true),
            (None, 0, false),
            (Some(64), 64, false),
            (None, 64, true),
            (None, 64, false),
            (Some(0), 0, false),
            (None, 0, true),
        ] {
            assert_eq!(
                rss.sample(reading),
                RssSample {
                    bytes,
                    entered_failure,
                }
            );
        }
    }
}
