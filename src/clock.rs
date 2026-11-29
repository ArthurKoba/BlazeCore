use std::io;
#[cfg(test)]
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use crate::atomic::AtomicI64;
mod runtime;

pub(crate) use runtime::{Published, RuntimeClock};

#[derive(Debug, Default)]
pub(crate) struct Clock {
    offset_micros: AtomicI64,
}

impl Clock {
    fn at(&self, raw: SystemTime) -> io::Result<SystemTime> {
        apply(raw, self.offset_micros.load(Ordering::Relaxed))
    }

    pub(crate) fn set_offset(&self, offset_micros: i64) -> io::Result<()> {
        apply(SystemTime::now(), offset_micros)?
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(io::Error::other)?;
        self.offset_micros.store(offset_micros, Ordering::Relaxed);
        Ok(())
    }

    pub(crate) fn copy_offset_from(&self, previous: &Self) {
        self.offset_micros.store(
            previous.offset_micros.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
    }
}

fn apply(raw: SystemTime, offset_micros: i64) -> io::Result<SystemTime> {
    let duration = Duration::from_micros(offset_micros.unsigned_abs());
    let corrected = if offset_micros < 0 {
        raw.checked_sub(duration)
    } else {
        raw.checked_add(duration)
    };
    corrected.ok_or_else(|| io::Error::other("application clock is out of range"))
}

#[cfg(test)]
pub(crate) fn test_offset(runtime: &Arc<RuntimeClock>, offset_micros: i64) -> Published {
    let clock = Arc::new(Clock::default());
    clock.set_offset(offset_micros).unwrap();
    runtime.publish(clock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_correction_and_epoch_boundaries() {
        let epoch = SystemTime::UNIX_EPOCH;
        assert_eq!(apply(epoch, 0).unwrap(), epoch);
        assert_eq!(apply(epoch, 1).unwrap(), epoch + Duration::from_micros(1));
        assert_eq!(apply(epoch, -1).unwrap(), epoch - Duration::from_micros(1));
        let clock = Clock::default();
        clock.offset_micros.store(-1, Ordering::Relaxed);
        assert!(clock.at(epoch).unwrap().duration_since(epoch).is_err());
        assert_eq!(
            apply(epoch + Duration::from_secs(1), -1_000_000).unwrap(),
            epoch
        );
        assert!(clock.set_offset(i64::MIN).is_err());
        assert_eq!(clock.at(epoch).unwrap(), epoch - Duration::from_micros(1));
        if let Some(limit) = epoch.checked_add(Duration::new(i64::MAX as u64, 999_999_999)) {
            assert!(apply(limit, 1).is_err());
        }
    }
}
