use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

pub(super) struct Window {
    stat: PathBuf,
    start: Counters,
    ticks_per_second: u64,
}

impl Window {
    pub(super) fn start() -> io::Result<Option<Self>> {
        let Some(pid) = env::var_os("BLAZECORE_BENCH_CORE_PID") else {
            return Ok(None);
        };
        let pid = pid
            .to_str()
            .and_then(|pid| pid.parse::<u32>().ok())
            .filter(|&pid| pid > 1)
            .ok_or_else(|| io::Error::other("invalid benchmark core PID"))?;
        // sysconf reports the unit Linux uses for CPU time in /proc/<pid>/stat.
        let ticks_per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if ticks_per_second <= 0 {
            return Err(io::Error::other("could not read benchmark CPU tick rate"));
        }
        let stat = PathBuf::from(format!("/proc/{pid}/stat"));
        let start = Counters::read(&stat)?;
        Ok(Some(Self {
            stat,
            start,
            ticks_per_second: ticks_per_second as u64,
        }))
    }

    pub(super) fn finish(self) -> io::Result<Value> {
        let end = Counters::read(&self.stat)?;
        if self.start.identity != end.identity
            || self.start.user > end.user
            || self.start.system > end.system
        {
            return Err(io::Error::other(
                "benchmark core process changed during measurement",
            ));
        }
        Ok(json!({
            "ticks_per_second": self.ticks_per_second,
            "user_ticks_start": self.start.user,
            "user_ticks_end": end.user,
            "system_ticks_start": self.start.system,
            "system_ticks_end": end.system,
        }))
    }
}

struct Counters {
    user: u64,
    system: u64,
    identity: u64,
}

impl Counters {
    fn read(path: &Path) -> io::Result<Self> {
        let malformed = || io::Error::other("invalid benchmark core process stat");
        let stat = fs::read_to_string(path)?;
        let (_, fields) = stat.rsplit_once(") ").ok_or_else(malformed)?;
        // After pid and comm, utime and stime are the twelfth and thirteenth fields.
        let mut fields = fields.split_ascii_whitespace().skip(11);
        let tick = |field: Option<&str>| {
            field
                .and_then(|field| field.parse().ok())
                .ok_or_else(malformed)
        };
        Ok(Self {
            user: tick(fields.next())?,
            system: tick(fields.next())?,
            identity: tick(fields.nth(6))?, // starttime
        })
    }
}
