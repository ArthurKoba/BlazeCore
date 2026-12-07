use std::{
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use serde_json::json;
use tokio::time::{self, Instant};

use super::{probe_tcp, probe_udp};

#[cfg(target_os = "linux")]
#[path = "core_cpu.rs"]
mod core_cpu;

const MAX_WARMUP: usize = 16;
const MAX_SAMPLES: usize = 64;
const RUN_TIMEOUT: Duration = Duration::from_secs(15);
const TRANSACTION_TIMEOUT: Duration = Duration::from_secs(3);
const SUSTAINED_WINDOW: Duration = Duration::from_secs(10);
const MAX_SUSTAINED_SAMPLES: usize = 250_000;

pub(super) async fn run(
    mode: &str,
    source: IpAddr,
    peer: SocketAddr,
    warmup: usize,
    samples: usize,
) -> io::Result<()> {
    if !(1..=MAX_WARMUP).contains(&warmup) || !(1..=MAX_SAMPLES).contains(&samples) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "measurement requires 1–16 warmups and 1–64 samples",
        ));
    }
    let protocol = mode.strip_prefix("measure-").unwrap();
    let deadline = Instant::now() + RUN_TIMEOUT;
    for _ in 0..warmup {
        measure(protocol, source, peer, deadline).await?;
    }

    let mut failed = false;
    for seq in 1..=samples {
        let started = Instant::now();
        if started >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "measurement deadline expired",
            ));
        }
        let result = measure(protocol, source, peer, deadline).await;
        let elapsed_ns = started.elapsed().as_nanos() as u64;
        failed |= result.is_err();
        write_sample(seq, protocol, elapsed_ns, result)?;
    }
    if failed {
        return Err(io::Error::other(
            "one or more measured echo transactions failed",
        ));
    }
    Ok(())
}

pub(super) async fn sustain(
    mode: &str,
    source: IpAddr,
    peer: SocketAddr,
    warmup: usize,
) -> io::Result<()> {
    if !(1..=MAX_WARMUP).contains(&warmup) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sustained measurement requires 1–16 warmups",
        ));
    }
    let protocol = mode.strip_prefix("sustain-").unwrap();
    let warmup_deadline = Instant::now() + RUN_TIMEOUT;
    for _ in 0..warmup {
        measure(protocol, source, peer, warmup_deadline).await?;
    }

    let mut latencies = Vec::new();
    let mut verified_bytes = 0u64;
    #[cfg(target_os = "linux")]
    let cpu_window = core_cpu::Window::start()?;
    let started = Instant::now();
    let deadline = started + SUSTAINED_WINDOW;
    let mut window_cutoff = false;
    while Instant::now() < deadline {
        if latencies.len() == MAX_SUSTAINED_SAMPLES {
            return Err(io::Error::other(
                "sustained measurement exceeded the sample cap",
            ));
        }
        let transaction_start = Instant::now();
        let limit = (transaction_start + TRANSACTION_TIMEOUT).min(deadline);
        match time::timeout_at(limit, echo(protocol, source, peer)).await {
            Err(_) if limit == deadline => {
                window_cutoff = true;
                break;
            }
            result => {
                let bytes = result??;
                let completed = Instant::now();
                if completed >= deadline {
                    window_cutoff = true;
                    break;
                }
                verified_bytes += bytes as u64;
                latencies.push((completed - transaction_start).as_nanos() as u64);
            }
        }
    }
    let elapsed_ns = started.elapsed().as_nanos() as u64;
    #[cfg(target_os = "linux")]
    let cpu = cpu_window.map(core_cpu::Window::finish).transpose()?;
    #[cfg(not(target_os = "linux"))]
    let cpu = None::<serde_json::Value>;
    if latencies.is_empty() {
        return Err(io::Error::other(
            "no verified transactions in sustained measurement",
        ));
    }
    latencies.sort_unstable();
    // Nearest rank over every fully verified transaction in the measured window.
    let percentile = |p: usize| latencies[(latencies.len() * p).div_ceil(100) - 1];
    let mut row = json!({
        "protocol": protocol,
        "warmups": warmup,
        "verified_bytes": verified_bytes,
        "completed_transactions": latencies.len(),
        "elapsed_ns": elapsed_ns,
        "window_ns": SUSTAINED_WINDOW.as_nanos() as u64,
        "window_cutoff": window_cutoff,
        "latency_p50_ns": percentile(50),
        "latency_p95_ns": percentile(95),
        "latency_p99_ns": percentile(99),
        "outcome": "ok",
    });
    if let Some(cpu) = cpu {
        row["core_cpu"] = cpu;
    }
    writeln!(io::stdout().lock(), "{row}")
}

async fn measure(
    protocol: &str,
    source: IpAddr,
    peer: SocketAddr,
    deadline: Instant,
) -> io::Result<usize> {
    let limit = (Instant::now() + TRANSACTION_TIMEOUT).min(deadline);
    time::timeout_at(limit, echo(protocol, source, peer)).await?
}

async fn echo(protocol: &str, source: IpAddr, peer: SocketAddr) -> io::Result<usize> {
    match protocol {
        "tcp" => probe_tcp(source, peer).await,
        "udp" => probe_udp(source, peer).await,
        _ => Err(super::usage()),
    }
}

fn write_sample(
    seq: usize,
    protocol: &str,
    elapsed_ns: u64,
    result: io::Result<usize>,
) -> io::Result<()> {
    let (verified_bytes, error) = match result {
        Ok(bytes) => (bytes, None),
        Err(error) => (0, Some(error.to_string())),
    };
    let row = json!({
        "seq": seq,
        "protocol": protocol,
        "verified_bytes": verified_bytes,
        "elapsed_ns": elapsed_ns,
        "outcome": if error.is_some() { "error" } else { "ok" },
        "error": error,
    });
    writeln!(io::stdout().lock(), "{row}")
}
