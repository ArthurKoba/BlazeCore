#[cfg(all(unix, feature = "wireguard"))]
use super::support::udp_echo;
use super::support::{Pair, exchange, target};
#[cfg(all(unix, feature = "wireguard"))]
use blazecore_test_support::wireguard::EchoTargets;
use blazecore_test_support::{socks5::Socks5UdpAssociation, wireguard::connect};
use serde_json::json;
#[cfg(all(unix, feature = "wireguard"))]
use std::sync::Arc;
use std::{io, time::Duration};
use tokio::time::timeout;
#[cfg(all(unix, feature = "wireguard"))]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Barrier, watch},
    task::JoinSet,
};

#[cfg(all(unix, feature = "wireguard"))]
#[tokio::test]
async fn tcp_and_udp_progress_together_through_direct_and_detoured_endpoints() -> io::Result<()> {
    timeout(Duration::from_secs(90), async {
        for detour in [false, true] {
            for ipv6 in [false, true] {
                let pair = Pair::start(detour, |_, _| {}).await?;
                let echo = EchoTargets::new(ipv6).await?;
                let barrier = Arc::new(Barrier::new(17));
                let (finished, stop) = watch::channel(false);
                let mut tcp = JoinSet::new();
                for id in 0..8u8 {
                    let mut stream = connect(pair.entry, target(ipv6, echo.tcp().port())).await?;
                    let barrier = barrier.clone();
                    let stop = stop.clone();
                    tcp.spawn(async move {
                        barrier.wait().await;
                        let mut count = 0;
                        while !*stop.borrow() {
                            exchange(&mut stream, &vec![id; 16 * 1024]).await?;
                            if !*stop.borrow() {
                                count += 1;
                            }
                        }
                        stream.shutdown().await?;
                        assert_eq!(stream.read(&mut [0]).await?, 0);
                        io::Result::Ok(count)
                    });
                }
                let mut udp = JoinSet::new();
                for id in 0..8u8 {
                    let association =
                        Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?;
                    let barrier = barrier.clone();
                    let destination = target(ipv6, echo.udp().port());
                    udp.spawn(async move {
                        barrier.wait().await;
                        let bytes = vec![id; 512];
                        for _ in 0..128 {
                            udp_echo(&association, destination, &bytes).await?;
                        }
                        io::Result::Ok(())
                    });
                }
                barrier.wait().await;
                while let Some(result) = udp.join_next().await {
                    result??;
                }
                finished.send(true).unwrap();
                while let Some(result) = tcp.join_next().await {
                    assert!(result?? > 0);
                }
            }
        }
        Ok(())
    })
    .await?
}

#[cfg(all(unix, feature = "wireguard"))]
#[tokio::test]
async fn stalled_tcp_reader_does_not_starve_udp_or_lose_buffered_data() -> io::Result<()> {
    timeout(Duration::from_secs(60), async {
        for detour in [false, true] {
            let pair = Pair::start(detour, |_, _| {}).await?;
            let echo = EchoTargets::new(false).await?;
            let mut stream = connect(pair.entry, target(false, echo.tcp().port())).await?;
            socket2::SockRef::from(&stream).set_recv_buffer_size(128 * 1024)?;
            socket2::SockRef::from(&stream).set_send_buffer_size(64 * 1024)?;
            let association = Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?;
            let bytes: Vec<_> = (0..8 * 1024 * 1024).map(|i| (i ^ (i >> 8)) as u8).collect();
            let (mut read, mut write) = stream.split();
            let send = write.write_all(&bytes);
            tokio::pin!(send);
            assert!(
                timeout(Duration::from_millis(250), &mut send)
                    .await
                    .is_err(),
                "writer did not backpressure"
            );
            for sequence in 0..64u8 {
                assert_eq!(
                    association
                        .send_to(target(false, echo.udp().port()), &[sequence; 1200])
                        .await?,
                    [sequence; 1200]
                );
            }
            let receive = async {
                let mut response = vec![0; bytes.len()];
                read.read_exact(&mut response).await?;
                assert_eq!(response, bytes);
                io::Result::Ok(())
            };
            timeout(Duration::from_secs(20), async {
                tokio::try_join!(send, receive)
            })
            .await??;
        }
        Ok(())
    })
    .await?
}

#[cfg(all(unix, feature = "wireguard"))]
#[tokio::test]
async fn udp_connection_burst_and_quota_release_preserve_service() -> io::Result<()> {
    timeout(Duration::from_secs(45), async {
        let echo = EchoTargets::new(false).await?;
        let pair = Pair::start(false, |_, _| {}).await?;
        let mut associations = Vec::new();
        for _ in 0..128 {
            associations.push(Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?);
        }
        let barrier = Arc::new(Barrier::new(128));
        let mut tasks = JoinSet::new();
        for (id, association) in associations.into_iter().enumerate() {
            let barrier = barrier.clone();
            let target = target(false, echo.udp().port());
            tasks.spawn(async move {
                barrier.wait().await;
                let bytes = (id as u64).to_be_bytes();
                udp_echo(&association, target, &bytes).await
            });
        }
        while let Some(result) = tasks.join_next().await {
            result??;
        }
        drop(pair);
        let pair = Pair::start(false, |_, client| {
            client["client_chains"][0]["protocol"]["resource_limits"] =
                json!({"max_tcp_connections": 1, "max_udp_sessions": 1});
        })
        .await?;
        let mut first = connect(pair.entry, target(false, echo.tcp().port())).await?;
        exchange(&mut first, b"admitted").await?;
        assert!(
            connect(pair.entry, target(false, echo.tcp().port()))
                .await
                .is_err()
        );
        exchange(&mut first, b"still admitted").await?;
        first.shutdown().await?;
        assert_eq!(first.read(&mut [0]).await?, 0);
        drop(first);
        let first = Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?;
        let second = Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?;
        let destination = target(false, echo.udp().port());
        assert_eq!(first.send_to(destination, b"first").await?, b"first");
        assert!(
            timeout(
                Duration::from_millis(250),
                second.send_to(destination, b"rejected")
            )
            .await
            .is_err()
        );
        assert_eq!(
            first.send_to(destination, b"still first").await?,
            b"still first"
        );
        drop(first);
        drop(second);
        timeout(Duration::from_secs(15), async {
            loop {
                if let Ok(mut stream) = connect(pair.entry, target(false, echo.tcp().port())).await
                {
                    exchange(&mut stream, b"reclaimed").await?;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            loop {
                let udp = Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?;
                if let Ok(Ok(bytes)) = timeout(
                    Duration::from_millis(250),
                    udp.send_to(destination, b"reclaimed"),
                )
                .await
                {
                    assert_eq!(bytes, b"reclaimed");
                    break;
                }
            }
            io::Result::Ok(())
        })
        .await??;
        Ok(())
    })
    .await?
}

#[cfg(windows)]
#[path = "../../support/windows_process_usage.rs"]
mod windows_process_usage;

mod loopback_benchmark {
    use super::*;
    use aws_lc_rs::digest::{Context, SHA256};
    use blazecore_test_support::{
        socks5::{SocksDestination, decode_udp_datagram, encode_udp_datagram},
        test_fixture::find_blazecore_binary,
        test_servers::{start_tcp_stream_echo_server, start_udp_echo_server_with_suffix},
    };
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use serde_json::Value;
    use std::{
        io::{Read, Write},
        net::SocketAddr,
        path::Path,
        time::Instant,
    };

    const ORDERS: [[bool; 2]; 2] = [[false, true], [true, false]];
    const WARMUP: usize = 4;
    const SAMPLES: usize = 128;
    const SEED: u64 = 0x0057_4741_5747;
    const TCP_BYTES: usize = 16 * 1024;
    const UDP_BYTES: usize = 512;
    const UDP_DEADLINE: Duration = Duration::from_millis(250);

    #[tokio::test]
    #[ignore = "opt-in WireGuard/AWG loopback measurement; use the same release harness and log settings for comparisons"]
    async fn portable_loopback_measurement() -> io::Result<()> {
        if !cfg!(all(feature = "wireguard", feature = "amneziawg")) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "paired loopback measurement requires the wireguard and amneziawg Cargo features",
            ));
        }
        report_metadata()?;
        let tcp = seeded_payloads(TCP_BYTES);
        let udp = seeded_payloads(UDP_BYTES);
        for (pair, profiles) in ORDERS.into_iter().enumerate() {
            let repetition = pair + 1;
            for (position, amnezia) in profiles.into_iter().enumerate() {
                let profile = profile_name(amnezia);
                let result = timeout(
                    Duration::from_secs(60),
                    trial(repetition, position + 1, profile, amnezia, &tcp, &udp),
                )
                .await;
                let result = result
                    .map_err(|_| io::Error::other("loopback trial exceeded 60 seconds"))
                    .and_then(|result| result);
                if let Err(error) = result {
                    write_record(json!({
                        "kind": "trial_error", "profile": profile, "repetition": repetition,
                        "position": position + 1,
                        "error": error.to_string(),
                    }))?;
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn profile_name(amnezia: bool) -> &'static str {
        if amnezia {
            "amneziawg-3.1"
        } else {
            "wireguard"
        }
    }

    fn report_metadata() -> io::Result<()> {
        let binary = find_blazecore_binary()?.canonicalize()?;
        let harness = std::env::current_exe()?.canonicalize()?;
        let lockfile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock");
        write_record(json!({
            "kind": "metadata",
            "workload": "portable-blazecore-socks5-loopback-ipv4",
            "binary": binary,
            "binary_sha256": sha256(&binary)?,
            "harness_sha256": sha256(&harness)?,
            "harness_lockfile_sha256": sha256(&lockfile)?,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "child_cpu_ticks_per_second": cpu_ticks_per_second()?,
            "rust_log": std::env::var("RUST_LOG").unwrap_or_else(|_| "debug".to_string()),
            "child_worker_threads": 2,
            "repetitions": ORDERS.len(),
            "profile_order": ORDERS.map(|pair| pair.map(profile_name)),
            "tunnel_backends": {"wireguard": "GotaTun", "amneziawg-3.1": "awgtun"},
            "resource_scope": "BlazeCore client and server children, sampled around phases after warmup",
            "child_allocator_metrics": null,
            "throughput_scope": "one copy of verified reply payload bytes per wall second",
            "warmup_per_phase": WARMUP,
            "transactions_per_phase": SAMPLES,
            "payload_seed": SEED,
            "tcp_payload_bytes": TCP_BYTES,
            "udp_payload_bytes": UDP_BYTES,
            "udp_reply_deadline_ms": UDP_DEADLINE.as_millis(),
        }))
    }

    fn write_record(row: Value) -> io::Result<()> {
        // Stage the full line before writing so status messages cannot split a record.
        let line = format!("wg_loopback {row}\n");
        io::stdout().lock().write_all(line.as_bytes())
    }

    fn sha256(path: &Path) -> io::Result<String> {
        use std::fmt::Write as _;
        let mut file = std::fs::File::open(path)?;
        let mut context = Context::new(&SHA256);
        let mut buffer = [0; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            context.update(&buffer[..read]);
        }
        let mut encoded = String::with_capacity(64);
        for byte in context.finish().as_ref() {
            write!(encoded, "{byte:02x}").unwrap();
        }
        Ok(encoded)
    }

    fn seeded_payloads(size: usize) -> Vec<Vec<u8>> {
        let mut rng = StdRng::seed_from_u64(SEED ^ size as u64);
        (0..WARMUP + SAMPLES)
            .map(|index| {
                let mut payload = vec![0; size];
                payload[..8].copy_from_slice(&(index as u64).to_le_bytes());
                rng.fill_bytes(&mut payload[8..]);
                payload
            })
            .collect()
    }

    async fn trial(
        repetition: usize,
        position: usize,
        profile: &str,
        amnezia: bool,
        tcp_payloads: &[Vec<u8>],
        udp_payloads: &[Vec<u8>],
    ) -> io::Result<()> {
        let pair = Pair::start(false, |server, client| configure(server, client, amnezia)).await?;
        let tcp_echo = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
        let udp_echo = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"").await?;
        let mut tcp = connect(pair.entry, target(false, tcp_echo.local_addr().port())).await?;
        let udp = Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?;
        let destination = target(false, udp_echo.local_addr().port());
        for (index, payload) in tcp_payloads[..WARMUP].iter().enumerate() {
            exchange(&mut tcp, payload).await?;
            warm_udp(&udp, destination, udp_payloads, index).await?;
        }

        report_phase(
            repetition,
            position,
            profile,
            "tcp",
            TCP_BYTES,
            &pair,
            tcp_samples(&mut tcp, &tcp_payloads[WARMUP..]),
        )
        .await?;
        report_phase(
            repetition,
            position,
            profile,
            "udp",
            UDP_BYTES,
            &pair,
            udp_samples(&udp, destination, udp_payloads),
        )
        .await
    }

    fn configure(server: &mut Value, client: &mut Value, amnezia: bool) {
        server["protocol"]["backend"] = json!("require_userspace");
        server["rules"] = json!([{
            "masks": "198.18.0.1/32", "action": "allow", "override_address": "127.0.0.1:0",
        }]);
        let protocol = &mut client["client_chains"][0]["protocol"];
        protocol["backend"] = json!("require_userspace");
        protocol["allowed_ips"] = json!(["198.18.0.1/32"]);
        #[cfg(not(feature = "amneziawg"))]
        let _ = amnezia;
        #[cfg(feature = "amneziawg")]
        if amnezia {
            let profile = super::super::amnezia_profile();
            server["protocol"]["amnezia"] = profile.clone();
            protocol["amnezia"] = profile;
        }
    }

    async fn warm_udp(
        socket: &Socks5UdpAssociation,
        destination: SocketAddr,
        payloads: &[Vec<u8>],
        index: usize,
    ) -> io::Result<()> {
        if udp_reply(socket, destination, payloads, index).await? {
            Ok(())
        } else {
            Err(io::Error::other("UDP warmup reply missed its deadline"))
        }
    }

    async fn tcp_samples(
        stream: &mut tokio::net::TcpStream,
        payloads: &[Vec<u8>],
    ) -> io::Result<Vec<Option<f64>>> {
        let mut samples = Vec::with_capacity(payloads.len());
        for payload in payloads {
            let started = Instant::now();
            exchange(stream, payload).await?;
            samples.push(Some(started.elapsed().as_secs_f64() * 1_000_000.0));
        }
        Ok(samples)
    }

    async fn udp_samples(
        socket: &Socks5UdpAssociation,
        destination: SocketAddr,
        payloads: &[Vec<u8>],
    ) -> io::Result<Vec<Option<f64>>> {
        let mut samples = Vec::with_capacity(SAMPLES);
        for index in WARMUP..payloads.len() {
            let started = Instant::now();
            let received = udp_reply(socket, destination, payloads, index).await?;
            samples.push(received.then(|| started.elapsed().as_secs_f64() * 1_000_000.0));
        }
        Ok(samples)
    }

    async fn udp_reply(
        association: &Socks5UdpAssociation,
        destination: SocketAddr,
        payloads: &[Vec<u8>],
        index: usize,
    ) -> io::Result<bool> {
        let socket = association.socket();
        let relay = association.relay_addr();
        let datagram = encode_udp_datagram(&SocksDestination::Ip(destination), &payloads[index])?;
        assert_eq!(socket.send_to(&datagram, relay).await?, datagram.len());
        let mut received = [0; 2048];
        let result = timeout(UDP_DEADLINE, async {
            loop {
                let (length, source) = socket.recv_from(&mut received).await?;
                if source != relay {
                    return Err(io::Error::other(
                        "UDP reply came from a different SOCKS relay",
                    ));
                }
                let payload = decode_udp_datagram(&received[..length])?;
                if payload == payloads[index].as_slice() {
                    return Ok(true);
                }
                // A verified earlier reply remains late and cannot consume this sample.
                if !payloads[..index]
                    .iter()
                    .any(|sent| payload == sent.as_slice())
                {
                    return Err(io::Error::other(
                        "UDP reply payload did not match a request",
                    ));
                }
            }
        })
        .await;
        result.unwrap_or(Ok(false))
    }

    async fn report_phase(
        repetition: usize,
        position: usize,
        profile: &str,
        transport: &str,
        payload_bytes: usize,
        pair: &Pair,
        run: impl Future<Output = io::Result<Vec<Option<f64>>>>,
    ) -> io::Result<()> {
        let before = child_usage(pair)?;
        let started = Instant::now();
        let samples = run.await?;
        let elapsed = started.elapsed().as_secs_f64();
        let after = child_usage(pair)?;
        assert_eq!(samples.len(), SAMPLES);
        assert!(elapsed > 0.0);

        let mut latencies: Vec<_> = samples.iter().flatten().copied().collect();
        latencies.sort_by(f64::total_cmp);
        let verified = latencies.len();
        let bytes = verified * payload_bytes;
        let percentile = |rank: usize| {
            (verified * rank)
                .div_ceil(100)
                .checked_sub(1)
                .map(|index| latencies[index])
        };
        write_record(json!({
            "kind": "sample", "repetition": repetition, "profile": profile, "transport": transport,
            "position": position,
            "phase_wall_seconds": elapsed,
            "reply_rtt_us": samples,
            "replies_verified": verified, "transactions_sent": SAMPLES,
            "reply_deadline_miss_fraction": (SAMPLES - verified) as f64 / SAMPLES as f64,
            "reply_rtt_p50_us": percentile(50),
            "reply_rtt_p99_us": percentile(99),
            "verified_reply_bytes": bytes,
            "goodput_bytes_per_second": bytes as f64 / elapsed,
            "child_usage_before": before, "child_usage_after": after,
        }))?;
        if verified == 0 {
            return Err(io::Error::other("no verified replies in measured phase"));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn child_usage(pair: &Pair) -> io::Result<Value> {
        use blazecore_test_support::measure::{process_cpu_ticks, process_usage};
        let [client, server] = pair.child_pids();
        let sample = |pid| -> io::Result<Value> {
            let usage = process_usage(pid)?;
            Ok(json!({
                "pid": pid, "rss_kib": usage.rss_kib, "open_fds": usage.fds,
                "cpu_ticks": process_cpu_ticks(pid)?,
            }))
        };
        Ok(json!({"client": sample(client)?, "server": sample(server)?}))
    }

    #[cfg(windows)]
    fn child_usage(pair: &Pair) -> io::Result<Value> {
        let [client, server] = pair.children();
        let sample = |child: &std::process::Child| -> io::Result<Value> {
            let usage = super::windows_process_usage::sample(child)?;
            Ok(json!({
                "pid": child.id(),
                "working_set_bytes": usage.working_set_bytes,
                "cpu_ticks": usage.user_100ns + usage.kernel_100ns,
            }))
        };
        Ok(json!({"client": sample(client)?, "server": sample(server)?}))
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    fn child_usage(_: &Pair) -> io::Result<Value> {
        Ok(Value::Null)
    }

    #[cfg(target_os = "linux")]
    fn cpu_ticks_per_second() -> io::Result<Option<u64>> {
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if ticks <= 0 {
            return Err(io::Error::other("Linux CPU clock ticks unavailable"));
        }
        Ok(Some(ticks as u64))
    }

    #[cfg(windows)]
    fn cpu_ticks_per_second() -> io::Result<Option<u64>> {
        Ok(Some(10_000_000))
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    fn cpu_ticks_per_second() -> io::Result<Option<u64>> {
        Ok(None)
    }
}
