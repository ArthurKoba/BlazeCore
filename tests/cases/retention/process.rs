use super::*;
use blazecore_test_support::measure::settle;
use blazecore_test_support::test_servers::start_tcp_stream_echo_server;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const CLEANUP: Duration = Duration::from_secs(5);

#[path = "quic.rs"]
mod quic;

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    tasks: usize,
    fds: Option<usize>,
    connections: usize,
    streams: usize,
    quic_bytes: usize,
}

fn sample(resources: &Arc<resources::ResourceScope>) -> Snapshot {
    let resources = resources.snapshot();
    #[cfg(target_os = "linux")]
    let fds = Some(
        blazecore_test_support::measure::process_usage(std::process::id())
            .unwrap()
            .fds,
    );
    #[cfg(not(target_os = "linux"))]
    let fds = None;
    Snapshot {
        tasks: tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks(),
        fds,
        connections: resources.connections.active,
        streams: resources.streams.active,
        quic_bytes: resources.quic_buffer_bytes.active,
    }
}

async fn restored(label: &str, expected: &Snapshot, resources: &Arc<resources::ResourceScope>) {
    let actual = settle(
        label,
        CLEANUP,
        || sample(resources),
        |value| value == expected,
    )
    .await;
    #[cfg(target_os = "linux")]
    let rss = Some(
        blazecore_test_support::measure::process_usage(std::process::id())
            .unwrap()
            .rss_kib,
    );
    #[cfg(not(target_os = "linux"))]
    let rss: Option<usize> = None;
    println!("state={label} {actual:?} rss_kib={rss:?} (informational)");
}

async fn connect(port: u16) -> TcpStream {
    timeout(CLEANUP, TcpStream::connect(("127.0.0.1", port)))
        .await
        .unwrap()
        .unwrap()
}

async fn echo(stream: &mut TcpStream, cycle: usize) {
    let bytes = format!("retention-cycle-{cycle:04}\0exact-payload");
    timeout(CLEANUP, async {
        stream.write_all(bytes.as_bytes()).await.unwrap();
        let mut reply = vec![0; bytes.len()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, bytes.as_bytes());
    })
    .await
    .unwrap();
}

async fn closed(stream: &mut TcpStream) {
    let result = timeout(CLEANUP, stream.read(&mut [0]))
        .await
        .expect("peer did not close within cleanup deadline");
    match result {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("expected EOF/reset, got {other:?}"),
    }
}

#[test]
fn repeated_setup_cancellation_reload_and_owner_drop_restore_resources() {
    // Process tasks and /proc/self/fd cannot be measured alongside other libtests.
    const NAME: &str = "process::retention_tests::repeated_setup_cancellation_reload_and_owner_drop_restore_resources";
    if std::env::var_os("BLAZECORE_RETENTION_CHILD").is_none() {
        blazecore_test_support::isolated::run_isolated(NAME, "BLAZECORE_RETENTION_CHILD", "1");
        return;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async { timeout(Duration::from_secs(90), exercise()).await.unwrap() });
}

async fn exercise() {
    let resources = resources::test_support::new_scope(Default::default());
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("retention.json");
    let paths = [path.to_str().unwrap().to_owned()];
    let echo_server = start_tcp_stream_echo_server("0.0.0.0", 0).await.unwrap();
    let forward_reservation = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let socks_reservation = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let forward = forward_reservation.local_addr().unwrap().port();
    let socks = socks_reservation.local_addr().unwrap().port();
    let occupied = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    drop((forward_reservation, socks_reservation));
    let config = serde_json::json!([
        {"global_settings": {"reload_grace_secs": 1, "max_connections": 4, "max_streams": 4}},
        {"address": format!("0.0.0.0:{forward}"), "protocol": {"type": "forward", "target": format!("127.0.0.1:{}", echo_server.local_addr().port())}},
        {"address": format!("0.0.0.0:{socks}"), "protocol": {"type": "socks"}}
    ]);
    let baseline = sample(&resources);
    assert_eq!(baseline.connections, 0);
    assert_eq!(baseline.streams, 0);
    assert_eq!(baseline.quic_bytes, 0);
    println!("cycles=12 grace_secs=1 cleanup_secs=5 baseline={baseline:?}");
    for cycle in 0..12 {
        reject_partial_start(&paths, &config, &occupied, &baseline, &resources).await;

        std::fs::write(&path, config.to_string()).unwrap();
        let mut prepared = prepare_retention(&paths, None, &resources).await.unwrap();
        let mut running = RunningServers::default();
        running.start(&mut prepared).await.unwrap();
        let idle = sample(&resources);
        check_rejected_and_cancelled_handshakes(socks, &idle, &resources).await;

        let ports = [forward, socks];
        let candidate = reload_with_live_work(
            &paths,
            prepared,
            &mut running,
            ports,
            cycle,
            &idle,
            &resources,
        )
        .await;
        drop_owner_with_live_work(running, candidate, ports, cycle, &baseline, &resources).await;
    }
    quic::exercise(&baseline, &resources).await;
}

async fn reject_partial_start(
    paths: &[String],
    config: &serde_json::Value,
    occupied: &std::net::TcpListener,
    baseline: &Snapshot,
    resources: &Arc<resources::ResourceScope>,
) {
    let mut invalid = config.clone();
    invalid.as_array_mut().unwrap().push(serde_json::json!({
        "address": occupied.local_addr().unwrap().to_string(), "protocol": {"type": "socks"}
    }));
    std::fs::write(&paths[0], invalid.to_string()).unwrap();
    let mut prepared = prepare_retention(paths, None, resources).await.unwrap();
    let mut running = RunningServers::default();
    assert_eq!(
        running.start(&mut prepared).await.unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    drop((running, prepared));
    restored("failed_partial_start", baseline, resources).await;
}

async fn check_rejected_and_cancelled_handshakes(
    socks: u16,
    idle: &Snapshot,
    resources: &Arc<resources::ResourceScope>,
) {
    for _ in 0..4 {
        let mut rejected = connect(socks).await;
        rejected.write_all(&[0]).await.unwrap();
        closed(&mut rejected).await;
        drop(rejected);
        restored("failed_handshake", idle, resources).await;

        let mut cancelled = connect(socks).await;
        cancelled.write_all(&[5]).await.unwrap();
        settle(
            "stalled handshake admitted",
            CLEANUP,
            || sample(resources),
            |s| s.connections == 1 && s.streams == 1,
        )
        .await;
        drop(cancelled);
        restored("cancelled_handshake", idle, resources).await;
    }
}

async fn open_live_sessions(
    [forward, socks]: [u16; 2],
    cycle: usize,
    label: &str,
    resources: &Arc<resources::ResourceScope>,
) -> (TcpStream, TcpStream) {
    let mut live = connect(forward).await;
    echo(&mut live, cycle).await;
    let mut stalled = connect(socks).await;
    stalled.write_all(&[5]).await.unwrap();
    settle(
        label,
        CLEANUP,
        || sample(resources),
        |s| s.connections == 2 && s.streams == 2,
    )
    .await;
    (live, stalled)
}

async fn reload_with_live_work(
    paths: &[String],
    mut prepared: PreparedServers,
    running: &mut RunningServers,
    ports: [u16; 2],
    cycle: usize,
    idle: &Snapshot,
    resources: &Arc<resources::ResourceScope>,
) -> PreparedServers {
    let (mut live, mut stalled) =
        open_live_sessions(ports, cycle, "live and stalled sessions", resources).await;
    let mut candidate = prepare_retention(paths, Some(&prepared), resources)
        .await
        .unwrap();
    candidate.tcp =
        TcpListeners::prepare(&candidate.validated.configs, &prepared.tcp, &[]).unwrap();
    running.stop().await;
    prepared.tcp.retain_shared(&candidate.tcp);
    running.start(&mut candidate).await.unwrap();
    candidate.tcp.activate();
    drop(prepared);
    echo(&mut live, cycle).await;
    let mut replacement = connect(ports[0]).await;
    echo(&mut replacement, cycle + 1).await;
    drop(replacement);
    closed(&mut live).await;
    closed(&mut stalled).await;
    drop((live, stalled));
    restored("reload_drained", idle, resources).await;
    candidate
}

async fn drop_owner_with_live_work(
    running: RunningServers,
    candidate: PreparedServers,
    ports: [u16; 2],
    cycle: usize,
    baseline: &Snapshot,
    resources: &Arc<resources::ResourceScope>,
) {
    let (mut live, mut stalled) =
        open_live_sessions(ports, cycle, "owner has active work", resources).await;
    drop((running, candidate));
    closed(&mut live).await;
    closed(&mut stalled).await;
    drop((live, stalled));
    restored("owner_destroyed", baseline, resources).await;
    // SO_REUSEADDR allows TCP TIME_WAIT, not another live listener.
    for port in ports {
        drop(crate::socket_util::new_tcp_listener(([0, 0, 0, 0], port).into(), 128, None).unwrap());
    }
}

async fn prepare_retention(
    paths: &[String],
    previous: Option<&PreparedServers>,
    resources: &Arc<resources::ResourceScope>,
) -> io::Result<PreparedServers> {
    let security = previous.map_or_else(
        || {
            crate::tcp::tcp_server_handler_factory::ServerSecurity::new(Arc::new(
                crate::clock::RuntimeClock::default(),
            ))
        },
        |previous| previous.security.clone(),
    );
    prepare_tracking(
        paths,
        config::load_config_files(paths).await?,
        previous.map(|previous| &previous.dns),
        None,
        &mut |_, _, _| {},
        &mut None,
        PreparationServices {
            browser: previous.map_or(&Dialer::Native, |previous| &previous.browser),
            egress: previous.map_or(&EgressSockets::Standalone, |previous| &previous.egress),
            security: &security,
            network: &crate::desktop::NetworkSession::default(),
            resources,
            workers: previous.map_or(WorkerCount::STANDALONE, |previous| previous.workers),
        },
    )
    .await
}
