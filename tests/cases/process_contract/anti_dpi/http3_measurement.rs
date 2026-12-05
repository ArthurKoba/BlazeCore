use std::{
    net::{SocketAddr, TcpListener},
    time::{Duration, Instant},
};

use blazecore::anti_dpi_probe::{ProbeRequest, Sample, SocksTraffic, Transport, compare};
use serde_json::{Value, json};
use tokio::sync::Notify;

use super::super::diagnostics::{SECRET, connections_snapshot_after_close};
use super::process_usage::sample;
use super::{PROTECTED, Process, Reply, origin, serve_probe};

const WARMUP_GETS: usize = 8;
const MEASURED_GETS: usize = 128;
const BODY: &[u8] = b"data";

#[tokio::test]
#[ignore = "manual Windows loopback HTTP/3 resource measurement"]
async fn anti_dpi_measure_http3_quic_repeat_on_windows() {
    let (origin, ca) = origin();
    for pair in 1..=4 {
        for profiled in [pair % 2 == 0, pair % 2 != 0] {
            let result = measure_block(&origin, ca.as_bytes(), profiled).await;
            println!(
                "{}",
                json!({
                    "pair": pair,
                    "mode": if profiled { "quic_initial_repeat" } else { "direct" },
                    "sample": result,
                })
            );
        }
    }
}

async fn measure_block(endpoint: &quinn::Endpoint, ca: &[u8], profiled: bool) -> Value {
    let origin_addr = endpoint.local_addr().unwrap();
    let reservations = [(); 3].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let [baseline, strategy, controller] =
        reservations.each_ref().map(|tcp| tcp.local_addr().unwrap());
    let directory = tempfile::tempdir().unwrap();
    let config_file = directory.path().join("stand.yaml");
    std::fs::write(
        &config_file,
        stand(baseline, strategy, controller, origin_addr, profiled).to_string(),
    )
    .unwrap();
    drop(reservations);
    let mut process = Process::start(&config_file, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let target = format!(
        "https://{PROTECTED}:{}/test?phase=http3",
        origin_addr.port()
    );
    let request = || ProbeRequest {
        target: &target,
        baseline,
        strategy,
        transport: Transport::Http3,
        get_body: true,
        ca_pem: Some(ca),
    };
    for _ in 0..WARMUP_GETS / 2 {
        probe_pair(endpoint, request()).await;
    }
    let repeats_before = repeats(&connections_snapshot_after_close(controller).await);
    let start_usage = sample(&process.child).unwrap();
    let start = Instant::now();
    let mut peak_working_set = start_usage.working_set_bytes;
    let mut working_set_samples = 1;
    let mut totals = Samples::default();
    for pair in 1..=MEASURED_GETS / 2 {
        for probe in probe_pair(endpoint, request()).await {
            totals.add(probe);
        }
        if pair % 8 == 0 && pair < MEASURED_GETS / 2 {
            peak_working_set =
                peak_working_set.max(sample(&process.child).unwrap().working_set_bytes);
            working_set_samples += 1;
        }
    }
    let elapsed = start.elapsed();
    let end_usage = sample(&process.child).unwrap();
    peak_working_set = peak_working_set.max(end_usage.working_set_bytes);
    working_set_samples += 1;
    let repeats_after = repeats(&connections_snapshot_after_close(controller).await);
    let datagrams = repeats_after.0 - repeats_before.0;
    let payload_bytes = repeats_after.1 - repeats_before.1;
    assert_eq!(datagrams > 0, profiled);
    assert_eq!(payload_bytes > 0, profiled);
    let pid = process.child.id();
    process.stop(false);

    totals.elapsed_ms.sort_unstable();
    assert_eq!(totals.elapsed_ms.len(), MEASURED_GETS);
    json!({
        "pid": pid,
        "workers": 1,
        "warmup_gets": WARMUP_GETS,
        "successful_gets": MEASURED_GETS,
        "body_bytes_per_get": BODY.len(),
        "wall_ms": elapsed.as_secs_f64() * 1000.0,
        "user_100ns_delta": end_usage.user_100ns - start_usage.user_100ns,
        "kernel_100ns_delta": end_usage.kernel_100ns - start_usage.kernel_100ns,
        "working_set_bytes_start": start_usage.working_set_bytes,
        "working_set_bytes_end": end_usage.working_set_bytes,
        "working_set_bytes_sampled_max": peak_working_set,
        "working_set_sample_count": working_set_samples,
        "get_elapsed_ms_p50": totals.elapsed_ms[(MEASURED_GETS * 50).div_ceil(100) - 1],
        "get_elapsed_ms_p95": totals.elapsed_ms[(MEASURED_GETS * 95).div_ceil(100) - 1],
        "socks_traffic": totals.traffic,
        "repeat_datagrams": datagrams,
        "repeat_payload_bytes": payload_bytes,
    })
}

fn stand(
    baseline: SocketAddr,
    strategy: SocketAddr,
    controller: SocketAddr,
    origin: SocketAddr,
    profiled: bool,
) -> Value {
    let mut rule = json!({
        "conditions": {"all": [{"network": "udp"}, {"domain": [PROTECTED]}]},
        "client_chain": "direct",
        "override_address": origin,
    });
    if profiled {
        rule["anti_dpi"] = json!("repeat");
    }
    let listener = |address| {
        json!({
            "address": address, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [rule, {"conditions": {"any_destination": true}, "action": "block"}],
        })
    };
    json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": {"strategy": "quic_initial_repeat"}}}},
        {"clash_api_address": controller, "secret": SECRET},
        listener(baseline),
        listener(strategy),
    ])
}

async fn probe_pair(endpoint: &quinn::Endpoint, request: ProbeRequest<'_>) -> [Sample; 2] {
    let baseline_done = Notify::new();
    let strategy_done = Notify::new();
    let probe = async {
        let report = compare(request).await;
        baseline_done.notify_one();
        strategy_done.notify_one();
        report.unwrap()
    };
    let (report, (), ()) = tokio::time::timeout(Duration::from_secs(12), async {
        tokio::join!(
            probe,
            serve_probe(endpoint, Reply::Get(Some(BODY)), &baseline_done),
            serve_probe(endpoint, Reply::Get(Some(BODY)), &strategy_done),
        )
    })
    .await
    .expect("a local HTTP/3 comparison did not finish");
    assert_eq!(report.transport, Transport::Http3);
    let samples = [report.baseline, report.strategy];
    for probe in &samples {
        assert!(probe.reachable(), "{probe:?}");
        assert_eq!(probe.status, Some(200));
        assert_eq!(probe.body_bytes, Some(BODY.len()));
        assert!(probe.socks_traffic.tcp_sent_bytes > 0);
        assert!(probe.socks_traffic.tcp_received_bytes > 0);
        assert!(probe.socks_traffic.udp_sent_bytes > 0);
        assert!(probe.socks_traffic.udp_received_bytes > 0);
    }
    samples
}

fn repeats(snapshot: &Value) -> (u64, u64) {
    snapshot.get("blazecoreUdpRepeats").map_or((0, 0), |value| {
        (
            value["datagrams"].as_u64().unwrap(),
            value["payloadBytes"].as_u64().unwrap(),
        )
    })
}

#[derive(Default)]
struct Samples {
    elapsed_ms: Vec<u64>,
    traffic: SocksTraffic,
}

impl Samples {
    fn add(&mut self, probe: Sample) {
        self.elapsed_ms.push(probe.elapsed_ms);
        self.traffic.tcp_sent_bytes += probe.socks_traffic.tcp_sent_bytes;
        self.traffic.tcp_received_bytes += probe.socks_traffic.tcp_received_bytes;
        self.traffic.udp_sent_bytes += probe.socks_traffic.udp_sent_bytes;
        self.traffic.udp_received_bytes += probe.socks_traffic.udp_received_bytes;
    }
}
