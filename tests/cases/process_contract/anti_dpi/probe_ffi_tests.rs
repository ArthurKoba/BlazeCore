use std::{
    ffi::{CStr, c_char, c_void},
    net::{Ipv6Addr, SocketAddr},
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Notify, oneshot},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use super::{
    DISCOVERY_SSRC, DISCOVERY_TRAFFIC, EXPECTED_BODY_PREFIX, PROTECTED, QUIET_WINDOW,
    assert_single_discovery_quiet, forward_control, notify_probe_done, serve_gateway_event,
    serve_https_body_prefix, serve_probe, serve_single_discovery, start_proxy, tls_pair,
};

type CancelCallback = extern "C" fn(*mut c_void) -> bool;
type CallProbe = unsafe extern "C" fn(
    *const u8,
    usize,
    Option<CancelCallback>,
    *mut c_void,
    *mut *mut c_char,
) -> i32;
type FreeReport = unsafe extern "C" fn(*mut c_char);

struct ProbeApi {
    call: CallProbe,
    free: FreeReport,
    #[cfg(windows)]
    _library: LoadedLibrary,
}

#[cfg(windows)]
struct LoadedLibrary(windows_sys::Win32::Foundation::HMODULE);

#[cfg(windows)]
impl Drop for LoadedLibrary {
    fn drop(&mut self) {
        // This is the reference acquired by this test's LoadLibraryExW.
        unsafe { windows_sys::Win32::Foundation::FreeLibrary(self.0) };
    }
}

impl ProbeApi {
    #[cfg(windows)]
    fn load() -> Self {
        use std::{io, os::windows::ffi::OsStrExt};
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
            LoadLibraryExW,
        };

        let exe = std::env::current_exe().unwrap();
        let directory = exe.parent().unwrap().canonicalize().unwrap();
        let dll = directory
            .join("blazecore.dll")
            .canonicalize()
            .expect("the Cargo build must provide blazecore.dll beside this process test");
        assert_eq!(dll.parent(), Some(directory.as_path()));
        let wide: Vec<u16> = dll.as_os_str().encode_wide().chain([0]).collect();
        // Load the absolute companion DLL and search for dependencies only in its directory
        // and System32. The buffer remains valid for the call.
        let handle = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        assert!(
            !handle.is_null(),
            "load the native BlazeCore test DLL: {}",
            io::Error::last_os_error(),
        );
        let library = LoadedLibrary(handle);
        // These are the C ABI functions exported by the companion DLL. The worker keeps
        // the library loaded until all submitted calls and report frees have completed.
        let (call, free) = unsafe {
            let call = GetProcAddress(handle, c"blazecore_probe_outbound_json".as_ptr().cast())
                .expect("find blazecore_probe_outbound_json in the DLL");
            let free = GetProcAddress(
                handle,
                c"blazecore_free_outbound_probe_json".as_ptr().cast(),
            )
            .expect("find blazecore_free_outbound_probe_json in the DLL");
            (
                std::mem::transmute::<unsafe extern "system" fn() -> isize, CallProbe>(call),
                std::mem::transmute::<unsafe extern "system" fn() -> isize, FreeReport>(free),
            )
        };
        Self {
            call,
            free,
            _library: library,
        }
    }

    #[cfg(not(windows))]
    fn load() -> Self {
        Self {
            call: blazecore::ffi::blazecore_probe_outbound_json,
            free: blazecore::ffi::blazecore_free_outbound_probe_json,
        }
    }

    fn run(&self, request: &[u8], cancel: Option<&AtomicBool>) -> ProbeOutcome {
        let callback = cancel.map(|_| cancel_requested as CancelCallback);
        let context = cancel.map_or(ptr::null_mut(), |flag| {
            ptr::from_ref(flag).cast_mut().cast()
        });
        let sentinel = ptr::dangling_mut::<c_char>();
        let mut output = sentinel;
        // Input, cancellation state, and the writable output slot live throughout the call.
        let status = unsafe {
            (self.call)(
                request.as_ptr(),
                request.len(),
                callback,
                context,
                &mut output,
            )
        };
        let report = if status == 0 {
            assert!(!output.is_null() && output != sentinel);
            // Success returns an allocated NUL-terminated string owned by the caller.
            let bytes = unsafe { CStr::from_ptr(output) }.to_bytes().to_vec();
            unsafe { (self.free)(output) };
            Some(serde_json::from_slice(&bytes).unwrap())
        } else {
            assert!(output.is_null(), "status {status} left an output pointer");
            None
        };
        ProbeOutcome { status, report }
    }
}

extern "C" fn cancel_requested(context: *mut c_void) -> bool {
    // The test passes a borrowed AtomicBool held by this worker's active job.
    unsafe { context.cast::<AtomicBool>().as_ref() }
        .is_some_and(|flag| flag.load(Ordering::Acquire))
}

struct ProbeJob {
    request: Vec<u8>,
    cancel: Option<Arc<AtomicBool>>,
    result: oneshot::Sender<ProbeOutcome>,
}

struct ProbeOutcome {
    status: i32,
    report: Option<Value>,
}

fn start_probe_worker() -> (mpsc::Sender<ProbeJob>, std::thread::JoinHandle<()>) {
    let (jobs, pending) = mpsc::channel::<ProbeJob>();
    // The blocking C ABI owns its own temporary Tokio runtime.
    let worker = std::thread::spawn(move || {
        let api = ProbeApi::load();
        for job in pending {
            let result = api.run(&job.request, job.cancel.as_deref());
            let _ = job.result.send(result);
        }
    });
    (jobs, worker)
}

fn local_socks_route(socks: SocketAddr, origin: SocketAddr) -> Value {
    json!({
        "address": socks, "protocol": {"type": "socks"}, "sniff": false,
        "rules": [
            {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
             "override_address": origin},
            {"conditions": {"any_destination": true}, "action": "block"},
        ],
    })
}

fn https_request(socks: SocketAddr, origin: SocketAddr, ca: String) -> Value {
    json!({
        "schema_version": 1,
        "socks": socks,
        "timeout_ms": 8_000,
        "probe": {
            "kind": "http",
            "transport": "https",
            "target": format!("https://{PROTECTED}:{}/test?phase=anti-dpi", origin.port()),
            "get_body": true,
            "ca_pem": ca,
            "expected_body_prefix": EXPECTED_BODY_PREFIX,
        },
    })
}

fn submit(
    worker: &mpsc::Sender<ProbeJob>,
    request: &Value,
    cancel: Option<Arc<AtomicBool>>,
) -> oneshot::Receiver<ProbeOutcome> {
    let (result, receive) = oneshot::channel();
    assert!(
        worker
            .send(ProbeJob {
                request: serde_json::to_vec(request).unwrap(),
                cancel,
                result,
            })
            .is_ok(),
        "the C ABI worker stopped",
    );
    receive
}

async fn assert_preflight_is_local(worker: &mpsc::Sender<ProbeJob>, request: &Value) {
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut precancel = request.clone();
    precancel["socks"] = json!(trap.local_addr().unwrap());
    let mut invalid_schema = precancel.clone();
    invalid_schema["schema_version"] = json!(2);
    let mut invalid_ca = precancel.clone();
    invalid_ca["probe"]["ca_pem"] =
        json!("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n");

    for (input, cancel, expected) in [
        (&invalid_schema, None, 1),
        (&invalid_ca, None, 1),
        (&precancel, Some(Arc::new(AtomicBool::new(true))), 2),
    ] {
        let result = timeout(Duration::from_secs(3), submit(worker, input, cancel))
            .await
            .expect("C ABI preflight did not finish promptly")
            .unwrap();
        assert_eq!(result.status, expected);
        assert!(result.report.is_none());
    }
    assert!(
        timeout(QUIET_WINDOW, trap.accept()).await.is_err(),
        "an invalid or already cancelled probe connected to SOCKS",
    );
}

async fn assert_success(
    worker: &mpsc::Sender<ProbeJob>,
    origin: &TcpListener,
    tls: &TlsAcceptor,
    request: &Value,
) {
    let done = Notify::new();
    let (result, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            notify_probe_done(submit(worker, request, None), &done),
            serve_https_body_prefix(origin, tls, &done),
        )
    })
    .await
    .expect("the C ABI HTTPS GET did not finish");
    let result = result.unwrap();
    assert_eq!(result.status, 0);
    let report = result.report.unwrap();
    assert_eq!(report["transport"], "https");
    assert_eq!(report.as_object().unwrap().len(), 2);
    assert_https_sample(&report["sample"]);
    assert!(!report.to_string().contains(EXPECTED_BODY_PREFIX));
}

fn assert_https_sample(sample: &Value) {
    assert_eq!(sample["status"], 200);
    assert_eq!(sample["body_bytes"], EXPECTED_BODY_PREFIX.len());
    assert!(sample["error"].is_null());
    assert!(sample.get("failed_phase").is_none());
    assert!(sample.get("failure_reason").is_none());
    let traffic = &sample["socks_traffic"];
    assert!(traffic["tcp_sent_bytes"].as_u64().unwrap() > 0);
    assert!(traffic["tcp_received_bytes"].as_u64().unwrap() > 0);
    assert_eq!(traffic["udp_sent_bytes"], 0);
    assert_eq!(traffic["udp_received_bytes"], 0);
}

async fn accept_held_https_request(
    origin: &TcpListener,
    tls: &TlsAcceptor,
) -> TlsStream<TcpStream> {
    let (socket, _) = origin.accept().await.unwrap();
    let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    assert_eq!(line, "GET /test?phase=anti-dpi HTTP/1.1\r\n");
    loop {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            return stream.into_inner();
        }
    }
}

async fn assert_cancel_closes_peer(
    worker: &mpsc::Sender<ProbeJob>,
    origin: &TcpListener,
    tls: &TlsAcceptor,
    request: &Value,
) {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut result = submit(worker, request, Some(Arc::clone(&cancel)));
    let mut held = timeout(Duration::from_secs(5), async {
        tokio::select! {
            _held = accept_held_https_request(origin, tls) => _held,
            _ = &mut result => panic!("the probe returned before the origin received its GET"),
        }
    })
    .await
    .expect("the origin did not receive the C ABI probe request");

    cancel.store(true, Ordering::Release);
    let (result, bytes_before_eof) = timeout(Duration::from_secs(3), async {
        let mut trailing = Vec::new();
        let mut peer = held.get_mut().0.take(1024);
        tokio::join!(result, peer.read_to_end(&mut trailing))
    })
    .await
    .expect("the cancelled probe must return and close the origin TCP socket");
    let result = result.unwrap();
    assert_eq!(result.status, 2);
    assert!(result.report.is_none());
    // A close notification is allowed, but the raw origin TCP stream must reach EOF.
    assert!(bytes_before_eof.unwrap() < 1024);
}

#[tokio::test]
async fn anti_dpi_c_abi_probe_get_can_cancel_and_run_again() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let (_, tls, ca) = tls_pair();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = reservation.local_addr().unwrap();
    let (_directory, _process) = start_proxy(
        json!([local_socks_route(socks, origin_addr)]),
        [reservation],
    )
    .await;

    let request = https_request(socks, origin_addr, ca);
    let (jobs, worker) = start_probe_worker();

    assert_preflight_is_local(&jobs, &request).await;
    assert_success(&jobs, &origin, &tls, &request).await;
    assert_cancel_closes_peer(&jobs, &origin, &tls, &request).await;
    assert_success(&jobs, &origin, &tls, &request).await;
    assert!(timeout(QUIET_WINDOW, origin.accept()).await.is_err());

    drop(jobs);
    worker.join().unwrap();
}

async fn assert_duplicate_socks_rejected(
    worker: &mpsc::Sender<ProbeJob>,
    request: &Value,
    trap: &TcpListener,
    baseline_alias: SocketAddr,
) {
    let mut invalid = request.clone();
    invalid["baseline_socks"] = json!(baseline_alias);
    invalid["socks"] = json!(trap.local_addr().unwrap());
    let result = timeout(Duration::from_secs(3), submit(worker, &invalid, None))
        .await
        .expect("duplicate SOCKS endpoints were not rejected promptly")
        .unwrap();
    assert_eq!(result.status, 1);
    assert!(result.report.is_none());
    assert!(
        timeout(QUIET_WINDOW, trap.accept()).await.is_err(),
        "a duplicate route connected to SOCKS",
    );
}

async fn assert_comparison_success(
    worker: &mpsc::Sender<ProbeJob>,
    request: &Value,
    origins: &[TcpListener; 2],
    tls: &TlsAcceptor,
    strategy_front: TcpListener,
    strategy_socks: SocketAddr,
) {
    let [baseline, strategy] = origins;
    let mut result = submit(worker, request, None);
    let mut held = timeout(Duration::from_secs(5), async {
        tokio::select! {
            biased;
            _ = strategy_front.accept() => panic!("strategy dialed before the baseline request"),
            _ = &mut result => panic!("comparison returned before the baseline request"),
            _held = accept_held_https_request(baseline, tls) => _held,
        }
    })
    .await
    .expect("baseline did not receive its C ABI GET");
    tokio::select! {
        biased;
        _ = strategy_front.accept() => panic!("strategy dialed while the baseline response was held"),
        _ = &mut result => panic!("comparison returned while the baseline response was held"),
        () = tokio::time::sleep(QUIET_WINDOW) => {},
    }

    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{EXPECTED_BODY_PREFIX}",
        EXPECTED_BODY_PREFIX.len(),
    );
    let done = Notify::new();
    let (closed, forwarded_eof) = oneshot::channel();
    let (result, (), ()) = timeout(Duration::from_secs(8), async {
        held.write_all(response.as_bytes()).await.unwrap();
        held.flush().await.unwrap();
        tokio::join!(
            notify_probe_done(result, &done),
            serve_probe(strategy, tls, Some(EXPECTED_BODY_PREFIX.as_bytes()), &done),
            forward_control(strategy_front, strategy_socks, closed),
        )
    })
    .await
    .expect("the ordered C ABI comparison did not finish");
    forwarded_eof.await.unwrap();
    let report = comparison_report(result.unwrap(), "https");
    assert_https_sample(&report["baseline"]);
    assert_https_sample(&report["strategy"]);
    assert!(!report.to_string().contains(EXPECTED_BODY_PREFIX));
}

fn comparison_report(outcome: ProbeOutcome, transport: &str) -> Value {
    assert_eq!(outcome.status, 0);
    let report = outcome.report.unwrap();
    assert_eq!(report["transport"], transport);
    assert_eq!(report.as_object().unwrap().len(), 3);
    for arm in ["baseline", "strategy"] {
        assert!(report[arm].is_object());
    }
    report
}

async fn assert_discovery_comparison(worker: &mpsc::Sender<ProbeJob>) {
    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let baseline_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let strategy_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = baseline_relay.local_addr().unwrap();
    let request = json!({
        "schema_version": 1,
        "baseline_socks": baseline.local_addr().unwrap(),
        "socks": strategy.local_addr().unwrap(),
        "probe": {"kind": "discord_discovery", "target": target, "ssrc": DISCOVERY_SSRC},
    });
    let (result, (), ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            submit(worker, &request, None),
            serve_single_discovery(&baseline, &baseline_relay, target),
            serve_single_discovery(&strategy, &strategy_relay, target),
        )
    })
    .await
    .expect("C ABI Discovery comparison did not finish");
    let report = comparison_report(result.unwrap(), "discord_discovery");
    for arm in ["baseline", "strategy"] {
        let sample = &report[arm];
        assert_eq!(sample["reachable"], true);
        assert!(sample["error"].is_null());
        assert_eq!(sample["socks_traffic"], json!(DISCOVERY_TRAFFIC));
    }
    tokio::join!(
        assert_single_discovery_quiet(&baseline, &baseline_relay),
        assert_single_discovery_quiet(&strategy, &strategy_relay),
    );
}

async fn assert_gateway_comparison(
    worker: &mpsc::Sender<ProbeJob>,
    origins: &[TcpListener; 2],
    tls: &TlsAcceptor,
    socks: [SocketAddr; 2],
    ca: &Value,
) {
    const PATH: &str = "/gateway?v=10&encoding=json";
    let authority = format!("{PROTECTED}:{}", origins[0].local_addr().unwrap().port());
    let request = json!({
        "schema_version": 1,
        "baseline_socks": socks[0],
        "socks": socks[1],
        "probe": {"kind": "discord_gateway", "target": format!("wss://{authority}{PATH}"), "ca_pem": ca},
    });
    let hello = |interval| json!({"op": 10, "d": {"heartbeat_interval": interval}}).to_string();
    let (result, (), ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            submit(worker, &request, None),
            serve_gateway_event(&origins[0], tls, &authority, PATH, hello(41_250), false),
            serve_gateway_event(&origins[1], tls, &authority, PATH, hello(42_000), true),
        )
    })
    .await
    .expect("C ABI Gateway comparison did not finish");
    let report = comparison_report(result.unwrap(), "discord_gateway");
    for (arm, interval) in [("baseline", 41_250), ("strategy", 42_000)] {
        let sample = &report[arm];
        assert_eq!(sample["status"], 101);
        assert_eq!(sample["reachable"], true);
        assert_eq!(sample["heartbeat_interval_ms"], interval);
        assert!(sample["error"].is_null());
    }
}

#[tokio::test]
async fn anti_dpi_c_abi_probe_comparison_orders_routes_and_cancels_baseline() {
    let origins = [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    let [baseline_origin, strategy_origin] = origins
        .each_ref()
        .map(|origin| origin.local_addr().unwrap());
    let (_, tls, ca) = tls_pair();
    let reserve = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let reservations = [reserve(), reserve()];
    let [baseline_socks, strategy_socks] = reservations
        .each_ref()
        .map(|socks| socks.local_addr().unwrap());
    let (_directory, _process) = start_proxy(
        json!([
            local_socks_route(baseline_socks, baseline_origin),
            local_socks_route(strategy_socks, strategy_origin),
        ]),
        reservations,
    )
    .await;

    let strategy_front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut request = https_request(strategy_front.local_addr().unwrap(), baseline_origin, ca);
    request["baseline_socks"] = json!(baseline_socks);
    let (jobs, worker) = start_probe_worker();

    let duplicate = TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert_duplicate_socks_rejected(&jobs, &request, &duplicate, duplicate.local_addr().unwrap())
        .await;
    if let Ok(duplicate) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await {
        let SocketAddr::V6(mut alias) = duplicate.local_addr().unwrap() else {
            unreachable!("the fixture owns an IPv6 listener");
        };
        alias.set_scope_id(1);
        assert_duplicate_socks_rejected(&jobs, &request, &duplicate, alias.into()).await;
    }

    assert_comparison_success(
        &jobs,
        &request,
        &origins,
        &tls,
        strategy_front,
        strategy_socks,
    )
    .await;

    let unstarted_strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    request["socks"] = json!(unstarted_strategy.local_addr().unwrap());
    tokio::select! {
        biased;
        _ = unstarted_strategy.accept() => panic!("a cancelled comparison dialed the strategy SOCKS endpoint"),
        () = assert_cancel_closes_peer(&jobs, &origins[0], &tls, &request) => {},
    }
    assert!(
        timeout(QUIET_WINDOW, unstarted_strategy.accept())
            .await
            .is_err(),
        "strategy dialed after the baseline was cancelled",
    );
    assert_discovery_comparison(&jobs).await;
    assert_gateway_comparison(
        &jobs,
        &origins,
        &tls,
        [baseline_socks, strategy_socks],
        &request["probe"]["ca_pem"],
    )
    .await;
    drop(jobs);
    worker.join().unwrap();
}
