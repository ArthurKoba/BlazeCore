use std::ffi::{CString, c_char, c_void};
use std::io;
use std::net::SocketAddr;
use std::panic::catch_unwind;
use std::ptr;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};

use crate::anti_dpi_probe::{
    DiscordDiscoveryProbeRequest, DiscordDiscoveryReport, DiscordGatewayProbeRequest,
    DiscordGatewayReport, HttpByteRange, HttpProbeOptions, ProbeRequest, Report as HttpReport,
    SingleDiscordDiscoveryProbeRequest, SingleDiscordDiscoveryReport,
    SingleDiscordGatewayProbeRequest, SingleDiscordGatewayReport, SingleProbeReport,
    SingleProbeRequest, Transport, compare_discord_discovery_with_timeout,
    compare_discord_gateway_with_timeout, compare_with_options, compare_with_range,
    probe_discord_discovery_with_timeout, probe_discord_gateway_with_timeout, probe_with_options,
    probe_with_range,
};
use crate::outbound_capabilities::OUTBOUND_PROBE_C_ABI_SCHEMA_VERSION;

const MAX_REQUEST_BYTES: usize = 128 * 1024;
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(20);

const OK: i32 = 0;
const INVALID_ARGUMENT: i32 = 1;
const CANCELED: i32 = 2;
const INTERNAL_FAILURE: i32 = 3;

/// Optional cancellation callback. Return true to cancel the current probe.
/// The callback runs on the calling thread, before network I/O and periodically while waiting.
/// It must return promptly and must not unwind or reenter the probe API.
pub type ProbeCancelCallback = Option<extern "C" fn(context: *mut c_void) -> bool>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema_version: u32,
    socks: SocketAddr,
    #[serde(default, deserialize_with = "present")]
    baseline_socks: Option<SocketAddr>,
    #[serde(default, deserialize_with = "present")]
    timeout_ms: Option<u64>,
    probe: Probe,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Probe {
    Http {
        #[serde(default)]
        transport: HttpTransport,
        target: String,
        #[serde(default)]
        get_body: bool,
        #[serde(default, deserialize_with = "present")]
        ca_pem: Option<String>,
        #[serde(default, deserialize_with = "present")]
        expected_body_prefix: Option<String>,
        #[serde(default, deserialize_with = "present")]
        range: Option<ByteRange>,
    },
    DiscordGateway {
        target: String,
        #[serde(default, deserialize_with = "present")]
        ca_pem: Option<String>,
    },
    DiscordDiscovery {
        target: SocketAddr,
        ssrc: u32,
    },
}

// Missing fields use serde defaults. Present fields must have the declared JSON type.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum HttpTransport {
    #[default]
    Https,
    Http2,
    Http3,
}

impl From<HttpTransport> for Transport {
    fn from(value: HttpTransport) -> Self {
        match value {
            HttpTransport::Https => Self::Https,
            HttpTransport::Http2 => Self::Http2,
            HttpTransport::Http3 => Self::Http3,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ByteRange {
    start: u64,
    end: u64,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Report {
    Http(SingleProbeReport),
    HttpComparison(HttpReport),
    DiscordGateway(SingleDiscordGatewayReport),
    DiscordGatewayComparison(DiscordGatewayReport),
    DiscordDiscovery(SingleDiscordDiscoveryReport),
    DiscordDiscoveryComparison(DiscordDiscoveryReport),
}

impl Request {
    async fn run(self) -> Result<Report, i32> {
        let timeout = self.timeout_ms.map_or_else(
            || HttpProbeOptions::default().timeout,
            Duration::from_millis,
        );
        let socks = self.socks;
        match (self.probe, self.baseline_socks) {
            (
                Probe::Http {
                    transport,
                    target,
                    get_body,
                    ca_pem,
                    expected_body_prefix,
                    range,
                },
                baseline,
            ) => {
                let request = SingleProbeRequest {
                    target: &target,
                    socks,
                    transport: transport.into(),
                    get_body,
                    ca_pem: ca_pem.as_deref().map(str::as_bytes),
                };
                let options = HttpProbeOptions {
                    timeout,
                    expected_body_prefix: expected_body_prefix.as_deref().map(str::as_bytes),
                };
                run_http(request, options, range, baseline).await
            }
            (Probe::DiscordGateway { target, ca_pem }, Some(baseline)) => {
                compare_discord_gateway_with_timeout(
                    DiscordGatewayProbeRequest {
                        target: &target,
                        baseline,
                        strategy: socks,
                        ca_pem: ca_pem.as_deref().map(str::as_bytes),
                    },
                    timeout,
                )
                .await
                .map(Report::DiscordGatewayComparison)
            }
            (Probe::DiscordGateway { target, ca_pem }, None) => probe_discord_gateway_with_timeout(
                SingleDiscordGatewayProbeRequest {
                    target: &target,
                    socks,
                    ca_pem: ca_pem.as_deref().map(str::as_bytes),
                },
                timeout,
            )
            .await
            .map(Report::DiscordGateway),
            (Probe::DiscordDiscovery { target, ssrc }, Some(baseline)) => {
                compare_discord_discovery_with_timeout(
                    DiscordDiscoveryProbeRequest {
                        target,
                        ssrc,
                        baseline,
                        strategy: socks,
                    },
                    timeout,
                )
                .await
                .map(Report::DiscordDiscoveryComparison)
            }
            (Probe::DiscordDiscovery { target, ssrc }, None) => {
                probe_discord_discovery_with_timeout(
                    SingleDiscordDiscoveryProbeRequest {
                        target,
                        socks,
                        ssrc,
                    },
                    timeout,
                )
                .await
                .map(Report::DiscordDiscovery)
            }
        }
        .map_err(preflight_status)
    }
}

async fn run_http(
    request: SingleProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
    range: Option<ByteRange>,
    baseline: Option<SocketAddr>,
) -> io::Result<Report> {
    let range = range
        .map(|range| HttpByteRange::new(range.start, range.end))
        .transpose()?;
    if let Some(baseline) = baseline {
        let comparison = ProbeRequest {
            baseline,
            strategy: request.socks,
            target: request.target,
            transport: request.transport,
            get_body: request.get_body,
            ca_pem: request.ca_pem,
        };
        let report = match range {
            Some(range) => compare_with_range(comparison, options, range).await,
            None => compare_with_options(comparison, options).await,
        };
        return report.map(Report::HttpComparison);
    }
    let report = match range {
        Some(range) => probe_with_range(request, options, range).await,
        None => probe_with_options(request, options).await,
    };
    report.map(Report::Http)
}

fn preflight_status(error: io::Error) -> i32 {
    if matches!(
        error.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
    ) {
        INVALID_ARGUMENT
    } else {
        INTERNAL_FAILURE
    }
}

/// Run a single probe or compare two routes from length-delimited UTF-8 JSON (up to 128 KiB).
/// A `baseline_socks` address selects comparison mode. The baseline runs first.
/// Call on a worker thread outside Tokio. No BlazeCore session is required.
/// Returns 0 with a report (including a failed network attempt), 1 for invalid arguments,
/// 2 for cancellation, or 3 for internal failure. On error the output is NULL.
/// Release a successful output only with `blazecore_free_outbound_probe_json`.
///
/// # Safety
/// A non-null `request_json` must point to `request_len` initialized bytes in one allocation
/// and stay readable and immutable throughout the call. A non-null `out_json` must be aligned,
/// writable, and disjoint from the request and from memory accessed by the callback.
/// Any memory used by `cancel` through `context` must remain valid while the call is active.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_probe_outbound_json(
    request_json: *const u8,
    request_len: usize,
    cancel: ProbeCancelCallback,
    context: *mut c_void,
    out_json: *mut *mut c_char,
) -> i32 {
    if out_json.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: The caller guarantees a writable, aligned output slot.
    unsafe { out_json.write(ptr::null_mut()) };
    if request_json.is_null() || !(1..=MAX_REQUEST_BYTES).contains(&request_len) {
        return INVALID_ARGUMENT;
    }
    let result = catch_unwind(|| {
        // SAFETY: The input meets the caller contract, and the length is bounded above.
        let input = unsafe { std::slice::from_raw_parts(request_json, request_len) };
        run_request(input, cancel, context)
    });
    match result {
        Ok(Ok(json)) => {
            // SAFETY: The caller's output slot is still valid. Ownership transfers to C.
            unsafe { out_json.write(json.into_raw()) };
            OK
        }
        Ok(Err(status)) => status,
        Err(_) => INTERNAL_FAILURE,
    }
}

fn run_request(
    input: &[u8],
    cancel: ProbeCancelCallback,
    context: *mut c_void,
) -> Result<CString, i32> {
    let request: Request = serde_json::from_slice(input).map_err(|_| INVALID_ARGUMENT)?;
    if request.schema_version != OUTBOUND_PROBE_C_ABI_SCHEMA_VERSION {
        return Err(INVALID_ARGUMENT);
    }
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(INTERNAL_FAILURE);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| INTERNAL_FAILURE)?;
    let report = runtime.block_on(run_cancellable(request, cancel, context))?;
    let json = serde_json::to_vec(&report).map_err(|_| INTERNAL_FAILURE)?;
    CString::new(json).map_err(|_| INTERNAL_FAILURE)
}

async fn run_cancellable(
    request: Request,
    cancel: ProbeCancelCallback,
    context: *mut c_void,
) -> Result<Report, i32> {
    let Some(cancel) = cancel else {
        return request.run().await;
    };
    tokio::select! {
        biased;
        () = wait_for_cancel(cancel, context) => Err(CANCELED),
        _result = request.run() => _result,
    }
}

async fn wait_for_cancel(cancel: extern "C" fn(*mut c_void) -> bool, context: *mut c_void) {
    while !cancel(context) {
        tokio::time::sleep(CANCEL_POLL_INTERVAL).await;
    }
}

/// Release the owned report from `blazecore_probe_outbound_json`. NULL is accepted.
///
/// # Safety
/// A non-null pointer must be the unchanged report pointer from this library. Call once after
/// all users are done with the report. Do not pass an output from any other allocator.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_free_outbound_probe_json(json: *mut c_char) {
    if !json.is_null() {
        // SAFETY: The caller guarantees this pointer came from our CString and is still owned.
        drop(unsafe { CString::from_raw(json) });
    }
}
