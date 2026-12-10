# Test Suites

Tests are grouped by runtime prerequisites, not just protocol. Cargo has
`autotests = false`: register new test targets in `Cargo.toml`, and add new case
modules to the appropriate target's `.rs` file. An unreferenced file under
`tests/cases/` is not compiled or run.

## Local Checks

Run from the repository root. Limit Rust build concurrency on small machines:

```sh
export CARGO_BUILD_JOBS=1
cargo test --workspace --locked --lib --bins
cargo test -p blazecore --locked --lib --features ffi -- --test-threads=4
cargo test -p blazecore --locked --test process_contract -- --test-threads=4
cargo test -p blazecore --locked --test rule_allocation
cargo test -p blazecore --locked --test retention_allocation --test matcher_invariants -- --nocapture
cargo test -p blazecore --locked --test rule_properties -- --test-threads=1
cargo fmt --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

The local verification gate runs up to four test threads based on the
available logical CPUs. Cargo's build jobs and libtest's test threads are
separate settings. To diagnose a failure, select its test target and an
exact test name, then use `--test-threads=1` for the targeted retry.

Library tests cover protocol parsers and adapters, authentication, routing and
configuration, resource limits, deterministic backpressure, and rootless TUN and
WireGuard paths. Binary and process-contract tests cover startup, validation,
signals, reload rejection, listener replacement, and cleanup. The FFI feature
enables host-side service and socket-protection tests; it does not simulate an
Android or iOS VPN service.

Clippy's `--all-features` compiles optional tests but does not execute them.
Likewise, a filtered `cargo test` command that matches zero tests succeeds; check
the reported test count when renaming modules or changing CI filters.
The nonzero-test guard checks the aggregate output. Independently required
targets or filters need separate guarded invocations so one cannot mask another.

Tests that relaunch themselves should use `blazecore_test_support::isolated::run_isolated`,
which requires exactly one passing child test, not just exit status zero. Custom
namespace or environment launchers can use `assert_one_test_passed` on their
captured output. Empty-filter and failed-child regressions exercise the guard.

`test_local_server` and `test_local_server_streaming` reject HTTP error responses. Use
`test_http_with_options` for intentional error-status assertions, and
`test_local_server_streaming_verified` for bulk-transfer correctness rather than
the output-discarding throughput helper.
The curl POST helper kills and reaps its child on stdin write/flush failure;
the Linux regression uses an isolated fake curl and verifies both `BrokenPipe`
and cleanup. Dropping a pending curl request now requests termination of its direct
child through Tokio's process ownership. Cancellation tests cover output waiting
and a POST body larger than the measured stdin pipe capacity. Reaping after
cancellation is best effort, not a synchronous barrier; override scripts must
`exec` their payload rather than leave descendants outside that ownership.

[BlazeCore interoperability](../.github/workflows/interop.yml) builds the [pinned AnyTLS reference peer](fixtures/anytls-peer/README.md)
and explicitly runs its ignored TCP/UoT pooling test. UoT packets are decoded by
the reference library and delivered to a real loopback UDP endpoint, which checks
message boundaries and transforms replies. This prevents a symmetric framing bug
from passing through a byte-stream echo. Ordinary library runs do not require Go
or an external peer binary.

The shared VLESS/connected-UoT message adapter has focused tests under
`src/vless/vless_message_stream/tests.rs`: split headers/bodies, truncated EOF,
coalesced messages, small output-buffer retries, maximum/rejected frame sizes,
and cancellation under backpressure followed by shutdown flushing. Run them with:

```sh
cargo test --locked --lib vless::vless_message_stream::tests::
```

## Integration Targets

| Target | Feature | Prerequisites and scope |
| --- | --- | --- |
| `integration` | `integration-tests` | Mixed suite. The documented rootless filters use local sockets and BlazeCore subprocesses. In `fake_dns`, `http_host_sniffing`, `socks`, `shadowtls`, and H2MUX, the sing-box cases require `optional-peer-tests`, as does `udp_protocol_routing`. Other legacy peer cases still require sing-box. |
| `process_contract` | None | BlazeCore subprocesses; Unix-only cases exercise signals and filesystem reloads. |
| `rule_allocation` | None | Local rule compilation and allocation limits. |
| `retention_allocation` | None | Isolated requested-heap retention across failed compilation, generation replacement, retained owners, and final destruction. |
| `matcher_invariants` | None | Fixed-seed port-range membership against a linear oracle, including Boolean composition and boundary cases. |
| `rule_properties` | None | Bounded deterministic rule parser mutations and cross-format properties; no peers or network. |
| `optional_peer` | `optional-peer-tests` | sing-box, Mihomo, Xray, shadowsocks-rust, and Naive Caddy as required by each case. Includes carrier sharing and idle reuse. |
| `xhttp_interop` | `integration-tests` | Local BlazeCore and direct-wire cases. `optional-peer-tests` adds pinned Xray cases and the Xray branches in mixed tests. See [XHTTP.md](XHTTP.md). |
| `ws_early_data` | `integration-tests` | Local WS/WSS TCP/UDP, split prefixes, automatic standard-header reception with omitted/zero server limits, remaining VLESS carrier mismatches, and SOCKS chaining. `optional-peer-tests` also runs sing-box, Xray, and Mihomo in both directions and against default BlazeCore servers, with plaintext carrier captures. BlazeCore Linux CI runs the local cases. |
| `reality_interop` | `optional-peer-tests` | Pinned Xray and local TLS camouflage endpoints. |
| `vless_encryption_interop` | `optional-peer-tests` | Pinned Xray, Mihomo, and sing-box; see the [fixture guide](fixtures/vless_encryption/README.md). |
| `external_network` | `external-network-tests` | Internet access and sing-box for DNS, external REALITY, and proxy cases. |
| `privileged` | `privileged-tests` | Select a case explicitly. Kernel TUN needs Linux, `/dev/net/tun`, `ip`, IPv6 loopback, and passwordless sudo. Kernel WireGuard also needs `wg` and namespace tools. Native Naive cases have separate binary, libcronet, and CA prerequisites. |
| `stress` | `stress-tests` | Sustained traffic and benchmarks; some cases are ignored and require explicit selection. |

Examples:

```sh
# Local relay contract, without an external peer binary.
cargo test --locked --features integration-tests --test integration plain_tcp_relay:: -- --test-threads=1

# The full legacy integration suite requires sing-box.
BLAZECORE_TEST_SING_BOX_BIN=/absolute/path/to/sing-box \
  cargo test --locked --features optional-peer-tests --test integration -- --test-threads=1

# Includes same-name device replacement and active-flow teardown.
cargo test --locked --features privileged-tests --test privileged tun_kernel:: -- --test-threads=1

# SS2022 client identity headers: Xray, shadowsocks-rust, and sing-box UoT.
BLAZECORE_TEST_XRAY_BIN=/absolute/path/to/xray \
BLAZECORE_TEST_SSSERVER_BIN=/absolute/path/to/ssserver \
BLAZECORE_TEST_SING_BOX_BIN=/absolute/path/to/sing-box \
  cargo test --locked --features optional-peer-tests --test optional_peer \
    shadowsocks_identity:: -- --test-threads=1
```

To inspect the two profiles locally, list the tests in the same target.

```sh
cargo test --locked --no-default-features --features integration-tests --test integration -- --list
cargo test --locked --no-default-features --features optional-peer-tests --test integration -- --list
```

The first profile lists two local `fake_dns` and five local `http_host_sniffing`
tests. The second also lists eight Fake DNS peer cases and the Hysteria2 and
TUIC HTTP sniffing cases. For H2MUX, the first profile lists four `h2mux` cases
and the direct-wire `h2mux_backpressure` case. The second also lists 16 peer
cases in `h2mux` and two in `h2mux_singbox`. The library H2MUX GOAWAY and
carrier-reuse test requires `optional-peer-tests` and the pinned sing-box
executable.

For SOCKS and ShadowTLS, the first profile lists three `socks` tests and four
`shadowtls` tests. The second also lists three SOCKS and two ShadowTLS
sing-box cases. The list commands require no peer executable. Running
`socks::test_blazecore_socks_to_socks` and the four local `shadowtls` tests
require `curl`. Set `BLAZECORE_TEST_CURL_BIN` to use a specific executable.
Otherwise the helper uses `/usr/bin/curl` when present and searches `PATH`
for `curl` as a fallback. The two other local SOCKS tests use Rust sockets
directly. The ShadowTLS remote-handshake case uses a separate loopback TLS
server as its handshake target.

Use absolute peer paths to avoid accidentally testing a different installed
version. Most fixtures accept `BLAZECORE_TEST_SING_BOX_BIN`, `BLAZECORE_TEST_MIHOMO_BIN`,
`BLAZECORE_TEST_XRAY_BIN`, `BLAZECORE_TEST_SSSERVER_BIN`, or `BLAZECORE_TEST_NAIVE_CADDY_BIN`.
The dedicated VLESS/REALITY fixtures additionally use `XRAY_BINARY` and
`MIHOMO_BINARY`; their fixture guide and workflow specify the exact pins.
Requested but unavailable peers should fail, not silently skip.

The WebSocket early-data suite requires sing-box 1.14.3 or newer because older
clients discard bytes read ahead during the HTTP upgrade. The interoperability workflow pins 1.14.3 only
for `ws_early_data`; the other suites retain their existing peer versions.
Mihomo uses the optional-peer job's existing 1.19.31 pin: all three client
carriers, standard-header server reception, and default BlazeCore server reception.

Run the focused early-data, framing, configuration-validation, and factory tests with:

```sh
cargo test --locked --lib -- websocket:: config::validate::tests::websocket_early_data_
```

These cover parser boundaries, explicit limits above the automatic cap,
routing before decoding, and independently
scheduled reader/writer success, failure, cancellation, and timeout paths.
Plaintext integration captures compare the exact BlazeCore VLESS first-flight prefix,
including its configured split point. Peer captures allow different write batching.
WSS cases verify end-to-end delivery, not decrypted carrier contents.

The oversized AnyTLS padding test pins sing-box 1.15.0-alpha.13 through
`BLAZECORE_TEST_ANYTLS_SING_BOX_BIN`; locally it falls back to the normal sing-box
selection. The 1.14 releases require authentication padding to fit in their first
read and cannot handle this fixture's 40,000-byte auth padding. Other sing-box
peer tests retain their existing pins.

The SS2022 identity tests use Xray 26.10.31, shadowsocks-rust `ssserver` 1.25.0,
and sing-box 1.14.1 with multi-user Shadowsocks and SagerNet UoT. They cover
both AES key sizes, concurrent users, ordered relays, wrong/missing/reordered
identity rejection, large bidirectional transfers, half-close, server-first data,
and TCP/UoT behind an HTTP proxy hop. The interoperability workflow installs all three peers;
`ssserver` uses `BLAZECORE_TEST_SSSERVER_BIN` locally.
Xray and shadowsocks-rust must return the complete payload after client upload
EOF. sing-box uses reply-first exchanges: the pinned build truncates replies
after early upload EOF even with a single-key SS2022 configuration. All three
peers must deliver server-first data and clean EOF after the acknowledged exchange.

## Measuring Coverage

The manually dispatched [BlazeCore verification evidence](../.github/workflows/verification-evidence.yml)
workflow collects coverage, performance, or dependency notices. Its Linux
unit/process coverage script uses Rust 1.99.1, `llvm-tools`, and `cargo-llvm-cov` 0.9.1. It has
no percentage gate. `smoke` selects one rule-loader unit test and one process
test that verifies a child actually flushes a nonempty LLVM profile. `full` runs
the library and process-contract suites, without optional features. Each command
uses the existing nonzero-test guard. Run locally with the same pinned tooling:

```sh
export CARGO_BUILD_JOBS=1
bash scripts/coverage-linux.sh NEW_OUTPUT_DIRECTORY smoke BASE_REVISION
```

In the recommendation batch VM, hold the shared foreground build lock around the
entire script and use its dedicated target, as specified in `EXECUTION_RULES.md`.
The script uses a fresh, named coverage target under `CARGO_TARGET_DIR`, refuses
reuse, and never cleans shared artifacts. Tool installation, if needed, is
`cargo install cargo-llvm-cov --version 0.9.1 --locked`; do not install another
toolchain just to manufacture local success evidence.

The output retains test logs, commands, toolchain and skip information, LCOV,
changed-line JSON and profile paths. Raw profiles remain in the named target.
The changed-line report compares the chosen local base revision to the tracked
working tree, includes uncovered line numbers, and reports `null` rather than
100% for no executable changed lines. Untracked files are outside `git diff`;
missing source instrumentation is distinguished from uncovered executable lines.
Unknown/non-executable lines are never implicitly called covered.

On Linux, `BLAZECORE_TEST_GRACEFUL_STOP` makes both shared guards and process-contract
guards send SIGTERM before bounded SIGKILL fallback. The coverage script sets it
and preserves per-process profile filenames. Forced exits or failed startup can
still lack profiles; successful smoke verifies a normal server shutdown, not
every error path. Inline unit-test code can be included, while standalone test
and support paths may be excluded by cargo-llvm-cov's default report filters.
Inspect per-file results rather than a headline percentage. Peers, privileged/kernel tests,
external-network suites, FFI, device and non-Linux coverage remain separate,
unmeasured categories, not silent skips or part of this percentage.

## Bounded Rule Properties

`rule_properties` is explicitly registered because `autotests = false`. It uses
the public `load_source` and compiler budget APIs without exposing private
protocol parsers or adding dependencies. Three existing JSON/SRS/text fixtures
seed 288 deterministic truncation/bit-flip/insertion/trailing-byte mutations.
Each is loaded twice with a fresh compiler to compare rejection or predicate
results; untouched seeds must parse successfully. The fixed seed is
`0x726c7365745f3234`; failures identify format, case and bytes. Retain a minimal
reproducer, not a growing generated corpus.

Inputs are capped at 4 KiB. Each mutation has a 72 MiB accounting budget (the
existing regex compiler conservatively reserves 64 MiB even for small patterns).
A separate 2 MiB compressed expansion must hit a 4 MiB accounting budget before
full inflation; generated exact-domain rules compare the shared JSON/text subset
with normalized queries and Mihomo's pattern case/trailing-dot normalization.
Sing-box's intentionally different uppercase-literal behavior is not treated as
a cross-format equivalence. Existing allocator regressions remain authoritative for actual peak
allocations; accounting budgets are not RSS guarantees. The inherited Linux job bounds the test
executable to 30 seconds via Cargo's host runner and adds a ten-minute outer
deadline including compilation, not a timing performance assertion. For
already-built smoke binaries use `timeout --kill-after=5s 30s TEST_BINARY
--test-threads=1`. No unbounded randomized runner or stress workload is enabled.

Follow-ups: MRS/DAT, YAML aliases/depth, DNS/HTTP/TLS framing and protocol state
machines need their own small seeds, decompression/window caps and cancellation
properties. Broader differential cases must only compare intentionally shared
semantics with pinned peers and preserve fixture licensing. No new peer or
libFuzzer toolchain is required for this first surface.

## CI And Remaining Gaps

[BlazeCore verification](../.github/workflows/verify.yml) runs the host gate with
`ffi` on its Windows, Linux, and macOS matrix. Its Linux amd64 row also runs the
rootless `plain_tcp_relay::`, `socks5_udp_associate::test_udp_associate_multi_destination`,
`fake_dns::`, `http_host_sniffing::`,
`h2mux::test_h2mux_blazecore_client_to_blazecore_server_with_padding`,
`h2mux_backpressure::first_response_survives_one_byte_credit`,
`socks::test_blazecore_socks_over_shadowtls`, and
`xhttp::blazecore_default_http_versions_follow_the_transport` filters plus the
local `ws_early_data` target. These commands use `--no-default-features` and
`integration-tests` without installing peers. Each invocation uses
`.github/require-tests.sh` to reject an empty test run.
The same filters can be selected on a Windows host with its configured native
Rust toolchain.

[BlazeCore interoperability](../.github/workflows/interop.yml) runs the full
suite on pushes to `master` and pull requests targeting `master`. For a manual
run, select `wireguard`, `vless` (including REALITY), `protocols`, or `all`.
It uses pinned independent peers and covers kernel WireGuard, external-network
checks, and the bounded XUDP stress case. BlazeCore has separate Linux kernel
TUN and manually dispatched Windows TUN workflows. Android and iOS jobs
cross-compile native libraries and check build artifacts. VPN device lifecycle
is verified separately.

Retain the existing suite boundaries. Prefer deterministic in-process tests for
fragmentation, cancellation, credit accounting, and parser rejection; use
process/kernel tests for descriptor ownership, real routing, and reload behavior.
Bound network waits, assert exact payloads and EOF/error outcomes, and propagate
fixture-task failures rather than accepting a timeout as proof of rejection.

The `process::retention_tests::` library case launches an exact-filter child to
isolate process-global budgets and descriptor counts from parallel tests. The
child must run exactly one passing test, so a stale filter cannot silently pass.
The case repeats partial listener startup failures, malformed and cancelled SOCKS
handshakes, TCP generation retirement with live and stalled sessions, owner
destruction, and QUIC endpoint/stream ownership. Every cycle must restore its
known baseline within five seconds, including Tokio live tasks and active
connection/stream/QUIC reservations. Linux also gates FD recovery; other
platforms explicitly report FD/RSS as unavailable (`None`). RSS is informational.
These are lifecycle primitives, not a replacement for process activation tests.
The real SIGHUP datapath measurement remains in `benches/reload_memory.mjs`.

`blazecore_test_support::measure` supplies the shared counting system allocator,
Linux process samples, and bounded state polling. Do not use process-wide
samples in concurrently running tests. Allocation tests have one test per
executable, warm up first, and sample equivalent owner states before printing.
The allocator counts successful allocations/reallocations and requested live
bytes/blocks, not jemalloc arenas, foreign allocations, or RSS. Retention checks
require exact return to baseline; compilation peak budgets remain enforced.

Important remaining limitations:

- Coverage is manual and Linux unit/process only; see [Measuring Coverage](#measuring-coverage).
  Passing suites or increased percentages do not establish exhaustive coverage.
- Android/iOS device execution and macOS Network Extension kernel-device behavior
  remain separate from host-side tests and cross-compilation.
- Native host checks and the Linux amd64 rootless filters cover distinct
  selections. ARM and musl builds do not establish VPN runtime coverage.
- The legacy `privileged` target's `tun::` cases are not selected by CI; the
  `tun_kernel::` cases are. Native Naive and most sustained multi-GiB stress tests
  remain manual.
- The historical Naive/sing-box idle timeout remains unattributed. Progress
  diagnostics and deterministic H2 credit tests do not prove its cause.
- Mihomo and sing-box early-half-close limitations retain ignored strict tests.
  Their enabled reply-first cases still require exact payloads and clean TLS EOF.
  A passing non-injected run is not proof that the timing-sensitive Mihomo issue
  is fixed; see the fixture guide.
- The WebSocket adapter acknowledges a valid incoming Close once, echoes its
  status code, and delivers EOF after flushing the reply within the stream
  shutdown budget. Local write shutdown still half-closes the transport for
  proxy byte streams. A Close arriving after that half-close reaches EOF
  without a reply. Reply delivery also depends on the peer keeping its read
  side open through the handshake.
- Internet-dependent failures and manual native Naive prerequisites require
  separate investigation; they are not covered by a local-only test run.
