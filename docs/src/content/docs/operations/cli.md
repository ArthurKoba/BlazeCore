---
title: "Command Line"
description: blazecore command line configuration.
---

```bash
blazecore [OPTIONS] <config.yaml> [config.yaml...]

OPTIONS:
  -t, --threads NUM    Worker threads (default: CPU count)
  -l, --log-file PATH  Log to a file; repeatable ("-" means stderr)
  -d, --dry-run        Validate config and certificates without starting listeners
  --no-reload          Disable automatic reloads on file changes
  --inherit-tun-fd FD  Transfer an inherited TUN descriptor (Unix, repeatable)
  -V                   Print the short version
  --version            Print version, target, and compiler

COMMANDS:
  check <config.yaml>                            Alias for --dry-run
  version                                        Alias for --version
  outbound-capabilities                          Print outbound support as JSON
  probe-anti-dpi [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <baseline-socks> <strategy-socks> [ca-pem]
  probe-anti-dpi [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <baseline-socks> <strategy-socks>
  probe-anti-dpi --single [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <socks> [ca-pem]
  probe-anti-dpi --single [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <socks>
  probe-anti-dpi --discord-gateway [--timeout-ms <ms>] <wss-url> <baseline-socks> <strategy-socks> [ca-pem]
  probe-anti-dpi --discord-gateway --single [--timeout-ms <ms>] <wss-url> <socks> [ca-pem]
  cleanup-tun                                    Recover managed-TUN state (Linux only)
  generate-reality-keypair                       Generate Reality X25519 keypair
  generate-reality-mldsa65-keypair                Generate optional Reality ML-DSA-65 keys
  generate-shadowsocks-2022-password <cipher>    Generate Shadowsocks 2022 password
  generate-vless-user-id                         Generate a VLESS/VMess UUID v4
  generate-vless-encryption [options]            Generate matched VLESS encryption credentials
  generate-tendns-txt [options]                  Generate an encrypted tendns TXT value
```

`generate-vless-encryption` accepts repeated `--auth x25519|mlkem768`,
`--mode native|xorpub|random`, `--rtt 0rtt|1rtt`, and
`--lifetime 600s|N-Ms|0s`. See [VLESS encryption](/protocols/vless-encryption/).
On Unix, a numeric `device_fd` in YAML is duplicated by default. To transfer an
inherited descriptor to the standalone process, pass `--inherit-tun-fd FD`
before the configuration paths and keep the same number in `device_fd`. Repeat
the option for descriptors that a later reload may use. The launcher must
provide each descriptor at exec with exclusive ownership transferred to
BlazeCore. Descriptor 0 is accepted. Descriptors 1 and 2 and duplicate
declarations are rejected. The process keeps each declaration available until
a configuration successfully activates it, including after rejected reloads.
The active configuration then owns the descriptor. Removing its TUN on a
successful reload closes the descriptor and retires its number for the rest of
the process. Keep any numeric descriptor supplied without this option open
until BlazeCore duplicates it during startup.

SIGHUP reloads configuration even with `--no-reload`; SIGINT/SIGTERM stop
listeners without waiting for the TCP reload drain.

`check` and `--dry-run` exit with status 0 for valid configuration and 1 for errors. They do not open listeners, create a file watcher, or perform DNS bootstrap networking. Runtime failures such as unavailable bind addresses remain possible after a successful check.

Set `RUST_LOG=info` to see the static data-plane plan in the log, which goes to
stderr by default. The plan reports the selected userspace provider for raw IP
and any backend fallback. For a requested native backend, startup checks whether
the interface and its kernel module or driver are available.

### Outbound capabilities

`blazecore outbound-capabilities` writes one JSON object to stdout and exits.
It accepts no options or configuration paths. Extra arguments exit with status 2.
The report comes from the
executable and requires no configuration, listeners, or network access.

- `schema_version` identifies the response schema. The current version is `1`.
- `target` matches the compiler target reported by `--version`.
- `anti_dpi.tcp` and `anti_dpi.udp` list the supported `strategy` values for
  each transport. [Anti-DPI for Direct routes](/routing/rules/#anti-dpi-for-direct-routes)
- `anti_dpi.protocol_maps` lists the named Direct map keys `tls` and `http` for
  TCP, `quic`, `discord`, `stun`, `wireguard` and `dtls` for UDP, and the
  explicit actions `pass` and `reject`.
- `anti_dpi.quic_repeat` reports the inclusive `min`, `max` and `default` for
  `max_initial_datagrams`, `repeat_window_ms`, `repeat_copies`, `repeat_delay_ms` and
  `max_repeat_payload_bytes` in `quic_initial_repeat` and the QUIC branch of
  `udp_initial_repeat`. A `null` byte-limit default means no additional byte cap.
- `anti_dpi.repeat_hop_limit` reports Linux and Windows build support and the
  inclusive bounds for setting IPv4 TTL or IPv6 Hop Limit on optional UDP copies. A
  `null` default uses the outbound socket's normal value.
- `anti_dpi.quic_reorder` reports the collection bounds, explicit
  `initial_order` support, and send delay bounds. A `null` delay default
  means no additional pacing.
- `anti_dpi.dtls_repeat` reports the datagram collection bounds, default flight
  window and support for `repeat_after_cookie`.
- `anti_dpi.one_shot_repeat` reports the pacing, repeat window and payload bounds
  for one-shot UDP repeat profiles.
- `anti_dpi.tcp_inspection` reports the inclusive `min`, `max` and `default`
  for `tcp_inspection_timeout_ms` and `tcp_inspection_max_bytes`, and the
  `false` default for `tcp_reject_before_dial`. The two limits apply to prefix
  inspection for a selected named Direct outbound with an inspectable TCP
  profile. Enabling `tcp_reject_before_dial` requires a named Direct TCP
  protocol map that can reject a connection.
- `anti_dpi.tcp_write` reports the maximum number of TCP write boundaries and
  the bounds and default for `inter_write_delay_ms`. The same bounds apply to
  each entry in `inter_write_delays_ms`.
- `anti_dpi.http_host_case` reports the bounds for `host_padding_bytes` and
  defaults for `host_trailing_dot`, `host_trailing_tab` and
  `move_host_space_to_user_agent`.
- `anti_dpi.tls_record_split` reports the maximum number of TLS split
  boundaries and the bounds for `client_hello_chunk_bytes`. The `null`
  default indicates that the chunk option is absent.
- `anti_dpi.split_markers` lists the fixed marker names and indicates which
  are accepted by `tls_record_split.sni_split`. It also reports the maximum
  signed offset magnitude, the prefix and decimal ID bounds for the TLS
  extension marker, and the prefixes and right-to-left index bounds for DNS
  label markers. These options work in the supported
  standalone strategies and pipeline stages. [Anti-DPI for Direct routes](/routing/rules/#anti-dpi-for-direct-routes)
- `direct.max_segment_size` reports `available`, `min_bytes` and `max_bytes`.
  The inclusive bounds describe the Linux option on every build. Builds for
  other platforms return `available: false` and `reason: "requires_linux_build"`.
- `direct.receive_window_clamp` reports the same fields for the Linux TCP
  receive window clamp. Its configured range is 4096 to 65535 bytes.
  Linux builds omit `reason`.
- `direct.tcp_user_timeout_ms` reports the Linux build support, the positive
  millisecond bounds, and a `null` default for the system socket timeout.
- `direct.tcp_notsent_lowat_bytes` reports the Linux build support, the positive
  byte bounds, and a `null` default for the system write-readiness threshold.
- `direct.udp_dont_fragment` and `direct.udp_allow_ipv4_fragmentation` report
  Windows and Linux build support and a `false` default. Enabling
  `udp_allow_ipv4_fragmentation` requires `ip_family: ipv4_only`.
- `direct.udp_ipv4_option_padding_bytes` reports Windows and Linux build support,
  the inclusive IPv4 option lengths, the step of four bytes, and a `null`
  default for the unconfigured socket option.
- `direct.udp_hop_limit_datagrams` reports the inclusive bounds for the
  optional limited number of sends. Availability follows `direct.udp_hop_limit`.
- `direct.udp_hop_limit` and `direct.tcp_hop_limit` report Windows and Linux
  build support and the inclusive bounds for those socket options.
- `direct.ip_family` lists the available IPv4-only and IPv6-only settings.
- `manual_probe.transports` lists the transports accepted by `probe-anti-dpi`.
- `manual_probe.http_get_body_prefix` reports the inclusive byte-length bounds
  for HTTPS GET response-body expectations across HTTP/1.1, HTTP/2 and HTTP/3.
- `manual_probe.http_get_range` reports the inclusive byte-count bounds for
  HTTPS GET range probes across HTTP/1.1, HTTP/2 and HTTP/3.
- `manual_probe.modes` lists `compare` and `single`.
- `manual_probe.c_abi_schema_version` and `manual_probe.c_abi_modes` report
  the version and modes available through the C interface. Builds without it
  report `null` and an empty array, respectively.

Rust callers can read the same schema with
`blazecore::outbound_capabilities::snapshot()`. The C interface exposes
`blazecore_get_outbound_capabilities_json()` on Android and iOS, and in desktop
builds with the `ffi` feature. Android callers use the C symbol directly.
It returns a read-only NUL-terminated UTF-8 string that remains valid while the
library is loaded. The caller must neither modify nor free it. A null pointer
indicates serialization failure. Both interfaces work before initialization and
without an active session.

An authenticated `GET /outbound-capabilities` on a running Clash controller
returns the same snapshot. [Clash controller API](/routing/clash-controller/#api-behavior)

The command reports build support. Use `check` to validate a specific configuration.

### Outbound probes in the C interface

`manual_probe.c_abi_schema_version` is `1` when this build exports the probe
functions and `null` otherwise. `manual_probe.c_abi_modes` lists `compare` and
`single` on builds that export the functions and is empty otherwise.
`blazecore_probe_outbound_json`
requires no library initialization or running BlazeCore session. Call it from
a worker thread outside any entered Tokio runtime.

Pass the UTF-8 request bytes and their length, excluding any C string
terminator. The limit is 128 KiB. Every request supplies `schema_version`,
`socks`, and a `probe` object. `socks` is a literal loopback SOCKS5 address.
Omit `baseline_socks` to run a single probe. Supply a different literal
loopback `baseline_socks` address to compare the two routes. The baseline
runs first and `socks` is the strategy route. An optional integer `timeout_ms`
supports 1 to 30000 milliseconds per attempt and defaults to 5000.

A single HTTP probe request looks like this.

```json
{
  "schema_version": 1,
  "socks": "127.0.0.1:1080",
  "probe": {"kind": "http", "target": "https://localhost/health", "get_body": true}
}
```

- `http` accepts an HTTPS URL in `target`. The optional `transport` is `https`
  (the default), `http2`, or `http3`. Set `get_body` to `true` for GET, or omit
  it for HEAD. GET accepts `expected_body_prefix` as UTF-8 text and `range`
  as an object with inclusive integer `start` and `end` byte offsets.
- `discord_gateway` takes a WSS URL in `target` and checks the Gateway Hello.
- `discord_discovery` takes a literal IP address and port in `target` and an
  unsigned 32-bit `ssrc`.

HTTP and Gateway accept optional `ca_pem` as inline PEM text. Omit optional
fields to use their defaults. Status `0` returns the CLI report even when an
attempt records a network failure. The report contains `sample` in single mode
or `baseline` and `strategy` in compare mode. Status `1` means invalid
arguments, `2` means canceled, and `3` means internal failure. On error, any
supplied output slot is set to `NULL`.

Keep the request bytes immutable and the aligned `char **out_json` slot
writable until the call returns. Their storage must not overlap. On success,
the result is a NUL-terminated UTF-8 string owned by the caller. Release the
unchanged pointer exactly once with `blazecore_free_outbound_probe_json` from
the same library. The free function also accepts `NULL`.

Pass `NULL` for `cancel` to omit cancellation. The callback receives the supplied
`context` on the calling thread, before network I/O and approximately every
20 milliseconds while waiting. Return `true` to cancel. When the call detects
cancellation, it drops the active attempt and returns without a report. If the
baseline is still active, the strategy route is skipped. Keep callback state
valid until return and disjoint from the output slot. The callback must return
promptly and must not unwind or reenter the probe API.

### Anti-DPI comparison

Run two local SOCKS listeners with equivalent routing and enable the
Anti-DPI profile on the second. Compare the same HTTPS URL through both.

```bash
blazecore probe-anti-dpi https://example.org/ 127.0.0.1:1080 127.0.0.1:1081
blazecore probe-anti-dpi --http3 --get https://example.org/ 127.0.0.1:1080 127.0.0.1:1081
```

The command makes one HTTPS HEAD request per listener by default. It prints
JSON with status, elapsed milliseconds and any error for each route. Certificate
validation uses the built-in public roots. An optional CA PEM path selects a
trust store for a test stand. The command exits with 0 if either route completes
successfully with 2xx, 1 if both routes fail, and 2 for invalid input.

Each attempt has its own five-second deadline. Use `--timeout-ms <ms>` before
the positional arguments to set a deadline from 1 through 30000 milliseconds
for HTTPS (HTTP/1.1, HTTP/2 or HTTP/3), Discord IP Discovery or Discord Gateway
Hello. The baseline runs first, and the
strategy attempt starts with the full deadline even if the baseline times out.

Use `--single` before positional arguments to probe one explicit loopback SOCKS5
listener. The command prints `transport` and one `sample` and exits with status
0 if the route succeeds, 1 if the attempt fails, or 2 for invalid input. The
same timeout and trust options apply to the single HTTP attempt. Rust callers
can use `probe(SingleProbeRequest { ... })` or `probe_with_timeout(request, duration)`.

Press Ctrl+C during a probe to cancel the active attempt and skip any
remaining attempt. The command exits with status 130, writes
`Anti-DPI probe: interrupted` to stderr, and leaves stdout empty.

On error, `failed_phase` identifies where the attempt stopped. Values include
`socks_connect`, `socks_handshake`, `tls_handshake`, `quic_handshake`,
`http_headers`, and `http_body`. If a GET receives final response headers
before a body read fails, the report keeps the HTTP status alongside the error.
`failure_reason` categorizes attempt errors as `deadline`, `connection_closed`,
`connection_refused`, `socks_rejected`, or `failed`. `deadline` means the probe's
own timer expired. `socks_rejected` identifies an explicit SOCKS5 rejection.
The field is omitted for completed attempts, including HTTP responses that
do not meet the reachability criterion. The `error` field remains human-readable.

Each sample includes `socks_traffic` with `tcp_sent_bytes`, `tcp_received_bytes`,
`udp_sent_bytes`, and `udp_received_bytes`. The counters measure successful local
socket I/O between the probe and its SOCKS listener or UDP relay. TCP includes
SOCKS negotiation and encrypted HTTPS records. UDP includes the SOCKS datagram
header and the QUIC or Discord Discovery payload. Bytes read successfully count
even if the probe later rejects the reply. Unused directions are zero, and
partial counts remain available after an error or deadline. These counts exclude
kernel IP, TCP, and UDP headers and any copies sent beyond the SOCKS relay.

With `--get`, the command requests the body and by default stops after the
first nonempty data chunk or end of stream. It reports `body_bytes` capped at
4096. The elapsed
time includes waiting for the chunk. A route counts as successful when it
returns 2xx and at least one body byte.

For HTTPS GET, `--expect-body-prefix <text>` compares the first
response body bytes against exactly 1–4096 bytes of UTF-8 text. The comparison
spans HTTP frames and uses the body bytes as received after HTTP framing,
without decoding `Content-Encoding`. The probe stops once the entire prefix
matches and reports its verified length in `body_bytes`. Success still requires
a 2xx status. A different byte or a clean body end before the full prefix
produces `failure_reason: "body_prefix_mismatch"` and
`failed_phase: "http_body"`. The report retains HTTP status and SOCKS traffic
counts and omits the expected and received body content.

With `--get --range <start>-<end>`, the probe requests 1–4096 bytes using
zero-based inclusive decimal offsets. It requires HTTP 206 and one
`Content-Range` matching both requested offsets, even if the server could
legally return a shorter range at the end of the representation. A total size
of `*` is accepted. If present, `Content-Length` must equal the requested byte
count. The probe verifies the exact byte count through the
end of the HTTP body, without decoding `Content-Encoding`. When combined
with `--expect-body-prefix`, the prefix
must fit in the requested range. On success, `body_bytes` is the full range
length. An invalid status, inconsistent header or body longer than requested
reports `range_mismatch`, as does a shorter body that ends cleanly. If an
HTTP/1.1 connection closes before the response framing completes, the probe
reports `connection_closed`. Both errors retain the observed status and SOCKS
traffic.

With `--http2`, the probe requests HTTP/2 over TLS through SOCKS5 CONNECT. It
offers only the `h2` ALPN identifier and requires the server to select it
before sending an HTTP request. The report uses `transport: "http2"`; ALPN
negotiation failures report `failed_phase: "tls_handshake"`. Choose at most
one of `--http2` and `--http3`.

With `--http3` the listeners must support SOCKS5 UDP ASSOCIATE. The command
negotiates HTTP/3 over QUIC, validates the same certificate hostname and reports
`transport: "http3"`. It never retries the request over TCP. Use a QUIC-capable
origin and allow UDP in the selected rules.

The probe requests a UDP association with an unknown client endpoint (zero
address and port). It uses the returned loopback relay's address family, which
can differ from the TCP listener's family. An unspecified relay address uses the
TCP listener's IP address.

If the SOCKS TCP control connection closes or sends unexpected data during an
HTTP/3 attempt, the attempt ends with a control-connection error. `failed_phase`
keeps the phase that was in progress, and the report keeps any final HTTP status
already received. The SOCKS TCP connection owns the lifetime of the UDP association.
[RFC 1928 §6](https://www.rfc-editor.org/rfc/rfc1928#section-6)

Rust embedders can run the same comparison with
`blazecore::anti_dpi_probe::compare(ProbeRequest { ... })` on their Tokio runtime.
Pass distinct loopback socket addresses and optional CA PEM bytes. The call
returns a typed `Report` with the same fields as the CLI output. Use
`compare_with_timeout(request, duration)` for an explicit per-attempt limit
from 1 millisecond through 30 seconds. For GET prefix verification, use
`compare_with_options` or `probe_with_options` with
`HttpProbeOptions { timeout, expected_body_prefix: Some(bytes) }`. Drop the
future to cancel the active attempt and skip any remaining attempt. Use
`compare_with_range` or `probe_with_range` with `HttpByteRange::new(start, end)`
for a bounded GET range.

#### Discord IP Discovery

```sh
blazecore probe-anti-dpi --discord-discovery 127.0.0.1:5000 305419896 127.0.0.1:1080 127.0.0.1:1081
blazecore probe-anti-dpi --single --discord-discovery 127.0.0.1:5000 305419896 127.0.0.1:1080
```

Use a literal unicast UDP IP and port, a decimal 32-bit unsigned SSRC, and
loopback SOCKS5 listeners with UDP ASSOCIATE support. In compare mode, use two
distinct listeners. The probe sends one Discovery request through each, baseline
first, using the same per-attempt deadline option. In `--single` mode, it sends
one request through the selected listener. It checks that a response matches the
destination and SSRC. This measures Discovery reachability. A voice call
requires a separate session. [Discord IP Discovery](https://docs.discord.com/developers/topics/voice-connections#ip-discovery)

The JSON report uses `transport: "discord_discovery"`. Each result includes
`reachable`, `elapsed_ms`, `error`, `socks_traffic` and, on failure, `failed_phase`
and `failure_reason`.
The report omits the discovered address, port and SSRC. Exit status is 0 if a
route responds, 1 if all requested attempts fail, and 2 if invalid input or a
runtime error prevents the probe from starting.
Rust callers can use `compare_discord_discovery(DiscordDiscoveryProbeRequest { ... })`
or `probe_discord_discovery(SingleDiscordDiscoveryProbeRequest { ... })`.
The corresponding `_with_timeout` functions set an explicit deadline.

#### Discord Gateway Hello

Use `--discord-gateway` with an explicit WSS URL and loopback SOCKS5 listener.
Compare mode takes two distinct listeners and runs the baseline first.
`--single` takes one listener. An optional CA PEM file sets trusted roots.

The probe makes a trusted WebSocket upgrade and waits for the first
application message. A successful result requires a JSON Gateway Hello
(`op: 10`) with a positive integer `d.heartbeat_interval`. Incoming frames
and messages are limited to 4096 bytes. The probe sends no Discord
application messages.

The report uses `transport: "discord_gateway"` and includes `reachable`,
elapsed time and SOCKS traffic. It includes `heartbeat_interval_ms` only
after accepting a Hello. A validated upgrade retains `status: 101` even if
the Hello fails. An explicit HTTP upgrade rejection records the numeric
response status. Failure reports include the failed phase and reason.
URL queries and peer message content are omitted. Rust callers can use
`compare_discord_gateway` or `probe_discord_gateway`, including their
`_with_timeout` variants.

### Build Information

Include `blazecore --version` (or `blazecore version`) output in bug reports. For example:

```text
BlazeCore 0.3.6+gabc123456789
target: x86_64-unknown-linux-musl
compiler: rustc 1.99.1 (58cf8f9c3 2026-10-13)
```

`blazecore -V` prints only the first line. Official release builds omit the commit
suffix; other builds include the first 12 hexadecimal digits of the source
commit. `.dirty` indicates staged or unstaged changes to tracked files at build
time; untracked files are not counted. `+unknown` means no revision was available.
All fields are embedded during compilation, not read from the current directory.

The target identifies the architecture, operating system, and ABI, including
`linux-musl` versus `linux-gnu`. It does not identify the runtime libc version.
The compiler field reports the compiler actually used, not the minimum supported
Rust version. See [installation](/start/installation/) for build metadata inputs.

### Tendns TXT Generation

[Tendns](https://github.com/cfal/tendns) is a Rust library and DNS forwarder for
publishing encrypted A, AAAA, and CNAME entries in ordinary DNS TXT records.
A tendns-aware resolver uses a shared discovery key to decrypt them and resolve
the published names.

`generate-tendns-txt` creates an encrypted TXT publication offline, without a
BlazeCore configuration file or DNS-provider access. Supply an existing 32-byte
unpadded base64url discovery key through `TENDNS_KEY`, not a command-line option.

```bash
read -r -s -p 'Tendns key: ' TENDNS_KEY
export TENDNS_KEY
blazecore generate-tendns-txt \
  --name example.com \
  --entry nas:A:192.0.2.10 \
  --entry nas:AAAA:2001:db8::10 \
  --entry web:CNAME:service.example.net \
  --valid-for-secs 86400
unset TENDNS_KEY
```

`--name` is the public TXT owner. Each repeatable `--entry LABEL:TYPE:VALUE`
adds an A, AAAA, or CNAME entry; use `@` for the owner itself or a single label
such as `nas` for `nas.example.com`. A CNAME must be the only entry for its name.
The default validity is 86,400 seconds from generation, independent of DNS TTL.
Regenerate the publication before it expires.

Standard output contains only the encrypted `td1.` value. Publish that value as
TXT at the specified owner using your DNS provider. Values longer than 255 bytes
must be split into adjacent strings within **one TXT record**, without adding
spaces to the data or creating separate records for the fragments.

The value represents a whole publication, not an update to an existing one.
Replace or remove the old `td1.` value when updating; merely adding the new value
alongside it leaves both active. An invalid or expired value makes the lookup
fail even when another value at the same owner is valid. Generation does not
enable tendns resolution in BlazeCore; runtime activation is not available yet.

### Configuration Diagnostics

See the [configuration model](/start/configuration-model/#file-formats) for
YAML and strict JSON formats, validation, and generation rules.

The [Local Management API](/operations/management-api/) can request reloads on
an opted-in Unix socket.

Check the same set of files that will be used at startup:

```bash
blazecore check groups.yaml listeners.yaml
```

Configuration decoding failures identify the input file and the entry's
zero-based `config[N]` index. Rule-group decoding also identifies `rules[N]`
(or `rules` for a single object). For example, an unsupported field in the second
rule source of the third entry reports `config[2]`, `rules[1]`, and the unknown
field. YAML syntax and duplicate-key errors retain the parser's original
diagnostic and line/column information when available, rather than adding an
entry prefix. For `config[N]` decoding errors, a trailing line/column (if any)
marks the start of the file's top-level list, not entry N or the failing field;
use the `config[N]` and `rules[N]` paths for that context.

Errors during certificate loading and semantic validation name the input file
set, not an inferred single culprit: group references can span files. Checks use
the native validation path, including graph and transport-composition checks.
Named PEM entries accept only `pem` and exactly one of `path` or `data`; unknown
fields are rejected rather than ignored. TCP settings likewise reject unknown
fields; their only current field is `no_delay` (default `true`).

Diagnostics do not include full YAML excerpts. They are not a redacted config
export: user-defined names, paths, and some invalid values can appear in errors.
Review diagnostics before sharing them. No normalized-config output is provided.

Offline regression coverage runs native preparation checks for a curated subset
of examples listed in `src/config/tests.rs`. Other examples may need
deployment-specific certificates, keys, files, or platform support; parsing an
example alone does not establish runtime validity.

Editor schema generation is not part of this reference. The native parser and
validator remain authoritative for accepted configuration.
