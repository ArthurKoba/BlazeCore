---
title: XHTTP / SplitHTTP
description: XHTTP client and server configuration, modes, limits, and interoperability.
---

**Complete example:** [xhttp.yaml](/examples/xhttp/). Generate certificates and replace demo credentials before deployment.

`type: splithttp` is an alias for `type: xhttp`. XHTTP wraps an inner proxy
protocol, which still handles authentication and destinations. The complete
example covers all three modes and H1, H2, and H3.

## Server

Place `type: xhttp` in the listener's `protocol`: directly on TCP for cleartext
H1/h2c or on QUIC for H3, or inside a TLS/REALITY target for H1/H2. `protocol` is the required inner server
protocol. `path`, `host`, and `matching_headers` select which requests are
accepted; `mode: auto` accepts all supported modes by default. Add `limits`
to constrain sessions, requests, and buffered bytes on an exposed listener.

## Client

Place `type: xhttp` in a client hop's `protocol`. `protocol` is the required
inner client protocol. Match the server's `path`, `host`, and any required
`matching_headers` values using client `headers`. The defaults are
`mode: auto`, `http_version: auto`, `download_idle_timeout_secs: 900`, and
`packet_pipeline_depth: 30`. The client `pool` defaults to three H2/H3
connections, at most 64 H1 connections, and a 60-second idle timeout.

Use `download_settings` with `packet-up` or `stream-up` to send the download
GET to another address on the selected proxy chain. The two addresses must
reach the same XHTTP server session. `address` includes the port. `host` and
`path` override the upload values for downloads. `headers` overrides individual
headers by name. Download inherits the upload settings by default. Use
`http_version` and `security` under `download_settings` to select a different
HTTP version or separate TLS/REALITY credentials. A `security` value of
`{ type: direct }` selects plaintext TCP or QUIC's own TLS. For TCP TLS or
REALITY, use the corresponding client wrapper with `protocol: { type: noop }`.
Use `transport`, `tcp_settings` or `quic_settings` for an independent socket at
hop 0. Both legs share the session ID. Download can override its placement,
key, and padding through `session_id_placement`, `session_id_key`,
`x_padding_bytes`, and `padding`. A split needs two carrier connections.
Under REALITY, `mode: auto` selects `stream-up` when a download address is
configured.

## Session and packet sequence placement

Set the same `session_id_placement` and `seq_placement` on both peers.
Each accepts `path`, `query`, `header`, or `cookie` and defaults to `path`.
The sequence number is sent only on packet-up uploads.

Use `session_id_key` and `seq_key` to override the field names. Headers
default to `X-Session` and `X-Seq`. Query parameters and cookies default
to `x_session` and `x_seq`. Path segments use no keys. When both placements
are outside the path, the configured path is used without adding a slash.

BlazeCore also accepts the Xray field names `sessionIDPlacement`,
`sessionIDKey`, `seqPlacement`, and `seqKey`. If the Xray peer uses
`extra`, put these fields inside it.

## Uplink method, data and padding

Set client `uplink_http_method` to select the uplink HTTP method. It defaults
to `POST`. The server accepts uplink methods from the peer and can restrict
them with an explicit `uplink_http_method` setting. `GET` uplinks require
`packet-up` and carry a sequence number. The download request uses `GET`
without a sequence number. `OPTIONS` with valid padding can carry an uplink
when the request lacks the CORS preflight method header.

`uplink_data_placement` selects `body`, `header`, `cookie` or `auto`.
The client sends body data in `auto`. The server accepts header, cookie and body
data in `auto`. `header` and `cookie` require `packet-up`. Both peers must agree
on `uplink_data_key` when using header or cookie data. It defaults to `X-Data`.
`uplink_chunk_size` controls the size of each encoded header or cookie chunk.
BlazeCore limits raw header or cookie uploads to 4096 bytes per request so they
fit within the default header budget with ordinary metadata.

`x_padding_obfs_mode: true` enables `x_padding_placement` with `queryInHeader`,
`query`, `header` or `cookie`. Configure `x_padding_key` and `x_padding_header`
on both peers. `x_padding_method` selects `repeat-x` or `tokenish`.
`x_padding_bytes` sets the size or range. For `tokenish`, the range describes the
HPACK Huffman length. `session_id_table` and `session_id_length` control outbound
session IDs. The default is a UUID. BlazeCore accepts Xray's camelCase names for
these fields and supports its predefined tables such as `Base62` and `HEX`.
The inbound HTTP field limit also bounds inbound session IDs. Generated IDs are
capped at 1 MiB and must fit the peer's HTTP field limit. Packet-up cookie data
uses `x_data` when `uplink_data_placement: cookie` omits `uplink_data_key`.

## XMUX and HTTP/2

Client `xmux` sets a target number of logical HTTP clients with `max_connections`
or a concurrent session limit per logical client with `max_concurrency`. A logical
client can open another H2 or H3 connection when its transport has no free stream.
Use `c_max_reuse_times`,
`h_max_request_times` and `h_max_reusable_secs` to limit reuse. The default
profile targets three reusable clients, samples a budget of 600–900 HTTP
requests and reuses each client for 1800–3000 seconds. Active streams retain
their carriers during rotation. Split downloads have a separate `xmux` profile
under `download_settings`. An explicit `pool.max_connections` caps physical
connections across both legs, including carriers with active streams.
`h_keep_alive_period` sets H2 and H3 keepalive in seconds. The defaults are 45
seconds for H2 and 10 for H3. Set `-1` to disable health checks.
H1 uses separate request lanes for download and upload. They share the logical
client on a common endpoint. Packet-up returns its upload connection to that
client's pool after the final response is drained. A later session can reuse it
on the same route. Idle upload sockets count toward `pool.max_h1_connections`
and can be evicted to admit new connections.

Server `h2_params` accepts Xray `h2Params` field names for stream limits,
HPACK encoder and decoder tables, frame size, and receive windows. BlazeCore
applies its resource limits to the windows and request capacity. `SendPingTimeout`,
`PingTimeout` and `WriteByteTimeout` use integer nanoseconds. A nonpositive
`SendPingTimeout` disables idle probes, and a nonpositive `PingTimeout` uses 15
seconds when probes are enabled. `PermitProhibitedCipherSuites` can allow legacy
TLS 1.2 suites already enabled on the listener. `StrictMaxConcurrentRequests`
applies only to Go's outbound HTTP transport, and JSON supports only `null` for
Go's `CountError` callback.

For H3, use `quic_params` on the client, server or `download_settings`.
The block accepts Xray's `quicParams` names for congestion control (`bbr`,
`reno` or `force-brutal`), receive windows, `maxIncomingStreams`, `maxIdleTimeout`,
`keepAlivePeriod`, `disablePathMTUDiscovery` and `disableGSO`. The idle and
client keepalive periods are in seconds. Quinn uses fixed receive windows,
bounded by the configured initial and maximum values and by BlazeCore's global
QUIC limits. An explicit QUIC keepalive takes precedence over XMUX keepalive.
On a server, `disableStatelessReset: true` suppresses QUIC Stateless Reset
responses. The listener still issues reset tokens as part of the handshake.

HTTP/3 uses BBR with the `standard` profile by default. Use `bbrProfile` to
choose `conservative`, `standard` or `aggressive` on either side. The
profiles set the startup duration, congestion-window gains, rate-based pacing
and ACK aggregation policy after the QUIC handshake.

For `force-brutal`, set `brutalUp` to the send rate, for example `"2 mbps"`.
The same field sets the send rate on either side of an XHTTP connection.
It must represent at least 65536 bytes per second. Set
`brutalDisableLossCompensation` to keep pacing at the configured rate
when packets are lost.

Set `quic_params.debug: true` to enable diagnostics for BBR or Brutal on
that transport. Set the log target `blazecore::xhttp::quic_congestion` to
`info` for startup, phase and MTU changes, and Brutal's rolling ACK and
loss statistics. Set it to `trace` to include each BBR feedback event with
the congestion window, pacing rate, bandwidth estimate and minimum RTT.

HTTP/3 clients use the Chrome QUIC profile by default. Set
`quic_params.disableChromeParrot: true` to select native QUIC settings.
The Chrome profile uses a dedicated UDP socket per connection, a 1250-byte
Initial and Chrome connection ID lengths. It advertises a 30-second idle
timeout and caps its stream counts and receive windows at BlazeCore's
resource limits. The client always allows the three HTTP/3 control and QPACK
streams, including when the application stream limit is one.
The profile uses Xray's QUIC transport parameter layout. Its default receive
windows follow BlazeCore's resource caps. To match the reference window sizes,
set `global_settings.quic_receive_window` to 15728640 and
`global_settings.quic_stream_window` to 6291456. The default key exchange
groups use the matching QUIC ClientHello shape. An explicit
`quic_settings.key_exchange_groups` keeps the native TLS ClientHello and
honors the allowlist. The profile also uses the reference Initial packet
numbering and layout. The client acknowledges the server's Handshake
flight before sending its Finished in a separate datagram.

## Browser Dialer

Set `BLAZECORE_XHTTP_BROWSER_DIALER=127.0.0.1:8080` before starting the CLI,
then open `http://127.0.0.1:8080/` in the browser and keep the tab open.
The CLI also recognizes `xray.browser.dialer` and `XRAY_BROWSER_DIALER`.
The browser handles packet uploads and the corresponding streaming downloads.
Use `packet-up` or `auto` on a first-hop outbound, with an HTTP authority the
browser can resolve and a certificate it trusts when using HTTPS. The browser
applies its usual origin, certificate and cookie policies. REALITY continues
to use its native carrier. `check`, startup and reload reject an incompatible
mode or later-hop placement when an upload or download uses the browser.
`check` validates the dialer address without opening a listener. The dialer
page and worker WebSocket listen on
loopback and validate the worker's page origin and token.

## Modes and transport

- `http_version: auto`: H1 for plaintext TCP, H2 for TLS/REALITY, H3 for QUIC.
  An explicit TLS ALPN of `http/1.1` selects H1. Explicit plaintext H2 uses h2c
  prior knowledge, not HTTP Upgrade.
- Client `mode: auto`: packet-up normally, stream-one under REALITY with a
  shared endpoint, and stream-up under REALITY with `download_settings`. Servers
  default to accepting all modes. Stream-one uses one request; stream-up uses
  separate streaming upload/download requests; packet-up uses bounded POSTs.
- Packet-up cannot transmit upload EOF. Use a streaming mode when the target
  must receive EOF before responding. After upload shutdown and packet acknowledgements,
  client `download_idle_timeout_secs` bounds the download-only tail (900 seconds,
  or 15 minutes, by default; must be positive). Download forwarding and successful
  local reads reset this timer. Expiry reports a timeout, not a successful EOF.
  Peer EOF or dropping the stream closes it immediately. An idle timeout cannot
  prove delivery of queued uploads; allow for the destination's expected stalls.
  Streaming bodies require unbuffered proxies. H1 stream-one closes the whole HTTP
  connection when its response ends; use H2/H3 or stream-up for remote-first half-close.
  In stream-up/auto server mode, normal download EOF allows an unclaimed streaming
  upload 30 seconds to attach; an absent upload is then reaped. Packet uploads do
  not receive this grace period.
- H1/H2 preserve selected upstream proxy chains. H3 must be the first proxy hop;
  it reuses the existing QUIC/H3 dependencies, not Hysteria2 framing.
- Server `matching_headers` requires every configured header on every request,
  including OPTIONS, so browser preflights without them are rejected. Names are
  case-insensitive; values must match exactly and occur only once, and an empty
  value requires a present, empty header. Requests that fail the check get a
  plain 404 on every HTTP version, without session admission or body reads;
  other requests sharing an H2/H3 connection are unaffected. Configure the
  client's `headers` with the same values, for example
  `matching_headers: { X-Tunnel-Key: "replace-me" }` on the server and
  `headers: { X-Tunnel-Key: "replace-me" }` on the client. Xray clients that
  set `extra` must put `headers` inside `extra`; Xray ignores top-level
  `headers` when `extra` is present. A value may also be a list, such as
  `X-Tunnel-Key: [old, new]`, to accept any one of them while rotating
  secrets. Use `host`, not `matching_headers`, to match Host/`:authority`.
- XHTTP error responses are plain: a status code and an empty body, without
  padding, caching, or CORS headers.
- `host` overrides HTTP authority independently of TLS SNI. Default Referer
  padding, path/query handling, packet sizing/pacing, and stream-up keepalives
  follow modern Xray. `limits` can bound sessions, buffered bytes and requests;
  setup/header deadlines and packet inactivity remain bounded by default.
  An inner TLS client with no explicit `sni_hostname` does not send wire SNI,
  but still verifies the certificate against the proxy hop address.
  `pool` configures connection and idle retention limits.
  Split legs may use different carriers on the same selected route. H2/H3 admission
  respects peer stream capacity. An explicit `pool.max_connections` also counts
  draining carriers and refuses new sessions once it fills.
  Split modes require at least two effective request lanes: two H1 connections,
  or `pool.max_connections * effective_requests_per_connection >= 2` for H2/H3.
  The effective per-connection limit is the smaller of
  `limits.max_requests_per_connection` and `global_settings.max_streams_per_connection`
  when the latter is configured. Peer stream limits can reduce runtime capacity further.
  Stream-one needs only one lane, including REALITY's automatic mode.
- Server `x_padding_bytes` is an acceptance range, independent of
  `server_max_header_bytes` (8192 by default). A wide range can accept clients
  using smaller padding without raising the header cap. To use larger Referer
  padding, raise the cap to fit the padding plus the URL, other headers, and
  HTTP-version framing overhead. Padding within the range is still rejected
  when the request exceeds that cap.
- `packet_timeout_secs` defaults to 300 seconds and measures inactivity, not a
  POST's total lifetime. On the server, each POST's body must keep receiving
  nonempty bytes. Admission waits stay alive while the inner
  stream consumes upload bytes or the original receiver of the missing next
  packet receives bytes. Duplicate bodies, empty packets, download traffic and
  resource wakeups do not count as progress.
  On the client, the timer covers only body transmission: H2/H3 transport
  acceptance, or handoff into Hyper's bounded H1 write buffer. After the body is
  sent, the ACK has no packet or response-header deadline. HTTP 200 acknowledges
  acceptance into the server's bounded packet queue, as in Xray, not delivery to
  the destination. Queued bytes retain their budget permits until consumed.
  Carrier readiness and request headers retain `response_header_timeout_secs`;
  other request types also retain it for response headers. `setup_timeout_secs`
  is unchanged. A live peer that never ACKs can retain bounded client resources
  until the stream is dropped or the transport fails.
- XHTTP client and server admission caps are opt-in:
  `limits.max_sessions`, `max_pending_sessions`, `max_requests`,
  `max_requests_per_session`, `max_buffered_bytes` and `max_session_buffered_bytes`
  default to unlimited. Omitted or `null` caps are unlimited, except that setting
  an aggregate byte or request cap also supplies a per-session safeguard when
  its corresponding session cap is omitted or `null`: `min(max_buffered_bytes,
  4194304)` bytes or 128 requests. The aggregate cap still applies when lower.
  This preserves ordered-packet headroom and bounds one session's admission waiters. Explicit
  session caps override these fallbacks. Values must be positive
  (`max_requests_per_session` must be at least 2).
  `limits.max_requests_per_connection` defaults to 250. Explicit global limits
  still apply. Packet sizes, reorder windows, timeouts and transport flow-control
  windows remain bounded. Without admission or byte caps, overload can consume
  more memory; configure explicit caps when resource isolation is required.
- H2/H3 packet-up follows Xray's paced, write-gated pipeline: the next POST may start
  after the preceding body is transmitted, without waiting for its ACK. Client
  `packet_pipeline_depth` defaults to 30 (minimum 1), matching the reference peers'
  default reorder depth. The window advances only through consecutive ACKs, so
  later ACKs cannot accumulate an unbounded sequence gap at a stalled peer.
  Larger depths require a correspondingly larger peer reorder queue. Explicit
  server request limits must accommodate the effective client POST depth plus
  one reserved head slot in server
  `limits.max_requests_per_session` (31 for the default H2/H3 client depth).
  Lower the client depth when using a smaller server cap; blazecore does not replay
  refused POSTs. Pool, byte and client request limits may reduce the effective depth.
  Each H2/H3 packet-up session can hold up to the effective POST depth plus one
  download slot in the shared pool (31 slots at the default depth). Delayed ACKs
  retain those slots; several stalled or high-latency sessions can fill the pool
  and refuse new sessions, including sessions to healthy destinations.
  The effective client `limits.max_requests_per_session` is an additional
  ceiling: one slot is for the download leg. `limits.max_requests`, when configured,
  bounds outstanding POSTs across a client instance. Reaching
  either client bound backpressures the local writer. Pool limits may constrain
  concurrency further. H1 keeps one ACK-gated POST on a reusable upload connection,
  plus the download connection; it does not open opportunistic upload connections
  or use raw HTTP/1 pipelining. Without an application byte cap it collects one
  bounded successor POST while waiting for the ACK. Explicit global or session
  byte caps retain ACK-gated collection so lookahead cannot occupy memory needed
  by download data preceding the ACK. Use H2/H3 for pipelined packet-up throughput.
  Unsent bytes remain subject to any configured byte budgets;
  successfully transmitted bodies are not retained while awaiting ACKs.
  Outstanding POST payload sizes also count against a separate logical credit
  limit when a session byte cap is configured or derived, bounding peer-side
  backlog without keeping sent allocations or consuming the download's memory allowance.
  Tiny writes are coalesced into allocations of at most 16 KiB while transferring
  their existing byte permits, avoiding per-write metadata and small-DATA-frame
  amplification without throttling datagram-sized writes.
  On the server, the effective `limits.max_requests_per_session` bounds live packet
  requests across carriers, including empty bodies, duplicates and admission waiters.
  One slot is reserved for a missing head packet. An explicit `limits.max_requests`
  additionally bounds all active HTTP request handlers across the service,
  including waiters and streaming requests, and must be at least 2 for split server modes.
  Body pumps start only after packet byte/reorder admission;
  waiting packets do not each absorb an extra four-slot application pipe.
  H2 rejects never-admitted excess POSTs with `REFUSED_STREAM`, preserving the
  existing session. The pinned Xray transport can replay these requests with bounded
  backoff; HTTP 503 cannot provide that recovery. Refusal is not an unlimited-stall
  guarantee or a universal retry mechanism: blazecore does not replay submitted POSTs,
  and Mihomo does not provide Xray's replayable body. H1/H3 per-session overflow
  still terminates the session. Hard limits and inactivity expiry remain backstops,
  not promises of lossless operation under arbitrary overload.
  Attached sessions wait for late predecessors beyond the default 30-packet reorder
  window, subject to packet inactivity and any configured or derived request cap.
  Unattached sessions still reject out-of-window packets.
  Budget `max_session_buffered_bytes` for the desired bandwidth-delay product
  and packet queue, not a fixed POST concurrency multiplier. Server download
  pipes have an independent allowance of the same size, so a full packet queue
  cannot block a write-before-read handshake locally. All pipes still share the
  global byte budget. Smaller budgets remain valid,
  but concurrent bodies can exhaust shared transport credit before their
  predecessors finish. Byte caps do not provide per-session transport isolation:
  stalled consumers or global byte-budget exhaustion can also block other sessions
  on the same carrier. Server packet inactivity timeouts still bound stalled waits.
  Slowly progressing sessions can hold global byte-budget capacity and shared
  carrier flow-control credit indefinitely, so other sessions may time out.
- H2 receive windows default to 4 MiB per stream, 64 MiB per client connection
  and 8 MiB per server connection through
  `limits.h2_stream_window_bytes` and `limits.h2_connection_window_bytes`. The
  stream window is capped by the effective (configured or derived) session byte
  limit and any configured global byte limit. The connection window is capped
  by an explicit global byte limit, with HTTP/2's mandatory 65535-byte minimum.
  The client also clamps its stream window to its connection window. The larger
  default connection window mitigates shared-credit stalls but does not guarantee
  progress under arbitrary paused-reader fan-out.
- Opt-in client `pool.h2_receive_admission: true` admits at most
  `floor(connection_window / stream_window)` downloads per carrier.
  This reserves credit for each admitted download even if other consumers pause.
  With default windows, this allows 16 downloads per carrier. Empty packet
  acknowledgements and continuously drained upload responses do not consume
  download admission. Full carriers spill to another matching-route carrier.
  An explicit `pool.max_connections` also caps this spillover.
  An explicit 8 MiB connection window with 4 MiB streams therefore admits only
  two downloads per carrier. Application-global byte-budget exhaustion can still
  backpressure unrelated sessions; admission does not make that budget fair.
  Byte-budget clamps also reduce admission: for example, a 1 MiB global byte cap
  without an explicit session cap allows only one download per carrier.
  Download-only packet-up tails retain admission until
  peer EOF, cancellation or `download_idle_timeout_secs` expiry; local upload EOF
  alone does not release it. This option defaults to `false`: ordinary packet-up
  connection churn against keep-alive or echo destinations can fill the pool with
  lingering tails. Prefer streaming modes when enabling this admission policy.
  Increase windows and effective byte limits for higher bandwidth-delay products.
  When a global byte cap is set, stream windows above 4 MiB also require an
  explicit `limits.max_session_buffered_bytes` above 4 MiB.
  Transport buffers are additional to application-accounted bytes: window limits
  apply per carrier, not to total RSS. Exposed servers also need connection limits.
- The server bounds the initial TCP HTTP header/preface to four seconds after
  transport setup (or the shorter configured setup timeout). H1 keep-alive idle
  periods and subsequent partial headers have no deadline. For exposed listeners,
  set `global_settings.max_connections` and `global_settings.max_connections_per_ip`.
- Xray's H1 packet-up uploader (observed on 26.10.10) can lose pipelined requests
  when Go GC discards pooled connections with unread responses. Sustained uploads
  to slow destinations can therefore fail despite bounded server backpressure.
  Prefer H2/H3 or a streaming mode for these clients; disabling GC is not a production fix.
- BlazeCore pools physical carriers and applies its own HTTP, session and
  memory budgets. Xray pools Go HTTP clients, each of which can create multiple
  underlying connections. Browser-assisted dialing and Xray's custom H3
  congestion-control and QUIC fingerprint options are outside this transport.
  Legacy Vision requires direct TLS or REALITY. Public CDN compatibility
  requires testing the deployment's HTTP path.
- REALITY XHTTP interoperates with Xray 26.10.29 in both directions over H2,
  including all three modes and `auto`. REALITY prefers X25519MLKEM768 with
  X25519 fallback according to the cover target. Optional `mldsa65_seed` and
  `mldsa65_verify` apply to the outer REALITY configuration, independently of
  XHTTP; see [REALITY client configuration](/protocols/reality/).

