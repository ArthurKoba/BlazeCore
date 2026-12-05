---
title: "Clash Controller"
description: blazecore clash controller configuration.
---

The CLI can expose a documented subset of the Clash API. The controller is
disabled unless a listener is configured. It does not change existing groups'
round-robin behavior.

```yaml
- clash_api_address: "0.0.0.0:9090"
  secret: "replace-with-a-strong-secret"
  cors_origins: ["https://dashboard.example.com"]

- clash_api_path: "/run/blazecore/clash.sock"
  secret: "replace-with-a-local-secret"

- cache_file_path: "./cache.db"
```

`clash_api_address` accepts one address or a list, using the ordinary server
address syntax. Use either `clash_api_address` or `clash_api_path` per entry.
Multiple entries share selectors, connections, counters, and resource budgets;
they are not separate tenants. Each has its own secret and browser origins.
Listener definitions and `cache_file_path` require a restart to change.

Every listener requires a nonempty secret. HTTP uses `Authorization: Bearer
<secret>`; supported WebSocket upgrades also accept `?token=`. Browser origins
must exactly match `cors_origins`, unless `cors_origins: ["*"]` explicitly allows
any origin, including opaque (`null`) origins. This applies to HTTP and WebSocket
requests and does not disable authentication. Prefer exact origins when possible.
With `*`, any website can attempt authenticated requests; use a long random secret.
The default empty list permits authenticated clients without an Origin header
but rejects requests carrying one. Only a standalone `*` acts as a wildcard;
literal `null` entries are not accepted. Optional `allow_private_network: true`
enables private-network preflight responses for allowed origins, not mixed-content
bypass. Protect TCP with a firewall and external TLS termination. Unix sockets
require an absolute path in an existing owner-only directory and are created
with mode `0600`. Browsers need an HTTP reverse proxy to use a Unix socket.

Opt into manual selection explicitly:

```yaml
- client_group: outbound
  type: selector
  default: east
  client_chains:
    - chain:
        - name: east
          address: "east.example.com:1080"
          protocol: {type: socks}
    - chain:
        - name: west
          address: "west.example.com:1080"
          protocol: {type: socks}
```

Rules continue to use `client_chain: outbound`. A selector chooses an immediate
named member or referenced group; inline clients, pool wrappers, and multi-hop
members require `name`. See [whole-path groups](/routing/groups/#client-group) for naming,
`Relay` nodes, and alternatives with different hop counts.
The group discriminant is `type`: `round-robin` (the default), `selector`,
or `url-test`. The removed `strategy` field and unknown types are errors.
Round-robin weights immediate alternatives rather than flattened leaves;
duplicate membership and existing UDP filtering are preserved. A selected
branch without UDP support fails new UDP flows instead of silently falling back.
Selection changes affect new flows only; existing streams, UDP destinations,
DNS connections, and WireGuard associations remain pinned until reopened.
Optional client and server/TUN `name` fields provide stable dashboard identities.
Generated anonymous names are stable only for unchanged definition sites.
Unnamed inline clients appear as `client-N-M` catalog identities, except direct
clients with neither `address` nor `bind_interface`, which appear as `DIRECT`. Set
`name` on each client for readable labels; naming its enclosing chain does not
rename its constituent clients.

Connection `chains` lists selected clients in reverse hop order (last hop first),
with their enclosing groups following them. A group enclosing several hops is
reported once after those hops; independently repeated group references remain
repeated. This is a selection trace, not a list of network connections. An initial
`DIRECT` stage followed by a proxy opens the connection to that proxy, not to the
final destination.

Automatic selection does not require a controller listener or a cache file:
see the [URL-test example](/examples/url_test/) for a complete file.

```yaml
- client_group: fastest
  type: url-test
  url: "https://probe.example.com/generate_204"
  interval: 300       # seconds, 1..86400
  timeout: 5000       # milliseconds, 1..60000, no longer than interval
  tolerance: 50       # milliseconds, 0..65535
  lazy: true
  client_chains:
    - chain:
        - name: east
          address: "east.example.com:1080"
          protocol: {type: socks}
    - chain:
        - name: west
          address: "west.example.com:1080"
          protocol: {type: socks}
```

Only `url` is required for `url-test`; the values above are the other defaults.
Literal URL addresses denied by probe policy (including loopback, link-local,
multicast, unspecified, and synthetic benchmark addresses) are configuration errors.
Locally resolved hostnames are subject to the same destination policy at probe time.
Literal URLs overlapping configured or retained fake-IP ranges are also rejected.
`default` is selector-only. `url`, `interval`, `timeout`, `tolerance`, and `lazy`
are url-test-only. Members must be nonempty and distinct; references to nested
groups are supported. Explicit names are recommended for automatic inline members.

Selection uses the fastest fresh healthy result for the configured URL, among
members eligible for that hop and transport. A healthy incumbent stays selected
unless another member improves its delay by more than `tolerance`. TCP and UDP
have separate incumbents; an automatic group can choose a UDP-capable alternative
even when its fastest TCP member does not support UDP. Nested manual selectors
still restrict eligibility, and intermediate chain hops only need TCP support.
Changing selection affects new connections, not established streams or associations.

There is one initial check after activation, including for lazy groups. Thereafter
`lazy: true` normally checks only groups used by new forwarding connections during
the last interval. Every effective manual selector change also makes all URL-test
groups due for a check, including idle lazy groups unrelated to that selector.
An active round finishes before the new check starts.
Probes, dashboard reads, and WireGuard carrier maintenance never count as use.
New outbound connections through a WireGuard endpoint wake its carrier groups,
including nested carriers, without changing their existing associations. Inbound-only
endpoints and long-lived flows need `lazy: false` for continuous checks. `lazy: false` checks idle
groups too. Samples older than `2 * interval + timeout` are stale and cannot win
on delay. Without fresh healthy results (startup, all dead, stale, or locally
unavailable probes), retain the eligible incumbent, or choose the first eligible
member in configuration order. This is best-effort routing, not fail-closed routing.

Unambiguous remote connection errors request a rate-limited recheck (at most once
per second); they do not mark the configured URL dead based on a different user
destination. Local overload and unsupported operations do not penalize health.
HTTP/2 adapters preserve matching transport-error causes for this classification.
This is best effort when a protocol replaces a failure with a generic cancellation:
for example, XHTTP upload cancellation can lose the original cause and count as a
remote failure.
User payloads are never retried across candidates. Probes use HTTP HEAD and accept
any HTTP response status, without redirects; HTTPS certificates are verified.
Checks use the generation's guarded system probe resolver and each member's
declared chain, not a caller's surrounding route or DNS bootstrap.
Background results update only the group performing the check. API probes with
the same normalized URL and wildcard/default expected status also update matching
groups. Other URLs and explicit status expectations cannot overwrite selection
samples. Nested automatic groups use their shared group state.

Periodic and API probes share a 16-probe limit. Each automatic member check gets
its full timeout after admission; waiting for capacity does not consume that
timeout or change health. An admitted check that times out records a failure.
Due groups start in catalog order, and each round checks members in configuration
order. Rounds have no overall deadline and can exceed the configured interval
under load. Under sustained saturation, reduce group size or adjust
timeouts/intervals, or expect unprobed/stale members. Scheduling has one-second
granularity and does not overlap rounds within a group; other groups can run while
a slow round is in flight. Activation/reload cancels old work and rejects obsolete
results; an interrupted round is immediately eligible when its generation resumes.
New committed generations start with unprobed health.

Manual API group probes retain a request-wide deadline, including queue time.
Expiry after queued admission is inconclusive and preserves prior health.
API batches prioritize members with no full-budget API attempt, then the oldest
such attempts; automatic rounds do not track or use these priorities.
Long automatic rounds can keep capacity busy across multiple member timeouts,
causing single-node API probes to report busy or API group probes to time out.

The controller reports `type: URLTest`, group TCP `now`, optional `udpNow`,
`testUrl`, and selected-member `health` (`unprobed`, `healthy`, `dead`, or `stale`).
Its `alive` is true only for fresh healthy results. Manual selection PUTs for
automatic groups are rejected; automatic choices are neither pinned nor persisted.
Leaf histories remain bounded to ten samples per URL and eight URLs. Automatic
selection retains its configured-URL samples independently of API eviction.
API full-budget attempt timestamps for configured URLs also survive eviction;
other attempt URLs are capped at eight per member for each of filtered and
unfiltered probes.
All occurrences of a URL-test group share its samples and TCP/UDP incumbents.
There are no route contexts, per-occurrence probe rounds, or contextual samplers.
Forwarding and dashboard selection consult the same group state, subject to each
caller's transport eligibility. Dashboard reads do not change forwarding incumbents.
Any effective manual selector change clears all
URL-test samples and incumbents and fences in-flight results, even for unrelated
groups. Selecting the same effective choice preserves samples. Groups become due
again, after any active round finishes; no selector dependency graph is maintained.
Surrounding route choices do not create additional health identities. Complete
chains declared as members are probed end to end. External caller prefixes and
suffixes are not tested. URL-test groups are not supported by FFI.
Probe connectors have separate round-robin counters, so probes never advance
forwarding counters.

## Persistence

Only one `cache_file_path` is allowed across all input files. Its absence disables
persistence; relative paths resolve against the process working directory.
The file is blazecore-specific versioned JSON, not a sing-box/Mihomo database. Parent
directories must exist, and Unix cache/lock files must be private. Explicit API
choices take precedence over `default`, then the first member. Startup/reload
never save defaults or rewrite YAML. Every accepted selection PUT saves before
publishing the new choice. Failed saves leave routing unchanged. An error after
atomic replacement can leave an unacknowledged choice on disk; logs report this
durability uncertainty. Saved entries for removed groups are retained. Both reads
and writes are limited to 1 MiB; remove obsolete entries only while blazecore is stopped.

## API behavior

The [Local Management API](/operations/management-api/) can administer managed
inbounds and request reloads on opted-in Unix listeners.

Supported endpoints include `/version`, read-only `/outbound-capabilities`,
read-only `/configs`, `/proxies`, `/group`,
selector PUTs, node/group `/delay`, read-only `/rules`, `/connections` snapshots
and DELETE cancellation, plus WebSocket/NDJSON `/traffic`, `/memory`, and `/logs`.
Provider collections return `{"providers":{}}`. TCP upload counters measure
bytes accepted from the relay by the tracked outbound stream. TLS record
headers in those bytes count toward upload, including any added while preparing
the initial prefix. The streaming TLS record adapter adds extra headers after
that accounting point.
UDP counters measure datagram payload bytes, including outgoing Anti-DPI copies.
Network headers, carrier padding, and transport retransmissions are excluded.
Probes, internal DNS/carrier traffic, and unauthenticated camouflage/fallback forwarding are excluded;
synthetic fake-DNS answers and ICMP are not represented as connections.
Connection speeds are derived by the dashboard from successive byte counters.
Process/GeoIP data is not fabricated.

Authenticated `GET /outbound-capabilities` returns the build's version 1
snapshot shared with the CLI, Rust, and C interfaces. It reports supported
profiles, protocol-map keys and explicit actions, Direct socket options, and
manual probe transports. The response is available before forwarding traffic
and requires no configured Anti-DPI profiles. [Outbound capabilities](/operations/cli/#outbound-capabilities)

In `/connections`, `blazecoreUdpRepeats` reports `datagrams` and
`payloadBytes` for successful Anti-DPI UDP copy sends. Each live connection
reports its own counts. Top-level counts include current and closed flows
and reset with the connection registry. The field is omitted in either place
until that scope has a successful copy. These payload bytes are already
included in `upload` and `uploadTotal`. The counters measure socket acceptance.

In `/connections`, `blazecoreTcpWriteBoundaries` reports `reached` and
`skipped` for planned Anti-DPI TCP write boundaries. A boundary is reached
when the outbound socket accepts the write through that position. Remaining
boundaries count as skipped on successful write half-close. Counts are
available without connection notes. Each live connection reports its own
counts, while the top-level totals include active and closed flows for the
lifetime of the registry. The object is omitted when both counts are zero.
These counts describe write boundaries, independent of TCP segmentation and
TLS record boundaries.

The top-level `blazecoreAntiDpiRejects` field reports `tcpFlows` and
`udpDestinations` rejected by Anti-DPI protocol maps, including explicit
`{action: reject}` branches and `unmatched: reject`. Each TCP flow and each live
UDP destination entry contributes at most one decision. The field appears after
the first rejection and resets with the connection registry.
After the first TCP rejection, `tcpReasons` breaks the TCP total down into
`explicitTls`, `explicitHttp`, and `unmatched`. The first two count recognized
protocols denied by an explicit branch. `unmatched` counts refusals under the
map's fallback policy.

`GET /rules` returns the `rules` array and `blazecoreGeneration` for the same
active configuration. Compare this ID with the `blazecoreGeneration` on an
individual `/connections` row to identify flows still using an earlier
configuration during reload draining.

For an allow rule that resolves to one Direct hop, `blazecore.direct` lists
configured socket options: `ip_family`, `max_segment_size`,
`receive_window_clamp`, `udp_hop_limit`, `udp_hop_limit_datagrams`, `tcp_hop_limit`,
`tcp_user_timeout_ms`, `tcp_notsent_lowat_bytes`,
`udp_dont_fragment`, `udp_allow_ipv4_fragmentation`, and
`udp_ipv4_option_padding_bytes`. For example,
`{"ip_family":"ipv4_only","udp_allow_ipv4_fragmentation":true}` describes an
IPv4 Direct route that allows the kernel to fragment UDP. Default options are
omitted. A rule with no options, multiple route alternatives, or multiple hops
omits the object. This metadata describes the compiled route policy. Socket
and packet observations are separate.

In `/rules`, an Anti-DPI allow rule includes `blazecore.anti_dpi` with the
configured strategy kind for each applicable transport. For example,
`{"tcp":"tls_record_split","udp":"discord_discovery_repeat"}` identifies a
rule with both profiles. TCP and UDP protocol maps list configured branches
under `tcp_protocols` and `udp_protocols`. Named profiles appear as strategy kind
strings. Explicit branch actions appear as `{"action":"pass"}` or
`{"action":"reject"}`, for example
`"tcp_protocols":{"tls":"tls_record_split","http":{"action":"pass"},"unmatched":"reject"}`.
UDP maps use `quic`, `discord`, `stun`, `wireguard`, and `dtls` as branch names. For both maps,
the `unmatched` field is omitted for the default `pass` policy. Other
rules omit `anti_dpi`. The rule view describes the configured plan using
strategy kinds in place of profile names. For a
named Direct outbound, `/rules` shows `tcp_inspection_timeout_ms` and
`tcp_inspection_max_bytes` when those settings are explicitly configured. These
limits apply when prefix inspection is needed only for the selected profile.
`/rules` shows `tcp_reject_before_dial` only when it is enabled. See the
[Direct route rules](/routing/rules/#anti-dpi-for-direct-routes) for the SOCKS
reply and inspection order.
When a rule configures UDP repeats, `udp_repeats` lists the effective
settings under `quic`, `discord`, `stun`, `wireguard`, or `dtls`. A protocol-map branch appears
only when it names a repeat strategy. Each entry gives `repeat_copies`, `repeat_delay_ms`,
`repeat_window_ms`, and `max_repeat_payload_bytes`. The delay is `null`
for immediate repeats, the window is `null` when there is no deadline, and
the payload budget is `null` when there is no byte cap.
An entry includes `repeat_hop_limit` when the profile explicitly configures
the Hop Limit for its optional copies on Linux or Windows.
The QUIC entry and the DTLS entry with fragmented ClientHello support include
`max_initial_datagrams`.
The DTLS entry includes `repeat_after_cookie` when the selected profile follows
HelloVerifyRequest.
For `quic_initial_reorder`, `quic_reorder_hold_ms` and
`quic_reorder_max_initial_datagrams` report the effective deadline and datagram
limit for the flight. `quic_reorder_initial_order` and
`quic_reorder_inter_send_delay_ms` appear when configured. A named protocol map
can report these alongside repeat budgets for its other protocols.

The `udp_initial_repeat` strategy lists both QUIC and Discord. The Discord
entry shares the copy count, delay, and configured copy Hop Limit. Its effective window is 300 ms with
pacing and `null` for immediate repeats, and its payload budget is `null`.
The existing top-level `max_repeat_payload_bytes` still appears when
explicitly configured for the QUIC repeat window. Use the optional
`/connections` notes to see what happened on an actual flow.

An active connection opened through `anti_dpi_auto` reports
`blazecoreAutoSelection` in the HTTP and WebSocket `/connections` snapshots.
Its `profile` is the configured name. Its `outcome` is `verified` after a
successful probe or `fallback` for the configured fallback profile.
The field is available independently of `connection_notes`.

Optional `connection_notes: true` on a Clash API entry (`clash_api_address` or
`clash_api_path`) adds setup notes to active `/connections` objects, over HTTP and
WebSocket. It defaults to false; changing it requires a restart.
If any controller enables it, all controllers expose notes. In zashboard, open a
connection's details and select **Raw** to inspect `notes` (`elapsedUs`, `phase`,
`text`), alongside its existing generation, destination, selected chain, and rule
metadata.

Notes describe preparation, routing choices, inbound-resolver calls, and outbound
setup. They are best-effort: rejected/failed setup and closed connections have no
retained history or separate debug endpoint. A dashboard may retain previously
sampled connections, but short-lived connections can be missed. DNS notes cover
existing routing/dial call boundaries, not resolver cache/upstream internals or
remote DNS. Initial UDP prechecks and local-DNS handling are not observed.
Notes contain hostnames and addresses, never payloads, credentials, or error
messages; errors use only their kind.
They may reveal outbound proxy server hostnames and IP addresses not otherwise
exposed by the API.

Selected Anti-DPI outbounds add `setup` notes with a strategy kind and event,
for example `anti_dpi strategy=tcp_pipeline event=prepared write_boundaries=1`.
`selected` means the outbound is established. `prepared` reports a detected
TLS record split, a change to buffered input, or planned TCP write boundaries.
`write_boundary` reports a planned boundary reached by bytes accepted for
writing, while TCP segmentation remains up to the operating system and network.
`write_skipped reason=stream_ended` counts the planned boundaries still unreached
when the outbound write half closes successfully. `remaining_boundaries` counts
boundaries, and earlier `write_boundary` events still apply.
`repeat_sent` reports an additional QUIC Initial, Discord IP Discovery, STUN
Binding Request, WireGuard handshake initiation, or DTLS ClientHello datagram
accepted for sending.
`initial_pair_reordered` means the outbound accepted both original QUIC
Initial datagrams for sending in reverse order.
`initial_flight_reordered` reports the number of originals accepted for sending
in a reversed flight of three or four datagrams.
For `udp_initial_repeat`, `classified protocol=quic` or
`classified protocol=discord` records the behavior chosen for the first
successfully sent datagram.
`skipped`, `repeat_skipped`, and `repeat_failed` describe inapplicable input,
a skipped copy, or a failed extra write. The `repeat_skipped` reason is
`socket_busy`, `deadline`, or `payload_budget`. Anti-DPI notes contain no
profile names, hostnames, payloads, or system error messages.

A paced copy whose earliest send time reaches or exceeds its deadline records
`repeat_skipped reason=deadline` before it is queued.

At most 256 connections (including pending setup) collect notes at once. Each
buffer holds 32 events with at most 128 UTF-8 bytes of text each, plus an overflow
summary when read. New connections skip notes while all slots are occupied.
Buffers reserve at most 8 KiB each, 2 MiB in aggregate, excluding allocator/RSS
overhead and snapshot copies/JSON. Closing or abandoning a connection releases
its buffer when its last reader finishes. The budget is shared across reloads.
With notes disabled, no note buffers or resolver wrappers are allocated.
When enabled, notes add setup work and snapshot copying/serialization: the
controller samples every second even without subscribers; HTTP requests and
custom-interval WebSocket subscriptions can request additional snapshots.

Delay tests send HTTP HEAD through actual outbounds, verify HTTPS certificates,
and never follow redirects. A leaf test is standalone, not a test of every chain
containing that leaf. Unused WireGuard nodes remain inactive and cannot be probed
until referenced by a forwarding or DNS rule. Direct probe destinations cannot be
loopback, link-local, unspecified, multicast, or synthetic fake-IP addresses.
Remote proxies may resolve names differently: this is authenticated administrative
network access, not an API for untrusted users.

The compatibility target is zashboard revision
`6225aac84439425ae4f4493437b110a314753436`, not full Mihomo parity. Only rule mode
is offered, with no synthetic `GLOBAL`. Use `disableUpgradeCore=1` in the dashboard
backend settings. Unsupported controls can still be visible: config editing,
API reload/restart, upgrades, provider updates, rule disabling, DNS/cache
maintenance, and dashboard storage sync return explicit errors, never fake success.
No UI download/hosting is included. Controller/cache entries are rejected by FFI.

See [the complete example](/examples/clash_api/). Controller connections share
a limit of 64, subscriptions 16, probes 16, and bound sockets 16. Request heads
must finish within 15 seconds of accept or the preceding response; ordinary
request bodies have a 10-second deadline and 64 KiB limit. Established subscriptions
are exempt from header idle expiry and have bounded queues/write deadlines.
Responses are limited to 32 MiB. An oversized connection snapshot closes its
WebSocket with code 1009 and reason `response exceeds 32 MiB`; tracking continues
without truncating the connection list.
Configuring a controller, `cache_file_path`, or any selector/url-test group enables the
catalog and its 16,384-node limit. Names must be nonempty, unique, at most 256
bytes, and contain no control characters. `DIRECT`, `REJECT`, and
`GLOBAL` are reserved. Configuration preparation rejects `/rules` or base
`/proxies` responses larger than 32 MiB. Group delay requests support at most
1,024 immediate members.
