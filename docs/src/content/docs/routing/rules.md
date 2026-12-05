---
title: "Rules System"
description: blazecore rules system configuration.
---

Rules determine how incoming connections are routed.

### Anti-DPI for Direct routes

Define a named profile in `global_settings.anti_dpi_profiles` and select it
with `anti_dpi` on an allow rule. Every alternative of that rule must be a
single Direct hop. Inbound listeners use the shared routing path. Initial
traffic inspection can identify a protocol or a hostname before the rule is
selected. The selected Direct outbound applies the profile when forwarding traffic.
With `sniff: false`, an ordinary TCP route selected from known destination facts
does not wait for another rule's profile to inspect the first bytes. TCP protocol
rules can use a known hostname, IP address, or port to settle a match or a miss
when the decision is the same for TLS, HTTP, and unclassified TCP. A known
earlier route does not wait for a later protocol rule. If choosing a route first
requires DNS, the listener may still inspect before resolution.
When destination facts already identify a profiled Direct route, SOCKS CONNECT
reports the dial result before waiting for prefix bytes needed by that profile.
Prefix inspection required for routing still happens before selecting the outbound.
Match the profile to its intended traffic and add an explicit policy for UDP.
Configuration validation rejects an allow rule whose conditions restrict it to
the transport opposite its scalar profile. If a rule can match both transports,
a transport mismatch ends the connection attempt at the selected rule.

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-split: {strategy: tls_record_split}
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions:
        all:
          - protocol: tls
          - domain_suffix: [example.org]
      anti_dpi: tls-split
    - conditions: {any_destination: true}
      action: allow
```

To share a profile across allow rules, define a named Direct outbound with
`client_group`, `anti_dpi`, and `client_chain`. The latter accepts `direct` or
one inline Direct client with socket settings. Reference the name as the
sole hop in the rule's sole route alternative. Put `anti_dpi` on the named
outbound when using this form. These names are available to allow rules,
including rules shared through `rule_group`.

A named Direct outbound can bind one profile name or a mapping with both
`tcp` and `udp`. The entries select profiles for their respective transports.
A scalar profile keeps its transport requirement. A named Direct outbound
can also use `anti_dpi: {tcp: {tls: tls-split, http: http-host}}`. Supply one
or both TCP protocol entries. Each entry names a TCP profile or sets
`{action: pass}` or `{action: reject}`. At least one entry must name a profile.
Add a UDP profile with the optional `udp` entry. If it is absent, UDP is rejected
before dialing.

For the TCP protocol map, BlazeCore chooses once from the first parsed TLS
ClientHello or HTTP request head, including with `sniff: false`. An explicit
`{action: pass}` forwards the recognized protocol unchanged on the selected
Direct route, including with `tcp.unmatched: reject`. An explicit
`{action: reject}` closes the recognized stream before forwarding any application
bytes, including with `tcp.unmatched: pass`. When no configured branch matches,
`tcp.unmatched: pass` (the default) forwards the stream unchanged and
`reject` closes it before forwarding any application bytes. This includes a
truncated or unsupported prefix that cannot be classified within the inspection
budget. The selection applies to the already chosen Direct outbound and never
falls back to another route. In the deferred SOCKS path, the outbound TCP
connection can be established and SOCKS can acknowledge it before the client
sends the prefix. Policy rejection then closes both connections without
forwarding the prefix.

Set `tcp_reject_before_dial: true` on a named Direct outbound with a TCP map
that can reject, through an explicit reject branch or `unmatched: reject`. If a
SOCKS client is waiting for its reply before sending data, BlazeCore sends and
flushes one success reply, inspects the prefix, and opens an outbound TCP
connection only for an allowed stream. If that later connection fails, the
client sees the stream close after the success reply. The default `false`
preserves the deferred SOCKS behavior, including a failure reply if the
outbound connection cannot be established. Route-matching DNS and inspection
of an already complete prefix follow the same rules in both modes. `/rules`
shows `tcp_reject_before_dial` when it is enabled.

Configuration validation rejects an allow rule whose conditions can match only
protocols denied by the named Direct outbound. For example, a rule restricted
to `protocol: tls` cannot use `tls: {action: reject}`, even with `unmatched: pass`.

When BlazeCore can identify the selected route in advance, the named Direct
outbound can bound its profile-driven TCP prefix inspection. The optional
`tcp_inspection_timeout_ms` accepts 1 to 300 milliseconds and defaults to 300.
The optional `tcp_inspection_max_bytes` accepts 1 to 65,536 bytes and defaults to
65,536. Both settings require a TCP binding that needs prefix inspection.
BlazeCore inspects only the bytes within the limit and preserves any additional
buffered bytes for forwarding if the policy allows the stream. For deferred
SOCKS inspection, the wait starts after the success reply. When routing itself
needs the prefix, the default routing limits apply.

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-split: {strategy: tls_record_split}
      quic-repeat: {strategy: quic_initial_repeat}
- client_group: protected-direct
  anti_dpi: {tcp: tls-split, udp: quic-repeat}
  client_chain: direct
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions: {domain_suffix: [one.example]}
      client_chain: protected-direct
    - conditions: {domain_suffix: [two.example]}
      client_chain: protected-direct
    - conditions: {any_destination: true}
      action: allow
```

### Automatic outbound profile selection

Set `anti_dpi_auto` on a TCP allow rule with one Direct hop. List one to
four existing TCP profiles in preference order and supply an HTTPS probe
URL on the allowed destination. The URL fixes the host and port. Use an
endpoint you control that returns a successful response with a body.
The optional `ca_pem` names a configured CA for a private endpoint.

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-small: {strategy: tls_record_split, record_split_offsets: [4]}
      tls-large: {strategy: tls_record_split, record_split_offsets: [12]}
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions: {all: [{network: tcp}, {domain: [owned.example]}]}
      client_chain: direct
      anti_dpi_auto:
        target: https://owned.example/health
        profiles: [tls-small, tls-large]
    - conditions: {any_destination: true}
      action: block
```

BlazeCore tries a bounded HTTPS exchange through each candidate and uses the
first profile that applies to ClientHello and receives a certificate-verified
response. An attempt dials the first eligible resolved address. With a network
observer, a verified profile is reused for up to 300 seconds while its address
and outbound network remain eligible. A completed round that exhausts its
candidates has a separate 10-second retry interval. During that interval the
route fails closed or uses the configured `fallback_profile` while the address
remains eligible. The fallback uses the same Direct hop and authorized
destination. Each user connection is sent once.

The Windows and Linux daemon observes native network changes and discards
results from an earlier network. Established flows continue on their existing
connections. A rule reload creates fresh selection state. Runtimes without a
network observer perform fresh checks for subsequent flows after completed
rounds.

A named target must remain a named logical destination through routing and
the client's visible TLS server name must match it. Matching an IP shared by
multiple names does not authorize the named target. For literal IP
destinations, use a certificate valid for that IP.

For HTTP/3, add `transport: http3` to an `anti_dpi_auto` configuration on a
UDP allow rule and reference `quic_initial_repeat` or `quic_initial_reorder`
profiles. A domain must match the logical destination and the visible TLS
server name in the QUIC ClientHello. Addressed SOCKS and PacketFlow can
collect that ClientHello across multiple datagrams within the startup
budget. When `sniff: false`, the name is used only for profile admission.
An IP target requires a certificate valid for that IP. The probe verifies
a successful HTTP/3 response after observing the profile's effect on a
datagram. Its selection state is separate from TCP.

HTTP/3 rules use QUIC v1 by default. Set `quic_version: v2` under
`anti_dpi_auto` when both the caller and the probe endpoint use QUIC v2.
The probe and the caller's Initial must use the configured version. A
version mismatch fails before profile selection or manual fallback.

On Linux, a named Direct outbound can set `max_segment_size` to a value from
88 to 32767 bytes. BlazeCore applies `TCP_MAXSEG` to each TCP candidate socket
before connecting. The kernel determines the effective MSS based on the path
and TCP options. The setting is scoped to the chosen outbound socket and leaves
UDP traffic unchanged. Other platforms reject the setting during configuration
validation.

On Linux, `receive_window_clamp` accepts 4096 to 65535 bytes. BlazeCore sets
`TCP_WINDOW_CLAMP` on each candidate outbound TCP socket before connecting.
This bounds the receive window advertised by BlazeCore, and the kernel can
advertise a smaller window. The option leaves inbound sockets and UDP traffic
unchanged. Other platforms reject it during configuration validation.

Use either TCP option on its own, combine them, or add a TCP-capable `anti_dpi`
binding. A rule can supply its own Anti-DPI profile when the named outbound
sets socket options without binding a profile.

```yaml
- client_group: direct-small-mss
  client_chain: direct
  max_segment_size: 536
  receive_window_clamp: 8192
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions: {all: [{network: tcp}, {domain: [example.org]}]}
      client_chain: direct-small-mss
    - conditions: {any_destination: true}
      action: block
```

On Windows and Linux, `udp_dont_fragment: true` puts a named Direct
outbound's native UDP socket in path MTU discovery mode with fragmentation
disabled. The setting applies to the selected IPv4 or IPv6 destination,
including IPv4-mapped addresses. The kernel can reject a datagram larger
than the known path MTU. BlazeCore applies the option before the first send,
including on a socket opened lazily after protocol admission, and fails
the socket setup if the kernel rejects the option. It applies to ordinary
Direct UDP and to any copies from its selected UDP profile. Omitted or
`false` preserves the system default. Other platforms reject `true` during
configuration validation. TCP and inbound sockets keep their existing behavior.

```yaml
- client_group: direct-udp-no-fragments
  client_chain: direct
  udp_dont_fragment: true
```

On Windows and Linux, `udp_allow_ipv4_fragmentation: true` allows the kernel to
fragment outgoing UDP datagrams on a named Direct route when they exceed the
outgoing MTU. The option uses the route's existing UDP socket and applies to
both originals and UDP profile copies. It requires `ip_family: ipv4_only` and
conflicts with `udp_dont_fragment: true`. Fragment boundaries and reassembly
follow the OS IP stack. In an otherwise valid Direct configuration, omitting
the field or setting it to `false` leaves the socket's default MTU mode.

```yaml
- client_group: direct-udp-fragmentation
  client_chain: direct
  ip_family: ipv4_only
  udp_allow_ipv4_fragmentation: true
```

On Windows and Linux, a named Direct outbound can set
`udp_ipv4_option_padding_bytes` to a multiple of four from 4 to 40. The
outbound requires `ip_family: ipv4_only`. The kernel adds the requested
number of IPv4 No Operation (NOP) options to outbound UDP headers on that
socket, including copies sent by a UDP profile. The option adds to the
packet's size and reduces the UDP payload space available under the path MTU.
With fragmentation enabled, the kernel determines the options on later
fragments. If the socket provider rejects the option, socket setup fails.

```yaml
- client_group: direct-udp-ipv4-options
  client_chain: direct
  ip_family: ipv4_only
  udp_ipv4_option_padding_bytes: 8
```

On Windows and Linux, a named Direct outbound can set `udp_hop_limit` to an
integer from 1 to 255. This sets IPv4 TTL or IPv6 unicast hop limit on the
selected UDP socket before its first send, including for profile copies.
IPv4-mapped destinations use IPv4 TTL. With the option omitted, the socket
keeps the system default. Use it alone or with `udp_dont_fragment` and a
UDP-capable `anti_dpi` binding. The setting applies only to outbound UDP and
rejects multicast and IPv4 limited broadcast destinations.

Set `udp_hop_limit_datagrams` to an integer from 1 to 65535 to use the
configured hop limit only for that many successful sends on the same socket.
This setting requires `udp_hop_limit`. Successfully sent profile copies count
toward the limit. Before the next send, BlazeCore restores the hop limit read
from the socket when it was opened. An omitted count applies the configured
limit throughout the lifetime of the socket.

```yaml
- client_group: direct-udp-hop-limit
  client_chain: direct
  udp_hop_limit: 37
  udp_hop_limit_datagrams: 2
```

On Windows and Linux, `tcp_hop_limit` accepts an integer from 1 to 255.
BlazeCore applies the IPv4 TTL or IPv6 unicast hop limit before connecting
each native TCP candidate. IPv4-mapped candidates use native IPv4 sockets.
A socket-option error fails the connection setup. Omitting the option
keeps the system default. Use it on its own or with a TCP-capable
`anti_dpi` binding and other Direct socket options. UDP and inbound
sockets keep their existing settings.

```yaml
- client_group: direct-tcp-hop-limit
  client_chain: direct
  tcp_hop_limit: 37
```

On Linux, set `tcp_user_timeout_ms` on a named Direct outbound to a positive
integer up to 2,147,483,647. BlazeCore sets `TCP_USER_TIMEOUT` on each native
outbound TCP socket before connecting. On an established connection Linux
can close the socket with `ETIMEDOUT` when sent data remain unacknowledged
or a zero receive window prevents queued data from being sent. The Linux
TCP timers determine when the error is reported. The application dial
deadline and keepalive probe intervals remain independently configured.
Omitting the field keeps the system default.

```yaml
- client_group: direct-tcp-bounded-stall
  client_chain: direct
  tcp_user_timeout_ms: 1500
```

On Linux, set `tcp_notsent_lowat_bytes` on a named Direct outbound to a
positive integer up to 4,294,967,295. BlazeCore sets `TCP_NOTSENT_LOWAT`
on the native outbound TCP socket. Linux uses the threshold to limit
write readiness when unsent data accumulate. The kernel may enqueue data
in batches, so the queue can exceed the threshold. Omission uses the
network namespace's system value. To bound how long a stalled flow can
hold queued data, configure `tcp_user_timeout_ms` separately.

```yaml
- client_group: direct-tcp-backpressure
  client_chain: direct
  tcp_notsent_lowat_bytes: 4096
```

A named Direct outbound can set `ip_family` to `ipv4_only` or `ipv6_only`
for both TCP and UDP. The setting is applied after routing to the effective
outbound destination. For a hostname resolved at that stage, BlazeCore keeps
only candidates in the configured family and preserves their resolver order.
UDP uses the first permitted candidate for both native sends and the SOCKS
reply address when an IP address is required. An incompatible literal or
previously pinned address fails without another lookup or a route fallback.
IPv4-mapped IPv6 addresses count as IPv4. Omitting `ip_family` preserves
ordinary address selection.

```yaml
- client_group: direct-ipv6
  client_chain: direct
  ip_family: ipv6_only
```

`tls_record_split` splits the first plaintext TLS ClientHello record and
preserves the handshake bytes and end-to-end certificate verification.
Use `record_split_offsets` to specify one to eight increasing offsets from the
start of the record payload, between 1 and 16383. Offsets at or beyond the
original record length are skipped. An incomplete prefix at flush or shutdown
is forwarded as received. The selected profile rejects UDP.

`sni_split` takes one marker or a list of distinct markers, such as
`[sni_extension_data_start+1, middle, end-2]`. The `start`, `middle`, and `end`
markers refer to the visible SNI hostname. `sni_extension_data_start` refers
to the first byte of the server name list length, immediately after the SNI
extension type and length fields. Each marker accepts an optional signed byte
offset of magnitude 1–65535. Markers count bytes within the ClientHello before
TLS record headers are added. Each resolved position splits the record that
contains it. Positions on existing boundaries or outside the ClientHello
are skipped. The marker count and the absolute
`record_split_offsets` count together must be at most eight. Absolute offsets
apply to the first record. Markers referring to SNI are skipped when the
hostname is unavailable. With no split options configured, the default is `[4]`.
This lookup works with `sniff: false` while routing uses the configured
destination.

The DNS-label markers described under `tcp_hostname_split` also work in
`sni_split`. For example, `dns_label_middle:2` splits a TLS record at the
midpoint of the second label from the right in a validated SNI hostname.

Alternatively, set `client_hello_chunk_bytes` to an integer from 1 to 16383.
BlazeCore splits a complete validated ClientHello at multiples of that many
handshake bytes, starting from the beginning of the ClientHello. It skips
existing record boundaries and inserts at most the first eight new cuts before
the end of the ClientHello. An incomplete ClientHello produces no cuts.
This option replaces both `record_split_offsets` and `sni_split`, including
the default offset, and can be used with `record_version` and in a pipeline.

`tls_client_hello_start` and `tls_client_hello_end` work in `sni_split` and
`tcp_hostname_split.points`, including within a pipeline. They mark the
boundary before the first handshake byte and the boundary after the last
ClientHello byte. With an optional signed displacement, the resulting
position must stay inside those inclusive boundaries. The points require a
complete validated ClientHello and work without SNI. A TCP write boundary can
precede the first handshake byte after its record header. A TLS record split
applies only inside a record payload, so points at existing record boundaries
do not create empty records.

`tls_cipher_suites_start` and `tls_extensions_start` are also available in
`sni_split` and `tcp_hostname_split.points`, including within a pipeline.
They locate the first byte of the first cipher suite or extension type,
respectively, just after the field's two-byte length. Both work with a
validated ClientHello without SNI. An absent or empty extension list leaves
`tls_extensions_start` unresolved. Signed offsets must resolve to a
handshake position from byte 1 through the ClientHello end, inclusive.

`tls_extension_start:<id>` locates the first byte of a specific extension's
two-byte type in the validated ClientHello. Use a decimal ID from 0 to 65535,
optionally followed by a signed offset, for example `tls_extension_start:43+1`.
The marker is available in both fields above, works for extensions with an
empty body, and is skipped when the ID is absent or ambiguous.

Add `record_version: tls10` or `record_version: tls12` to `tls_record_split`,
including as a `tcp_pipeline` prepare step, to set the legacy version on the
first original record of a validated ClientHello before splitting it. All
fragments from that record inherit the version, and fragments from later
original records keep their respective versions. This works without SNI and
with `sniff: false`. If the first record also contains bytes after the
ClientHello, its original version is kept and the configured cuts still apply.

`tls_client_hello_record_version` sets the legacy version field in the first
record of a validated TLS ClientHello. Set `record_version` to `tls10`
(0x0301) or `tls12` (0x0303). The ClientHello bytes and the version negotiation
remain intact. This works with fragmented ClientHello messages, including
without SNI and with `sniff: false`. Continuation records retain their original
headers. A first record that also contains bytes after the ClientHello is
forwarded intact. [RFC 8446 §5.1](https://www.rfc-editor.org/rfc/rfc8446#section-5.1)

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-legacy-record-version:
        strategy: tls_client_hello_record_version
        record_version: tls12
```

`tls_client_hello_coalesce` combines consecutive TLS Handshake records
containing the first validated ClientHello into one outbound record. The
records must have matching header versions and end at the ClientHello
boundary. The result retains that record version, all ClientHello bytes,
and any following records. A ClientHello that exceeds the 16,384-byte
plaintext record limit or cannot be collected within the route's TCP
inspection budget passes through as received. The profile works without
SNI and with `sniff: false`.

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-coalesce:
        strategy: tls_client_hello_coalesce
```

`tcp_write_split` limits the initial writes at configured byte boundaries on
the existing Direct TCP socket. It preserves the byte stream and TLS records.
Set `first_write_bytes` to a positive integer from 1 to 65535. For more
boundaries, set `additional_write_boundaries` to up to seven strictly increasing
offsets after the first. All offsets are absolute byte counts from the start of
the stream. Every route alternative must keep TCP_NODELAY enabled. TCP segment
boundaries still depend on the operating system and network.

All three TCP write strategies accept `inter_write_delay_ms` from 0 to 100,
including when used as a `tcp_pipeline` write step. The setting pauses before
the next nonempty write after each reached boundary, including the write after
the last boundary.
The default is 0. The pause starts when the socket accepts the bytes through
that boundary. It affects socket writes, including the initial buffered prefix.
It can add up to eight pauses. Reads and native flush and shutdown continue
using the socket's readiness. A TLS pipeline may need to drain its accepted
record bytes through the paced writer.

For different pauses at individual boundaries, set `inter_write_delays_ms`
to a list of one to eight values from 0 to 100. For example, `[10, 0, 20]`
pauses for 10 ms after the first boundary, continues immediately after the
second and pauses for 20 ms after the third. The list applies in ascending
order to the distinct boundaries resolved on the prepared stream. Unresolved
markers and duplicate positions do not take a slot. Missing list entries
mean zero delay and extra entries have no effect. Use either the list or
`inter_write_delay_ms` on a write step.

```yaml
- global_settings:
    anti_dpi_profiles:
      initial-write:
        strategy: tcp_write_split
        first_write_bytes: 32
        additional_write_boundaries: [64, 128]
        inter_write_delay_ms: 10
```

`tcp_hostname_split` uses a nonempty list of distinct `points`. The
`start`, `middle`, and `end` markers refer to the DNS name in a validated
HTTP/1.x `Host` field or visible TLS SNI. `sni_extension_data_start` is
available for TLS with visible SNI. The markers `dns_label_start:<n>`,
`dns_label_middle:<n>`, and `dns_label_end:<n>` locate an individual DNS label
in the same hostname. The label index `n` is 1–127, counted from the right.
In `www.example.co.uk.`, index 1 selects `uk` and index 3 selects `example`.
The trailing root dot is ignored. The index is explicit and independent of
public suffix rules. A one-byte label's midpoint is its end. Missing labels
are skipped. For example, `dns_label_end:3-1` selects one byte before the end
of the third label.

For a complete supported HTTP request head,
`http_method_end` is the boundary immediately after the method, before the
space. `http_request_target_start` is the first byte of the validated target,
just after the space following the method. `http_request_target_end` is the
boundary just before the space preceding the HTTP version. These request-line
markers work without a unique valid `Host` for origin-form and `OPTIONS *`.
`http_host_header_start` is the first byte of the field name when the head
has a unique, validated DNS `Host` field. The HTTP markers use the prepared
request head, including any changes from `http_host_case`, and are available
only in the TCP write step.

An absolute-form `http://` or `https://` target exposes these profile positions
only when its ASCII DNS authority agrees with the single valid `Host` field.
The comparison ignores DNS name case and applies the scheme's default port
when omitted. An explicit port must be nonzero, and both authorities must
agree on any trailing DNS dot. The target
markers count the original URI bytes, including any query. The URI supplies no
hostname hint for routing.
[RFC 9112 §3.2.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.2)
Add a signed byte offset of magnitude 1–65535 to any marker, such as
`start+1` or `end-2`. Each
relative position must fall within the first HTTP request head or the first TLS
ClientHello. TLS offsets count handshake bytes before conversion to TCP stream
positions. Optional `write_offsets` are increasing positive byte counts from
the start of the TCP stream. Together these options can specify up to eight
boundaries. Missing or out-of-range markers are skipped and available positions
are sorted and deduplicated. The existing bounded inspection locates the
hostname even with `sniff: false`. The profile preserves the byte stream and
any TLS record headers. This uses the same `TCP_NODELAY` requirement as
`tcp_write_split`. Configured `write_offsets` can still trigger a pause when
no hostname marker resolves.

```yaml
- global_settings:
    anti_dpi_profiles:
      by-hostname:
        strategy: tcp_hostname_split
        points: [start-1, start+1, middle, end-2]
        write_offsets: [1, 32]
        inter_write_delay_ms: 10
```

`tcp_client_hello_chunk` caps the initial TCP writes at multiples of
`chunk_bytes`, a required integer from 1 to 65535. It applies at most eight
boundaries strictly before the end of the first validated TLS ClientHello.
The byte count includes TLS record headers on the outbound stream. When a
pipeline prepares the records, the boundaries use the prepared stream. TLS
without SNI qualifies, including with `sniff: false`; routing still uses the
configured destination in that mode.
Without a validated ClientHello, the chunk step adds no write boundaries or
pauses. After the final boundary and any configured pause, writes resume
normally. TCP_NODELAY is required.
Record preparation and partial writes can produce shorter writes. TCP
segment sizes depend on the operating system and network.

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-chunks:
        strategy: tcp_client_hello_chunk
        chunk_bytes: 64
        inter_write_delay_ms: 10
```

`http_host_case` formats the `Host` field of the first cleartext HTTP/1.x
request. Set `host_spelling` to a case variant of `Host` or use
`mix_domain_case: true` to alternate case by byte position in the DNS name.
Set `move_host_space_to_user_agent: true` to move one ASCII space immediately
after the `Host` colon to the end of the sole nonempty `User-Agent` line in
the same request head. Existing whitespace at the end of that line precedes
the transferred space. This transfer preserves the head length on its own.
Missing, empty, or repeated `User-Agent` fields skip the transfer, as does a
`Host` colon followed immediately by a tab or the authority. The transfer
runs before the optional dot, tab, and field padding. It cannot be combined
with `trim_host_ows`.

Set `trim_host_ows: true` to remove spaces and tabs immediately after the colon
and immediately before the line ending. Set `host_trailing_dot: true` to add
a terminal dot to a validated DNS hostname in `Host`, before its port or
trailing whitespace. Origin-form and `OPTIONS *` are eligible. An existing
terminal dot is kept, and absolute-form requests skip this option so their
URI and `Host` remain in agreement. An HTTP server can select a different
virtual host for the dotted spelling.

Set `host_trailing_tab: true` to add
one tab immediately before the `Host` line ending, after any existing trailing
whitespace. Trimming happens first, then the dot, tab, and optional field
padding. Each addition must fit within the 64 KiB head limit.
Set `host_padding_bytes` to an integer
from 1 to 2048 to add `X-Padding` just before `Host`. The number counts only
the ASCII zeros in the field value. The field name, separator, and CRLF add
13 more bytes. You can use padding alone or combine it with the other settings
in a standalone profile or in `tcp_pipeline.prepare`.

The existing bounded inspection must find a complete first request head with
one valid DNS `Host` field. Padding is skipped for CONNECT, an existing
`X-Padding`, `Upgrade`, `Transfer-Encoding`, or `Trailer` field, or a
`Connection` field that lists `X-Padding` or `Upgrade`. Padding also requires
room within the 128-field and 64 KiB request-head limits. These conditions
leave the other Host formatting settings available. The request target, port,
request body, and later requests retain their original bytes.
For absolute-form targets, the URI authority must match that field.
Other input passes through unchanged. The profile uses bounded TCP inspection.
With `sniff: false`, the Host value does not become a routing hint.

```yaml
- global_settings:
    anti_dpi_profiles:
      http-format:
        strategy: http_host_case
        host_spelling: hOsT
        mix_domain_case: true
        trim_host_ows: true
        host_trailing_dot: true
        host_trailing_tab: true
        host_padding_bytes: 32
```

`tcp_pipeline` applies a `prepare` step (`tls_record_split`,
`tls_client_hello_coalesce`, `tls_client_hello_record_version`, or
`http_host_case`) followed by exactly one write step, `tcp_write_split`,
`tcp_hostname_split`, or `tcp_client_hello_chunk`. Absolute write offsets are
counted from the stream after the prepare step. Hostname markers also use
prepared stream positions, accounting for changes to TLS record headers
and the HTTP Host field.
If no hostname marker resolves, configured absolute offsets still
apply. The prepare step runs even if there are no write boundaries. All route
alternatives must keep TCP_NODELAY enabled.

```yaml
- global_settings:
    anti_dpi_profiles:
      tls-pipeline:
        strategy: tcp_pipeline
        prepare: {strategy: tls_record_split, record_split_offsets: [2, 4, 14], record_version: tls12}
        tcp_write_split:
          first_write_bytes: 5
          additional_write_boundaries: [9, 64]
          inter_write_delay_ms: 10
      tls-hostname-pipeline:
        strategy: tcp_pipeline
        prepare: {strategy: tls_record_split, record_split_offsets: [2, 4]}
        tcp_hostname_split:
          points: [sni_extension_data_start+1, end-2]
          write_offsets: [7]
      tls-chunk-pipeline:
        strategy: tcp_pipeline
        prepare: {strategy: tls_record_split, record_split_offsets: [4]}
        tcp_client_hello_chunk: {chunk_bytes: 64}
      tls-version-pipeline:
        strategy: tcp_pipeline
        prepare: {strategy: tls_client_hello_record_version, record_version: tls12}
        tcp_client_hello_chunk: {chunk_bytes: 64}
```

`quic_initial_repeat` is a UDP profile for the first QUIC ClientHello. After
each eligible original send, it can send byte-identical copies on the same
Direct socket. Eligible datagrams contain a standalone QUIC v1 or v2 Initial with
valid packet protection and ClientHello bytes. A datagram that starts with
an Initial and contains only length-framed 0-RTT or Handshake packets with
matching connection IDs and version may contribute Initial CRYPTO bytes,
including after Retry.
The profile forwards the entire coalesced datagram once and leaves the
following packets opaque. A later standalone Initial can still qualify for
copies if it adds new ClientHello bytes. The `max_initial_datagrams`
setting accepts 1 to 4, and `repeat_window_ms` accepts 1 to 300. They default
to 4 datagrams and 300 ms, measured from the first accepted original send.
Only original sends count toward the datagram limit. `repeat_copies` accepts
1 or 2 and defaults to 1. Each optional copy must start within the same
repeat window. The optional `max_repeat_payload_bytes` accepts 1 to 32,768
bytes and caps the total payload bytes of copies successfully sent in that
window. The budget spans any eligible version restart and Retry. Original
sends continue without spending the budget. A copy too large for the remaining budget is
skipped, leaving those bytes available for a later smaller copy. Omitting the
setting leaves copies subject to the datagram, time, and copy-count limits.
Set `repeat_delay_ms` from 1 to 100 to pace the optional copies. Originals
are sent immediately. A copy becomes eligible after the interval from its
original send and from the preceding optional attempt. The read poll checks
the peer first and makes at most one optional attempt. The queue retains at
most four datagrams of up to 4096 bytes each. A busy or failed copy ends
repeats for that queued datagram. An observed peer reply clears the queue,
and later eligible originals can still qualify under the same QUIC window
and budgets. Omitting `repeat_delay_ms` keeps the immediate copy behavior.

For a fragmented ClientHello, the profile can retain bounded CRYPTO ranges
that arrive before the full four-byte handshake header. Earlier datagrams pass
through once. When the contiguous header identifies a ClientHello, the current
eligible Initial can be repeated if it adds new CRYPTO bytes. The same applies
to later eligible Initials until the ClientHello is complete.
A first Initial can also be followed by one matching QUIC v1 or v2 Retry,
including when it carries an address-validation token from a prior connection
that the server no longer accepts. The profile checks the Retry integrity tag
using the original destination connection ID and the version's public
integrity parameters.
This check establishes packet integrity. The QUIC endpoint still handles
peer authentication and its own Retry validation. Invalid Retry candidates
leave the current repeat state unchanged. The profile correlates the
client's follow-up with the version, connection IDs, and
echoed Retry token, then starts a fresh ClientHello assembly. The same
configured datagram and time limits cover both flights, including late
retransmissions from before Retry.

For an incomplete ClientHello, the profile can record the first matching
server Initial's source connection ID. It checks server-direction Initial
packet protection and accepts a short server datagram only for an ACK with
optional padding. Client Initials must still be at least 1200 bytes. The
client can independently use the server's ID on later Initials, which remain
protected with the original Initial keys for this flight, including after
Retry. The public Initial keys do not authenticate the server. The profile
checks packet protection for at most four matching server Initial candidates
per incomplete flight. These observations share the existing socket, deadline
and repeat limits.

An eligible tokenless QUIC v1 or v2 flight can also observe a Version
Negotiation reply from the selected peer. The reply must echo the old
connection IDs in reverse order and advertise the other supported version
without listing the original. It is an unauthenticated hint. The profile can
follow one independently started, tokenless Initial with the advertised
version and a fresh destination connection ID. Copies still require the
existing packet protection and ClientHello checks. The QUIC endpoint chooses
the version and verifies any downgrade. The socket and repeat limits carry
across the restart, including any subsequent Retry. A normal reply or a
validated Retry ends version selection for the current flight.
The first busy or failed copy attempt ends repeats for that original.
Use `protocol: quic` to scope the rule to QUIC. A busy or failed attempt leaves
the successful original send accepted on that route.

```yaml
- global_settings:
    anti_dpi_profiles:
      quic-repeat: {strategy: quic_initial_repeat}
```

`quic_initial_reorder` is a UDP profile for the first client QUIC flight and
one follow-up flight after a matching Retry. `max_initial_datagrams` limits
each flight to 2 through 4 standalone Initial datagrams and defaults to 2.
`hold_ms` sets one deadline from the first datagram for the entire flight
(1 to 100 milliseconds, default 20). Each eligible datagram is at most
4096 bytes. When independently validated packets supply contiguous fragments
of a complete ClientHello of at most 4096 bytes, BlazeCore reverses their order.
The packets must share the same QUIC version, connection IDs, and exact token
bytes, with increasing packet numbers. A new connection can use an address
validation token saved from a previous connection. The QUIC server validates
any token.

A Retry can open one follow-up flight within 300 milliseconds of the first
Initial accepted by the outbound socket. BlazeCore checks the Retry integrity
tag against the original destination connection ID. All follow-up Initials
must use the Retry's source connection ID as their destination and carry
its token. They keep the same client connection ID and version and continue
the packet numbering. The hold also ends when the 300-millisecond window closes.

Set `initial_order` to a permutation of the one-based input positions from
1 through `max_initial_datagrams`. With a maximum of four,
`[3, 1, 4, 2]` emits a verified four-datagram flight in that order. A verified
three-datagram flight projects the same list to `[3, 1, 2]`. Omitting
`initial_order` uses the default reverse order. Both orders require a packet
number span of at most 126, the conservative bound for an Initial with a
one-byte packet number. Larger spans are forwarded in arrival order without
pacing.

Set `inter_send_delay_ms` from 1 to 50 to pace the original datagrams of an
eligible complete flight. The first is attempted immediately. The next is
attempted after the configured delay from the previous successful native send.
This also works with a configured order equal to the arrival order. The
collection deadline and Retry observation window keep their existing bounds.
Unverified flights use immediate FIFO release. Shutdown drains the committed
datagrams without the optional delay.

Each datagram is sent once on the selected socket with its original bytes.
Held datagrams are released in arrival order on timeout, on an ineligible
continuation, or when the datagram limit is reached with an incomplete
ClientHello. Later traffic uses ordinary forwarding. A complete ClientHello
in one datagram and coalesced traffic pass through in arrival order.

```yaml
- global_settings:
    anti_dpi_profiles:
      quic-reorder: {strategy: quic_initial_reorder, hold_ms: 20, max_initial_datagrams: 4}
```

`discord_discovery_repeat` is a UDP profile for Discord voice IP Discovery.
It checks the first datagram accepted for sending on each Direct UDP flow.
When that datagram is a 74-byte IP Discovery request, the profile attempts
one or two byte-identical copies on the same socket, according to
`repeat_copies` (default 1). The first busy or failed copy attempt ends the
repeats. Discovery responses and subsequent UDP traffic pass through
unchanged. A server may respond to the original and each copy. Voice authentication and
media exchange remain with the Discord client and server.

```yaml
- global_settings:
    anti_dpi_profiles:
      voice-discovery: {strategy: discord_discovery_repeat}
- address: "127.0.0.1:1080"
  protocol: {type: socks}
  rules:
    - conditions: {protocol: discord}
      anti_dpi: voice-discovery
    - conditions: {any_destination: true}
      action: block
```

`stun_binding_repeat` checks the first datagram accepted for sending on a
Direct UDP flow. It attempts one or two byte-identical copies of a standard
STUN Binding Request on the same socket, controlled by `repeat_copies`
(default 1). The request must have the STUN magic cookie, valid attribute
framing, and at most 1200 bytes. The supported attributes cover basic
discovery and non-nominating ICE checks: SOFTWARE, USERNAME,
MESSAGE-INTEGRITY, full-length MESSAGE-INTEGRITY-SHA256, PRIORITY,
ICE-CONTROLLED, ICE-CONTROLLING, and a final FINGERPRINT. The STUN peer
validates the integrity and fingerprint values. Other attributes, including
nomination and response-steering requests, make the datagram ineligible for
copies. The first busy or failed copy ends the attempts. Sending the
original and forwarding later datagrams and responses proceeds as usual.
A peer may respond to each copy.

`wireguard_initiation_repeat` checks the first datagram accepted for sending
on a Direct UDP flow. It attempts one or two byte-identical copies of a
standard 148-byte WireGuard handshake initiation on the same socket, controlled
by `repeat_copies` (default 1). WireGuard endpoints perform authentication and
handle retries. Handshake responses, cookie replies, transport datagrams, and
all later datagrams pass unchanged on this fixed profile.

`dtls_client_hello_repeat` checks the first datagram accepted for sending on
a Direct UDP flow. It attempts one or two byte-identical copies on the same
socket, controlled by `repeat_copies` (default 1). By default the datagram must contain
one complete plaintext ClientHello with an empty legacy cookie, in a single
classic DTLS record with legacy version DTLS 1.0 or 1.2. The limit is 4096
datagram bytes including the record and handshake headers. The record epoch,
record sequence number, and handshake message sequence number must all be zero.
By default, the profile considers only that one datagram. Set
`max_initial_datagrams` from 2 to 4 to include a fragmented ClientHello in
up to four classic records per flight. One UDP datagram can carry several
of these records. The profile forwards originals immediately and checks
the complete ClientHello before attempting copies of whole datagrams in
arrival order. The fragments can arrive in any order. They must cover the
whole message without overlapping and share its handshake message sequence
number, record version, and epoch 0. The first flight must include record
sequence 0 at offset 0.
Byte-identical duplicates pass through without using a slot or earning a
copy. A datagram containing other messages, conflicting records, or
overlaps passes through in its original form and ends optional collection.
The ClientHello body must fit within 4096 bytes and have an empty legacy
cookie. Unified or CID headers and later handshakes pass in their original
form.
The DTLS endpoints validate handshakes and handle protocol retries.

Set `repeat_after_cookie: true` to also repeat one ClientHello following a
matching DTLS HelloVerifyRequest from the selected peer. The response must
echo a record sequence from the validated first flight. The next ClientHello
must echo the exact cookie, preserve the relevant client parameters, and
use record sequence numbers above the highest number in the first flight.
A fragmented ClientHello can use the same record packing in both flights.
A duplicate challenge keeps the same window.
BlazeCore treats the cookie as opaque and leaves validation to the endpoint.
Both ClientHello flights use the same copy byte budget and absolute deadline.

These standalone profiles accept `repeat_delay_ms` from 1 to 100. With it
omitted, optional copies are attempted as soon as the originals qualify.
Use `repeat_window_ms` from 1 to 300 to limit how long optional
attempts can start after that acceptance. With a delay and no explicit
window, the window is 300 ms. The same default applies when DTLS accepts
multiple datagrams or follows HelloVerifyRequest. The window begins with the
first accepted original and includes collecting each whole ClientHello. A new
peer response ends collection unless it advances the configured cookie exchange.
With neither timing option and only the single-datagram first flight enabled,
immediate attempts have no separate deadline.

The optional `max_repeat_payload_bytes` from 1 to 32,768 caps the total
payload bytes of copies that the socket accepts. It applies with or without
a delay or window. The original does not spend the budget, and the profile
still attempts at most `repeat_copies` copies per eligible datagram. With pacing,
an observed peer response or shutdown discards unsent copies. This pacing runs independently
of the protocol client's own retry schedule.

On Linux and Windows, set `repeat_hop_limit` to an integer from 1 to 255
to set IPv4 TTL or IPv6 Hop Limit for each optional copy. This applies
to every UDP repeat strategy, including QUIC and both branches of
`udp_initial_repeat`, with or without pacing. Copies use the same outbound
socket, payload and destination as the original. Original and subsequent
datagrams use the normal socket value. If the socket uses
`udp_hop_limit_datagrams`, each successful copy
still counts as one accepted send in that limit. A copy whose override
cannot be applied is skipped, including copies to multicast or the IPv4
limited broadcast address. On Windows, a failed IPv4 TTL restoration closes
the affected outbound socket. Builds for other platforms reject the setting.

```yaml
- global_settings:
    anti_dpi_profiles:
      stun-repeat: {strategy: stun_binding_repeat}
      wireguard-repeat: {strategy: wireguard_initiation_repeat}
      dtls-repeat: {strategy: dtls_client_hello_repeat, max_initial_datagrams: 3, repeat_after_cookie: true}
```

`udp_initial_repeat` combines QUIC Initial and Discord IP Discovery behavior
on one Direct outbound.
It uses the first successfully sent datagram on each flow to choose the
Discord IP Discovery one-shot or the bounded QUIC ClientHello window. A first
datagram matching neither closes eligibility. Later datagrams cannot switch
the selected behavior. `max_initial_datagrams`, `repeat_window_ms`, and
`max_repeat_payload_bytes` apply only to its QUIC behavior. `repeat_copies`
and `repeat_delay_ms` apply to either selected protocol, as does
`repeat_hop_limit` on Linux and Windows. When pacing is
enabled, the Discord branch can send its queued copies within 300 ms of
the accepted original.
The profile can serve as the UDP profile in a named
Direct outbound's `anti_dpi` map.

```yaml
- global_settings:
    anti_dpi_profiles:
      udp-startup: {strategy: udp_initial_repeat}
```

A named Direct outbound can choose profiles on a UDP flow with
`anti_dpi: {udp: {quic: quic-repeat, discord: voice-discovery, stun: stun-repeat, wireguard: wireguard-repeat, dtls: dtls-repeat, unmatched: reject}}`.
Supply one or more protocol entries. Each entry names its corresponding
single-protocol strategy or sets `{action: pass}` or `{action: reject}`.
The `quic` entry can name a `quic_initial_repeat` or `quic_initial_reorder`
profile. The reorder profile uses its own `hold_ms` setting.
At least one entry must name a profile. Named entries retain their own
`repeat_copies`, `repeat_delay_ms`, and any window or payload budget defined
by their referenced profiles.
An optional `tcp` entry can be a TCP profile
name or the TCP protocol map. With no `tcp` entry, TCP is rejected before dialing.
The QUIC branch retains the limits defined by its referenced profile.

The UDP map looks at the first datagram for each live destination. The QUIC
branch recognizes an Initial packet header for a supported version, and the
Discord branch recognizes an IP Discovery request. The STUN branch recognizes
standard STUN framing, including messages other than a repeatable Binding
Request. The WireGuard branch recognizes standard handshake initiations,
responses, and cookie replies. Its named profile attempts copies only for an
eligible initiation. The DTLS branch recognizes classic record framing, including
datagrams outside the repeat profile's ClientHello conditions. DTLS unified and
CID headers do not select this branch. An explicit `{action: pass}`
for the recognized first datagram forwards it unchanged and retains ordinary
forwarding for that live destination, including with `unmatched: reject`. An
explicit `{action: reject}` for that first datagram silently drops it and all
later datagrams for the live destination, including with `unmatched: pass`.
A chosen repeat strategy attempts copies only after the original is accepted
for sending and its own eligibility checks pass. With `unmatched: pass`
(the default), a datagram with no
matching configured branch and later traffic on that flow pass through
unchanged. With `reject`, BlazeCore
silently drops the first datagram and all later traffic on that destination's
live flow. Both rejection paths keep the selected route and reject before
opening the outbound UDP socket. For addressed UDP with a buffered first
datagram, rejection also precedes DNS lookup for the reply address and creates
no `/connections` entry. DNS needed to select the rule still runs at the
routing stage. If a fixed-destination flow rejects on its first write, its
`/connections` entry is removed immediately. The rejection stays in effect for
the live destination under the normal idle policy.
Dropped datagrams may refresh the idle time, and other destinations sharing the
association are unaffected.

Configuration validation rejects an allow rule that can match only known
protocols excluded by its configured branches. For example, a rule restricted
to `protocol: discord` cannot use `discord: {action: reject}`, even with
`unmatched: pass`.
Validation leaves unclassified UDP to the runtime policy.

Direct UDP flows with a profile accept replies only from the selected
destination IP address and port, including the scope for a scoped IPv6
destination. This also applies to an explicit pass branch and to unchanged
datagrams under `unmatched: pass`. Plain Direct flows keep their existing
receive behavior.

On a managed TUN service, Direct UDP uses the first DNS answer allowed by
the outbound socket policy when the selected destination still needs
resolution. Literal and already-pinned destinations have one candidate.
An addressed route using only Direct paths pins that peer as the reply
identity when the client requires an IP address. The flow keeps the
selected peer. Socket creation errors end the flow,
including on the first permitted write when socket creation is deferred.

### TCP Protocol Routing

`protocol: tls` matches a parsed TLS ClientHello. `protocol: http` matches a
complete cleartext HTTP/1.x origin-form request head, `OPTIONS *`, or a
validated absolute-form request with a matching `Host`. These
rules use a bounded read of the initial stream. Server-first and unrecognized
connections continue through the normal rules after inspection. Setting
`sniff: false` still disables routing by SNI or Host. An explicit protocol
rule can classify traffic independently of those hostname hints.

### UDP Protocol Routing

`network` matches the logical transport (`tcp` or `udp`), not the outer proxy
carrier. `protocol` matches `stun`, `dtls`, `quic`, `wireguard`, or `discord`
in the first inner UDP datagram. QUIC recognition checks the structure of a
client Initial for version 1 or 2. WireGuard recognition checks the public
framing of a v1 handshake initiation, response, or cookie reply. `discord`
matches a [Voice IP Discovery request](https://docs.discord.com/developers/topics/voice-connections#ip-discovery).
A flow first seen with an RTP media packet follows ordinary rules. Recognition
leaves the datagram payload intact and does not authenticate the peer.
Both accept a scalar or list of alternatives; unknown values reject the config.
They compose with other predicates through `all`, `any`, and `not`.

For rules that combine `protocol: quic` and a domain predicate, `sniff: true`
lets the domain predicate match the visible ClientHello SNI on flows sent to an
IP address. The shared UDP router used by SOCKS and XUDP and the packet path used
by TUN and WireGuard can collect a ClientHello of up to 4 KiB from the initial
four datagrams for the same QUIC connection. They wait at most 300 ms and
forward retained datagrams unchanged and in arrival order after choosing the
route. Fixed-target UDP modes inspect the first datagram only. A hostname
supplied by the client retains its usual precedence. Without a usable SNI,
matching uses the original destination.

```yaml
rules:
  - conditions:
      all:
        - network: udp
        - protocol: [stun, dtls]
    client_chain: calls
  - conditions: {any_destination: true}
    client_chain: main
```

The named groups must exist. See the complete
[UDP protocol routing example](/examples/udp_protocol_routing/).
Classification runs when a rule on the listener contains a UDP protocol predicate,
including inside rule source groups. It does not require `sniff: true`,
hostname rules, an IP-literal target, or a standard STUN port. The `sniff`
setting controls whether a visible QUIC hostname can be used as described above.
Local DNS interception still takes precedence over routing rules.

The route is selected once per UDP flow/destination. Subsequent DTLS, media, or
TURN ChannelData on that flow retains the selected outbound; packets are not
individually rerouted. This applies to TUN/WireGuard, multi-destination UDP and
XUDP, QUIC proxy associations, and fixed-target UDP-over-stream modes.
Fixed-target modes wait at most 300 ms for one complete datagram (up to 65,535
bytes); partial framing remains buffered for forwarding. Required success replies
are sent before waiting, so a later block or setup failure closes the stream
instead of sending a second status. Packet and multi-destination paths already
have the first datagram. Eligible partial QUIC ClientHellos can wait for
continuations as described above. Captured datagrams are replayed unchanged.

Unclassified packets follow ordinary ordered rules. A recognized QUIC Initial
keeps its protocol label when the SNI wait times out. For unclassified traffic,
`protocol: stun` misses; `not: {protocol: stun}` matches, including
on TCP. Use `network: udp` to restrict such negation. Read errors/EOF terminate the
stream. Protocol classification never changes the destination. Network/protocol
rules bypass destination-only decision caches; active flows remain pinned.

Detection follows the sing-box
[STUN](https://github.com/SagerNet/sing-box/blob/0af5fae7c47d09682e4e53a077a58d9d463f524f/common/sniff/stun.go)
and [DTLS](https://github.com/SagerNet/sing-box/blob/0af5fae7c47d09682e4e53a077a58d9d463f524f/common/sniff/dtls.go)
sniffers with stricter structural checks:
STUN requires the modern magic cookie, valid type bits, exact aligned message
length, and bounded padded attributes. Classic DTLS records require recognized
content types, version `FE FF` or `FE FD`, and complete lengths, including concatenated
records. DTLS CID records and DTLS 1.3 encrypted unified headers are not independently
classified; initial DTLS 1.3 plaintext handshakes can still match classic framing.

These are spoofable protocol hints, not proof of WebRTC or authenticated identity.
Encrypted TURN-over-TLS, unrelated peer flows, and flows observed midstream can
remain unclassified. Separate STUN/peer destinations do not gain shared NAT mappings
or exit affinity. For calls, prefer one nearby UDP-capable exit; a TCP carrier can
introduce head-of-line blocking under loss. Traffic must enter blazecore for these rules
to apply. This is not a complete WebRTC blocking or IP-leak prevention policy.

Connection metadata exposes the detected label as `sniffProtocol`, independently
of the inbound proxy `type`. When UDP classification is enabled, connection notes
record the label or `unknown`; no protocol note is emitted when classification is disabled.

<a id="tls-sni-routing"></a>

### TCP Hostname Sniffing

Set `sniff: true` on a server (including WireGuard) or TUN configuration to use
visible TLS ClientHello SNI or cleartext HTTP/1.0 and HTTP/1.1 Host for hostname
rules. The default is `false`. For TCP this applies to logical streams,
including multiplexed and QUIC-carried TCP. UDP QUIC Initial inspection is
described above. The option does not inspect HTTP/2 or HTTP/3 application
headers or the outer TLS carrier handshake.
Nested `override_rules` inherit the setting.

Sniffing applies to literal IP targets, including restored Fake DNS mappings,
when hostname rules exist. Explicitly supplied hostnames are not sniffed. The
sniffed hostname takes precedence over the restored DNS name for hostname rules
only. IP/CIDR masks and the outbound destination still use the original real IP or restored
DNS hostname, including through proxy chains. IP rules resolve the restored
hostname when needed, never the sniffed name. An explicit rule `override_address`
can still change the destination.

Capture is best-effort, limited to 300 ms and 64 KiB of wire data. Unknown,
malformed, oversized, or incomplete TLS or HTTP falls back to ordinary routing
using the original IP or restored DNS hostname; captured bytes are replayed
unchanged.
Transport errors still terminate the connection.
Server-first applications can incur the full delay. When more client bytes are
needed, response-gated protocols send success before routing/dialing; a later
failure closes or resets the stream rather than sending another status.

HTTP inspection derives hostname hints from origin-form requests
(`GET /path HTTP/1.1`) and `OPTIONS *` on any destination port. A hint
requires a complete CRLF-delimited header section with exactly one valid Host
and at most 128 fields. Host names
are matched case-insensitively with an optional terminal DNS dot; a numeric port
is validated but never changes the destination or rule-matching port. IP-literal
Host values, duplicate Host fields, absolute-form requests, and CONNECT requests
produce no hint. Request bodies are not parsed or awaited.

The probe sees application bytes after proxy setup: the outer CONNECT headers
are not sniffed. A plaintext request inside a tunnel exposes Host; an inner
HTTPS connection still exposes only visible TLS SNI. Normal HTTP forward-proxy
requests are rewritten to origin-form before reaching the probe.

Routing happens once per logical TCP stream. Later keep-alive or pipelined
requests with different Host values, and traffic after an HTTP Upgrade, remain
on the first route without another hostname check. Existing `sniff: true`
configurations now also use HTTP Host; omitted or false settings are unchanged.
See the [HTTP Host](/examples/http_host_sniffing/) and
[TLS SNI](/examples/sni_sniffing/) examples.

SNI and Host are client-controlled, not authenticated identity or a domain
firewall. Put mandatory IP deny rules before hostname allows. With ECH, only the
visible outer name is available, not the encrypted inner hostname.
For Fake DNS flows, that outer name takes precedence over the restored hostname
for hostname rules. Disable `sniff` when routing must follow the restored name,
or configure rules for the ECH public names.

### Rule Config

Illustrative schema (choose exactly one matching field):

```yaml
rules:
  - conditions: Expression   # Or masks: Expression (mask is also accepted)
    no_resolve: boolean?      # Default false; known IPs still participate
    action: allow | block     # Default allow
    # For action: allow
    override_address: string?  # Optional address override
    client_chain: ClientChain | [ClientChain]  # Proxy chain(s) for routing
```

`conditions` is the general-purpose matching expression. Top-level `masks` and
its `mask` alias remain fully supported without deprecation warnings, including
strings, lists, typed predicates, sources, and boolean expressions. Do not specify
more than one of these fields in a rule. A flat `path`/`url` rule source is another
supported shorthand, but cannot be combined with any of them. Omitting all matching
fields is an error, not a catch-all; use `{any_destination: true}` explicitly.

Inside an expression, `masks` is an address leaf accepting one mask string or a
nonempty list of mask strings (OR). It supports the same IP/CIDR, hostname, and
optional port syntax as top-level address masks. For other predicates, use explicit
`all` (AND), `any` (OR), and `not`; multiple predicate keys in one object are invalid.

```yaml
rules:
  - masks: [example.com, "192.0.2.0/24"]
    action: allow
  - conditions:
      all:
        - masks: [example.net, "198.51.100.0/24"]
        - destination_port: [443]
    action: allow
  - conditions: {any_destination: true}
    action: block
```

Both outer forms use the same matcher, including first-match order, DNS behavior,
and source discovery. `action`, `client_chain`, `override_address`, and `no_resolve`
remain rule-level options, not predicates. `network` and application `protocol`
are matching predicates, not rule-level options.

Config serialization emits plain address expressions as top-level `masks`, preserving
scalar/list shape. Other expressions serialize under `conditions`, with address
leaves explicitly wrapped in `masks`. Input spelling is not preserved, but matching
behavior is. Existing configs need no migration. See the complete
[conditions example](/examples/rule_conditions/).

### Client Chains

Client chains define how traffic is routed through upstream proxies. Each chain is a sequence of "hops" - proxies that traffic passes through in order.

In rules, client groups, and DNS server options, `client_chain` and `client_chains`
are exact aliases. The value, not the field's plurality, determines the structure:
`[a, b]` and `{chain: [a, b]}` both mean sequential hops. For alternative paths,
use `[{chain: [a]}, {chain: [b]}]`. Nested lists (`[[a], [b]]`) also specify
alternative chains; explicit wrappers are recommended for clarity.

DNS previously treated a bare list as alternatives. It now interprets `[a, b]`
as a sequence, matching routing, without a compatibility mode or warning.
DNS alternatives require explicit chain wrappers (or a named group).
System DNS still rejects client chains; UDP/H3 DNS still requires direct-only paths.

```yaml
# Single proxy (simplest form)
client_chain: my-proxy-group           # Reference a named group
client_chain:                          # Or inline config
  address: "proxy.example.com:1080"
  protocol:
    type: socks

# Multi-hop chain (traffic goes: client -> hop1 -> hop2 -> target)
client_chain:
  chain:
    - first-proxy-group
    - second-proxy-group

# Multiple chains (round-robin selection)
client_chains:
  - chain: [us-proxy-group]            # Chain 1: single hop
  - chain: [proxy1, proxy2]            # Chain 2: multi-hop

# Load balancing at a hop (pool)
client_chain:
  chain:
    - pool: [us-proxies, eu-proxies]   # Round-robin between pool members
    - final-proxy
```

### Legacy Proxy Fields

`client_proxy` and `client_proxies` still work in rules, client groups, and
ShadowTLS remote handshakes, with a deprecation warning. Existing behavior is
preserved: a legacy list contains alternatives, not sequential hops.
Use `RUST_LOG=warn` or a more verbose log level to display these warnings.

A single `client_proxy: upstream` can become `client_chain: upstream`.
For a list, changing only the field name changes behavior. The following
fragments assume groups `a` and `b` are defined elsewhere:

```yaml
# Old rule: client_proxies: [a, b]
# Equivalent rule, retaining one-hop round-robin alternatives:
client_chain:
  chain:
    - pool: [a, b]

# Old group: client_proxies: [a, b]
# Equivalent group, retaining separate policy members:
client_group: outbound
client_chains:
  - chain: [a]
  - chain: [b]
```

For ShadowTLS remote handshakes, use `client_chain: [{pool: [a, b]}]` to replace
a legacy proxy list. Do not specify legacy and new fields together.

### Mask Syntax
```yaml
# IP/CIDR masks
masks: "0.0.0.0/0"             # Any destination, including hostnames and IPv6
masks: "::/0"                  # Same legacy universal predicate
masks: "192.168.0.0/16"        # Subnet
masks: "10.0.0.1:80"           # Specific IP and port

# Hostname masks
masks: { subdomains: [google.com] } # Descendants, excluding the apex
masks: "example.com"           # Name and all descendants

# Multiple masks
masks:
  - "192.168.0.0/16"
  - "10.0.0.0/8"
  - "internal.com"
```

### Built-in Rule Groups
- `allow-all-direct` - Allow all connections, direct routing
- `block-all` - Block all connections

### Typed Predicates

`conditions` and `masks` accept legacy strings, typed predicates, file sources, and action-free
group references. A list combines its entries with OR. Predicate objects contain
one operator: `all`, `any`, `not`, or a leaf. The same forms work recursively inside
`all`/`any`/`not`; strings always remain legacy masks, never group names or paths.
Lists inside a typed leaf are alternatives.

Keep mixed legacy masks and imported groups in one OR list: splitting them into
separate policies can change ordered DNS evaluation.

```yaml
rules:
  - conditions:
      all:
        - domain_suffix: [example.com]
        - destination_port: [443]
    action: allow
  - conditions: { any_destination: true }
    action: block
```

Leaves: `masks` (address shorthand), `domain` (exact), `domain_suffix` (apex and descendants), `subdomains`
(descendants only), `domain_pattern` (`*` matches one label), `domain_keyword`,
`domain_regex`, `ip_cidr`, `destination_port`, `destination_port_range`
(inclusive `"8000:9000"`), `network`, `protocol`, and `any_destination: true`. Native domain literals
and keywords are case-insensitive. Regexes are unanchored and case-sensitive
unless they enable case folding; backreferences, lookaround and non-ASCII
patterns are unsupported. Typed ports are 1-65535. Empty sets match nothing;
empty `all`/`any` nodes and empty `masks` lists are rejected.

Policies still use first-match order. Inside one policy, a known OR match or AND
miss can avoid DNS, regardless of predicate order. An earlier unresolved policy
cannot be bypassed by a later domain rule. IP predicates use the selected local
DNS answer, pinning it for direct dialing; lookup failure aborts routing. Direct
multi-address fallback is disabled after this pinning. Hostname-forwarding proxy
protocols may still resolve independently at the exit.

`no_resolve: true` on a rule prohibits initiating DNS, but consumes an address
already supplied/resolved. Without an address, IP predicates remain unknown,
including under `not`; an undecidable policy falls through even when its action
is `block`. Domain predicates without a hostname are false, including for
literal-IP connections without a sniff hint. No reverse DNS is performed.

Migration: legacy `*.x` and `.x` masks are rejected at startup and reload; replace
them explicitly with `subdomains` or `domain_pattern`. Bare masks still include
the apex and descendants. Legacy `/0` masks remain universal without DNS, but
typed `ip_cidr: ["::/0"]` is IPv6-only and requires an IP. Other legacy IPv6 masks
no longer match IPv4 through numeric overlap; mapped-only legacy masks normalize
to IPv4 with a warning. Explicit typed mapped IPv6 predicates must use IPv4
spelling. Invalid supplied hostnames (including non-ASCII, whitespace, empty
labels and excessive length) are now rejected even with catch-all-only rules;
use A-label/punycode names. Invalid sniff hints are ignored. Matching strips one
root dot and lowercases ASCII without changing the dial target.

### Local Rule Sources

Declare an action-free `rule_source_group` containing matching expressions and file
paths, or load a file inline under `conditions`/`masks` or alongside `action`. Sources are read
and compiled during validation, including `--dry-run`,
before a reload stops existing listeners. Invalid sources reject the candidate.
Automatic reload watches imported files as well as configs. A parseable rejected
candidate keeps its source paths watched, so creating or repairing a missing file
can recover without another config edit. Active sources remain watched until a
replacement activates. `--no-reload` disables automatic full reloads; SIGHUP
still reloads, and live server-certificate rotation remains enabled.
Established connections retain their original rules until they drain. New routing
caches belong to the new configuration; Fake DNS pools are preserved separately.

```yaml
- rule_source_group: blocked
  rules:
    - lists/domains.srs
    - path: lists/addresses.json
      format: singbox_json
    - domain_suffix: [ads.example, tracking.example]
    - all:
        - domain_suffix: [restricted.example]
        - destination_port: [443]

- address: "0.0.0.0:1080"
  protocol: {type: socks}
  rules:
    - masks: {rule_source_group: blocked}
      action: block
    - masks: {path: lists/extra.srs}
      action: block
    - path: lists/another.srs
      action: block
    - masks:
        - "192.168.0.0/16"
        - "internal.example"
        - path: lists/direct.txt
          behavior: domain
      action: allow
```

Sources and groups also compose with typed predicates:

```yaml
rules:
  - masks:
      all:
        - rule_source_group: blocked
        - destination_port: [443]
        - not: {path: lists/exceptions.srs}
    action: block
```

Source groups OR their entries together, including native predicates, `all`,
`any`, `not`, source-group references, and file sources. A source is a path string inside a group's
`rules`, or an object with `path` and optional `format`, `behavior`, `code`, and
`attributes`. Inline sources under `conditions`/`masks` require the object form; a mask string
is always an IP/CIDR/hostname. For example, `masks: blocked` matches that hostname,
not the group above. No filesystem or name-existence heuristic changes this.

Actions and routing options belong to the referencing policy, not the sources.
Omitting `action` still means `allow`; an action-free group does not imply block.
Source objects reject action fields and cannot be mixed with predicate operators.
Sources with the same canonical path and decoding options share one compiled
set, including across named groups and inline uses. DAT codes and attribute
names are case-insensitive; attribute order and duplicates do not affect sharing.
For MRS, omitted and explicitly supplied `behavior` values use separate cache
entries. Each generation accepts at most 1,024 distinct sources.

Explicit `format` overrides detection. Otherwise SRS and
Zstd signatures select the SRS and MRS decoders, followed by case-insensitive
`.srs`, `.mrs`, `.json`, `.yaml`/`.yml`, and `.txt` suffixes. Zstd data must still
contain a valid MRS payload. Unknown formats require an explicit `format`; DAT
always requires `geosite_dat` or `geoip_dat`. YAML/text still require `behavior`.

Source paths are relative to the declaring config file, including inline sources
inside nested predicates and protocol overrides, even when multiple configs are
combined. FFI string configs require absolute source paths. Existing
PEM `cert`/`key` paths remain relative to the working directory; absolute paths
avoid mixing these conventions.

SRS versions 1-5 and sing-box source versions 1-5 support destination domain,
suffix, keyword, regex, IP, port, inversion and nested logical rules. Unsupported
fields, tags and versions fail validation, including inside inverted expressions.
Source address alternatives form an OR; destination ports constrain that OR.
An empty top-level set matches nothing. Empty individual rules are invalid.
sing-box literal spelling is preserved: uppercase domain/suffix/keyword entries
cannot match normalized lowercase queries and produce a warning. Regex patterns
retain their own case flags; only the bounded ASCII Rust regex subset is accepted.

Files are limited to 64 MiB, inflated payloads to 256 MiB, and compilation has a
512 MiB conservative allocation budget. Each source is limited to 2 million
entries. Temporary decode/build charges are released between sources; retained
indexes count toward the generation budget, including remote indexes retained
before cache, download, or local-source decoding. Refresh candidates exclude the
replaced source's old index. The budget excludes old/new generation overlap and
does not cap process RSS. Reference-expanded predicate visits also have a
conservative 2 million compilation budget, counting repeated group
references and caller compositions. These are safety ceilings, not a mobile
memory guarantee. Runtime regex caches are separate per worker and generation;
capture tracking is disabled and each lazy-DFA cache is capped at 256 KiB.
Regex groups accept at most 512 KiB of pattern text, with syntax-proportional
compilation reserves. GeoIP `.db` (MMDB) files are not supported;
use country SRS files from sing-geoip instead.

Mihomo providers use `format: mihomo_yaml` (a `payload` string list),
`format: mihomo_text` (one entry per line, blank lines and `#`/`//` comments ignored;
one leading UTF-8 BOM is accepted),
or `format: mrs`. YAML/text require `behavior: domain`, `ipcidr`, or `classical`.
MRS supports domain/IP only; an optional configured behavior must match its header.
MRS accepts one zstd frame with at most an 8 MiB window.
YAML supports block and flow sequences in one mapping containing only `payload`;
tags, anchors, aliases and multiple documents are rejected. Parser read-ahead
between events is limited to 128 KiB, including comments and whitespace.

Domain providers distinguish bare exact names, `+.example.com` (apex and all
descendants), `.example.com` (descendants only), and `*` as one whole nonempty
label. Literal labels are case-insensitive. Classical providers accept `DOMAIN`,
`DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `IP-CIDR`, `IP-CIDR6`, and
`DST-PORT`. Entries are alternatives, not paired independent lists. IP entries
may end with `,no-resolve`; destination ports accept `80/443/8000-9000`.
Other operators/options fail validation. Classical keywords and regexes are
case-insensitive, with inline regex case overrides preserved. Unlike some Mihomo
classical paths, blazecore normalizes incoming query names to lowercase.

Xray geodata uses explicit `format: geosite_dat` or `format: geoip_dat`, with a
required case-insensitive `code: CN` category selector. GeoSite optionally accepts
`attributes: [ads]`: every listed attribute must have a true boolean value on the
domain. Unlike Xray's key-presence filters, false, integer and key-only attributes
do not satisfy this filter. Inline `@` selectors and other selection syntax are
rejected. GeoIP supports `reverse_match` and separate IPv4/IPv6 membership.
The loader scans protobuf framing without decoding unselected category bodies;
selected entries reject unknown fields/enums and unsupported regex syntax.
DAT has no relation to the MMDB `.db` files in sing-geoip releases.

### Example Rules
```yaml
rules:
  # Direct connection for local networks
  - masks: ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
    action: allow
    client_chain:
      protocol:
        type: direct

  # Block specific domains
  - masks:
      any:
        - subdomains: [ads.example.com]
        - domain_suffix: [tracking.example.com]
    action: block

  # Route through upstream proxy
  - masks: "0.0.0.0/0"
    action: allow
    client_chain:
      address: "proxy.example.com:1080"
      protocol:
        type: socks
```
