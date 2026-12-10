---
title: "WireGuard"
description: blazecore wireguard configuration.
---

**Complete example:** [wireguard_server.yaml](/examples/wireguard_server/). Adapt addresses and secrets before deployment.

WireGuard uses `protocol: {type: wireguard}` in ordinary client and server
configs. On Unix and Windows, the default-enabled `wireguard` Cargo feature
provides plain WireGuard through a userspace GotaTun device and the smoltcp
stack. Adding an `amnezia` mapping selects the separate `amneziawg` feature.
Configuration validation returns `Unsupported` when the selected backend is disabled.

See [server](/examples/wireguard_server/) and
[client](/examples/wireguard_client/) examples. Their demonstration keys
must be replaced before deployment. Generate a private key with `wg genkey`
and derive its public key with `wg pubkey`. Never share the private key.

| Field | Meaning |
| --- | --- |
| `private_key` | Base64-encoded 32-byte private key |
| `traffic` | `tcp_udp` (default flow proxy) or `raw_ip` (complete IP packet routing) |
| `addresses` | Nonempty local tunnel CIDRs; at most one address per family |
| `backend` | Per-endpoint backend policy. Accepted values are `auto`, `prefer_userspace`, `require_userspace`, `prefer_native`, and `require_native` |
| `peer_client_chain` | Optional client chain carrying encrypted UDP packets to peers; accepts normal group, inline, and pool syntax |
| `mtu` | Inner IP MTU, default 1408; supported range 1280-1420 |
| `resource_limits` | [Same fields as TUN](/config/tun/#resource-limits-and-device-framing), with bounded WireGuard defaults |

In `tcp_udp` mode, WireGuard defaults to a 32 MiB TCP memory budget, 256 TCP connections, 1,024
UDP sessions, 4,096 UDP destinations, 64 destinations per session, and an 8 MiB
UDP queue. Its TCP buffer size remains 32 KiB. Explicit values override those
defaults; the TUN limit constraints still apply.

## Complete IP routing

Set `protocol.traffic: raw_ip` on the server and each selected WG/AWG client
leaf. The same packet plane carries IPv4 and IPv6, ICMP, arbitrary IP protocols,
IPv4 options/fragments and IPv6 extension/fragment headers. Inner source and
destination addresses are preserved. A server may route between its own peers,
between distinct WG/AWG endpoints, or through one explicitly selected raw client.
Replies and newly initiated inbound traffic do not require a TCP/UDP association.
See [the two-city hub example](/examples/wireguard_sites/) and [raw TUN](/config/tun/#portable-raw-ip-tunnel).

Each peer's `allowed_ips` authorizes its authenticated source addresses and
selects encrypted egress. Server peer sites and TUN sources have unambiguous
ownership; overlapping sites on different ports are rejected. A client's `/0`
is an egress permission, not an automatic reverse default route. Add each city's
host and LAN prefixes to its hub peer and configure the remote router's routes.

Raw server rules match only destination IP addresses, in first-match order.
`block` denies; `allow` without a chain, or with one direct leaf, uses the site
FIB. One fixed raw WG/AWG client leaf selects that egress. No route means an ICMP
unreachable when a suitable configured router address exists. Domains, ports,
selectors, overrides, proxy hops, sniffing, DNS interception and flow resource
controls are rejected. A key/endpoint cannot serve both raw and flow consumers.
Raw mode uses bounded packet/byte queues and rate-limited ICMP instead of flow
state. Platform firewall and routing determine access to attached LAN services.
An outer `peer_client_chain` with UDP support can carry the encrypted datagrams
while the inner IP packet still follows the raw routing policy. Each peer needs
a fixed configured endpoint for this carrier, and the same endpoint cannot
specify a local listen address or interface binding.

Transit between tunnels consumes one TTL/hop-limit; host TUN attachment adds no
hop. Oversized IPv4 packets may be refragmented within a bounded fragment count;
DF and IPv6 packets receive PMTU errors where possible. No local reassembly is
performed. Link-local addresses stay scoped to their originating packet port.
Ordinary raw endpoints use the portable userspace provider; native OS-FIB profiles
retain their separate system-adapter capability and ownership contract.

These fields live inside `protocol`. WireGuard implies UDP; `transport: udp`
is optional. TCP/QUIC transports and their socket settings are rejected.

The default `backend: auto` uses GotaTun for WireGuard or awgtun for AmneziaWG
3.1. Current builds use the same userspace backend for `prefer_userspace` and
`require_userspace`. A `prefer_native` endpoint falls back to the userspace
backend for its configured profile and reports the reason while preparing the
configuration.
`require_native` returns `Unsupported` on an ordinary client or server
`protocol` entry. Shared outbound endpoints require the same backend
policy across references.

## Operator-provisioned Linux WireGuard

`global_settings.linux_wireguard` attaches to one existing Linux WireGuard
link. It supports a fixed plain WireGuard peer and requires a registered
kernel family and `CAP_NET_ADMIN` in the link's network namespace. The
default `initial_state: down_empty` requires a down link with an empty
WireGuard configuration. Its name, operator alias, addresses, MTU and
routes must match the preset.

```yaml
- global_settings:
    linux_wireguard:
      device_name: "wg-operator"
      device_alias: "operator-managed-wg"
      backend: require_native
      private_key: "<client-private-key>"
      listen_port: 51820
      mtu: 1408
      addresses: ["10.77.0.2/32"]
      routes: ["198.51.100.0/24"]
      underlay_device: "eth0"
      underlay_prefix: "192.0.2.0/30"
      underlay_mark: 0x4262
      underlay_table: 177
      peer:
        public_key: "<peer-public-key>"
        endpoint: "192.0.2.2:51820"
        allowed_ips: ["198.51.100.0/24"]
```

Create the WireGuard or AmneziaWG link in the dedicated namespace where
BlazeCore will run and keep it there. The kernel binds its UDP sockets to
the link's original namespace. The link namespace observed through
RTNetlink gives its current location.

In that namespace, install a rule for the full `underlay_mark`
mask in both IP families. It must be the first rule that can match the
marked traffic, ahead of the local lookup. The selected table must contain
an unreachable default in both families and one direct route for
`underlay_prefix` via `underlay_device` in its family. This bounds outer UDP
traffic even when the authenticated peer roams. The configured
`routes` describe the existing main-table routes on the WireGuard link.

For each protected address family, traffic with mark 0 and no forced output
interface must reach unconditional `local` and then `main` lookups. Keep the
exact WireGuard routes in `main` and remove competing routes of equal or
greater specificity. The `local` table may overlap a protected prefix only
with a kernel host route for an address assigned to the operator's tunnel.
BlazeCore rechecks this scope and clears its tunnel identity after detecting
drift. Use an independent firewall to block plaintext egress for protected
prefixes between those checks.

With `down_empty`, configure direct IPv4 unicast routes with `scope host` so they
can be installed while the link is down and remain in the main table after
shutdown. After assigning `10.77.0.2/32` to `wg-operator`, add the route
from the example in the dedicated namespace.

```sh
ip -4 route add unicast 198.51.100.0/24 dev wg-operator scope host src 10.77.0.2 table main
```

The operator owns module registration, interface provisioning, addresses,
routes, DNS and firewall policy. With `down_empty`, BlazeCore verifies
the scope, sets the WireGuard configuration and brings the link up.
At shutdown it brings the same link down and clears its configuration.
The private namespace journal records ownership without secret keys. An unchanged
preset survives reload. Changing, adding or removing it requires a restart.
`prefer_native` requires the same operator link and fails when the native
path is unavailable.

### Protected IPv6 over an IPv4 underlay

For plain WireGuard, set `initial_state: up_keyless` to use an interface
the operator has brought up without a private key or peers. Keep the
IPv4 underlay and marked routing rules from the example. Set `addresses`
to `["fd77::2/128"]` and both `routes` and `peer.allowed_ips` to
`["fd77::1/128"]`.

In the dedicated namespace, prepare the empty link with the exact port
and mark from the preset, then bring it up and add the protected address
and direct main-table route.

```sh
ip link set dev wg-operator addrgenmode none
wg set wg-operator listen-port 51820 fwmark 0x4262
ip link set dev wg-operator up
ip -6 addr add fd77::2/128 dev wg-operator nodad noprefixroute
ip -6 route add fd77::1/128 dev wg-operator src fd77::2 table main
```

BlazeCore sets only its private key and peer. On shutdown it clears its
key and removes its peer, preserving the up link, UDP socket, mark,
addresses and routes. The version 2 journal is removed after BlazeCore
verifies the original operator preset and the empty key and peer state.
If the interface identity, socket port, mark, or configured device or
peer identity differs from the journal, recovery leaves the interface
and journal untouched.
If only the startup preset has changed, recovery removes the owned
identity, retains the journal and rejects activation. Restore the
operator scope and start with the original preset to finish recovery.

For native AmneziaWG, add the same `amnezia` mapping with `version: "3.1"`
to this preset. This requires the `amneziawg` feature, an operator-provisioned
`amneziawg` link and the registered Generic Netlink v3 family with the
[supported AmneziaWG 3.1 ABI](https://github.com/amnezia-vpn/amneziawg-linux-kernel-module/tree/63ed35de3d3f135b17e8eae0b84949e7700303be).
Provision the shaping profile on the down link and leave its private key,
peers, listen port and mark empty. BlazeCore verifies the shaping profile
before activation and during operation. Shutdown clears the configuration
BlazeCore applied and preserves the operator's shaping profile.

Native AmneziaWG restricts ranged values to the kernel ABI widths and
`reject_after_time` to the default or a fixed 180 seconds. Random trailers
require equal `s1` through `s4` offsets. An active unequal junk interval uses
an inclusive kernel maximum of `jmax - 1`. Leave `i1` through `i5` unset
in the native profile. The kernel reports their descriptions, which can
diverge from the generated packets after a failed configuration update.

## Operator-provisioned Windows WireGuardNT

`global_settings.windows_wireguard` uses preconfigured WireGuardNT 1.1 adapters
and the `BlazeCoreNativeGuard` Windows service. Install the official pinned SDK
and the service before starting the ordinary BlazeCore process. The service
owns adapter activation and its WFP policy. Configure keys, IP addresses, routes,
MTU and forwarding in Windows while the adapters are DOWN.

```yaml
- global_settings:
    windows_wireguard:
      interfaces:
        - role: server
          backend: require_native
          adapter_name: "OperatorWireGuard"
          adapter_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          underlay_guid: "b719f24c-60a3-4f75-b3b8-d6a9cdbef5df"
          underlay_prefix: "192.0.2.0/24"
          mtu: 1408
          addresses: ["10.77.0.1/32", "fd77::1/128"]
          routes: ["10.10.0.0/24", "10.20.0.0/24", "fd10::/64", "fd20::/64"]
          listen_port: 51820
          public_key: "<adapter-public-key>"
          peers:
            - public_key: "<site-a-public-key>"
              endpoint: "192.0.2.2:51820"
              allowed_ips: ["10.10.0.0/24", "fd10::/64"]
            - public_key: "<site-b-public-key>"
              endpoint: "192.0.2.3:51820"
              allowed_ips: ["10.20.0.0/24", "fd20::/64"]
      forwarding:
        - ingress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          source: "10.10.0.0/24"
          egress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          destination: "10.20.0.0/24"
        - ingress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          source: "10.20.0.0/24"
          egress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          destination: "10.10.0.0/24"
        - ingress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          source: "fd10::/64"
          egress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          destination: "fd20::/64"
        - ingress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          source: "fd20::/64"
          egress_guid: "005b00fe-2861-4aba-8a4c-9a6447ef3c9f"
          destination: "fd10::/64"
```

Replace all example identities and public keys. Configure the private keys in
the adapters. Install one exact underlay host route per endpoint and configure
each site's LAN routes on its router. The example allows each direction between
two sites on the same adapter. For a bridge to userspace WireGuard or AmneziaWG,
declare a provisioned Wintun adapter in `packet_bridge` and add a matching
unmanaged `stack: raw_ip` TUN entry.

The native profile requires fixed literal endpoints and supports standard
WireGuard. For setup, activation and recovery, see the
[Windows native WireGuard contract](https://github.com/KobaProduction/BlazeCore/blob/master/docs/windows-native-wireguard.md).


## Userspace client and server

A client has one remote peer. Its ordinary `address` identifies that peer;
`public_key`, optional `pre_shared_key`, `allowed_ips`, and
`persistent_keepalive` belong directly in `protocol`, not a `peers` list:

```yaml
- client_group: vpn
  client_chains:
    - address: "vpn.example:51820"
      protocol:
        type: wireguard
        private_key: "<client-private-key>"
        public_key: "<server-public-key>"
        addresses: ["10.77.0.2/32"]
        allowed_ips: ["0.0.0.0/0"]
        persistent_keepalive: 25
```

Omitted client `allowed_ips` defaults to `["0.0.0.0/0", "::/0"]`; an explicit
empty list rejects. `addresses` remains required. Routes for an address family
without a local tunnel address fail closed. These settings do not install host
routes. For multiple upstreams, configure separate clients or a group pool.

A server has a nonempty `protocol.peers` list. Each peer requires `public_key`
and explicit nonempty `allowed_ips`. Optional fields are `pre_shared_key`,
`endpoint: "host:port"`, and `persistent_keepalive` in seconds (zero disables it).
Omit `endpoint` for a peer that initiates toward a directly listening server:

```yaml
- address: "0.0.0.0:51820"
  protocol:
    type: wireguard
    wireguard_name: gateway
    private_key: "<server-private-key>"
    addresses: ["10.77.0.1/32"]
    peers:
      - public_key: "<client-public-key>"
        allowed_ips: ["10.77.0.2/32"]
  rules:
    - masks: ["192.168.10.0/24"]
      action: allow
```

Peer hostnames are resolved during preparation and refreshed on reload.
Direct mode selects a resolved address compatible with the bound socket.
Authenticated WireGuard roaming can also update the active peer address.

For Android or iOS profiles that use a hostname, set
`global_settings.wireguard_bootstrap_dns` to a literal UDP DNS socket address,
such as `192.0.2.53:53` in a test network. BlazeCore sends those queries through
the VPN's protected socket API. When the embedding app reports a network
change, BlazeCore opens a fresh bootstrap resolver and updates direct peers
whose previous configured address is absent from the new answers. The
existing TUN and its routes remain active during the update.
Overlapping allowed prefixes between different peers, duplicate keys, and
self-peering are rejected. Assign each client distinct tunnel addresses.

The server `address` must be one literal UDP socket address with a nonzero port,
not a hostname, port range, or Unix socket path. `0.0.0.0:51820` listens only on IPv4;
`[::]:51820` uses a dual-stack socket where supported. Direct clients bind an
ephemeral dual-stack wildcard, with IPv4 fallback when IPv6 is unavailable.
Outer sockets retain mobile socket protection and interface binding. Optional
`bind_interface` belongs at the client-config level for clients and inside
`protocol` for servers. Linux, Android, Fuchsia, and Windows support it.
On Windows the alias selects the outgoing interface for outer UDP packets.
WireGuard runs on the userspace stack.

Servers require explicit nonempty top-level `rules` and may specify top-level
`dns` and `sniff`. Missing, null, or empty rules reject; `rules: block-all` is valid.
`protocol.wireguard_name` gives a server a stable, case-sensitive identity. When
omitted, null, or empty, the server's public key supplies its identity instead.
Duplicate names or duplicate unnamed public-key identities reject configuration,
even with different listen addresses. Name-based and key-based identities are separate.
Client deduplication is unchanged. Reordering servers or adding clients does not
change server identity or private Fake DNS ownership. Use an explicit name to
preserve that ownership across key rotation; changing the effective identity
creates a different context and existing state files reject the new owner.
Rules use the normal destination masks, overrides, and client chains. Clients
accept replies to their outgoing flows, not unsolicited inbound flows. Per-peer authorization
beyond cryptokey source validation is not supplied by destination rules.
Authenticated peers can reach the gateway's local services unless rules block
them. The server example blocks loopback and link-local destinations; restrict
private networks too when peers should not access the gateway's LAN.

Use the client group from the first hop, or put the full client config inline:

```yaml
client_chain:
  - vpn
  - address: "10.77.0.10:1080"
    protocol: {type: socks}
```

The second hop is optional. WireGuard cannot appear
inside TLS/WebSocket or at later hops. A missing route, address family, failed
endpoint, or unavailable peer never causes direct fallback.

To put proxies **before** WireGuard, configure `peer_client_chain` inside its protocol:

```yaml
peer_client_chain:
  - address: "relay.example:443"
    protocol:
      type: tls
      protocol:
        type: vless
        user_id: "b85798ef-e9dc-46a4-9a87-8da4499d36d0"
        udp_enabled: true
```

The effective path is `blazecore -> peer client chain -> WireGuard peer -> optional
inner proxy chain -> destination`. The routing rule still selects WireGuard
at hop zero. See [the complete detour example](/examples/wireguard_outer_chain/).

Peer chains use the normal inline, named-group and pool syntax. Their final hop
must support UDP; earlier hops may be TCP-only. VLESS, VMess and compatible
Shadowsocks/AnyTLS UDP-over-TCP configurations work. blazecore' SOCKS outbound only
implements CONNECT, and Trojan outbound UDP is not implemented, so neither can
be the final UDP hop. Pools select UDP-capable final members. Selection remains
fixed for the life of an association; reconnection may select another member.

One persistent association is shared
by all inner flows to each resolved peer destination; peers with the same resolved
destination share an association. No native WireGuard UDP listener is opened.
Configure physical interface binding on the first carrier client, not the
WireGuard socket. A proxied server must omit its top-level listen `address` and
specify `endpoint` and nonzero `persistent_keepalive` on every peer. It initiates
handshakes to establish return mappings, then its ordinary `rules` handle
incoming tunnel flows. It cannot accept arbitrary public peers through the
proxy. See [the proxied server example](/examples/wireguard_proxied_server/).
`peer_client_chain` conflicts with a server listen address or WireGuard socket
interface binding. Clients without keepalive initiate a handshake when an
outbound inner flow needs one.

Detoured destinations are fixed for the configuration generation. Their message
streams do not expose source addresses, so arbitrary peer address roaming is not
supported. Detoured peer hostname changes require reload. Peer and outer-proxy
hostnames use the configured WireGuard bootstrap resolver, or the native
resolver when no bootstrap is set. Keep the bootstrap server and encrypted
transport endpoints reachable before the tunnel starts.

Outer connect and blocked-write attempts time out after 10 seconds. Failed streams
retry with backoff from 250 ms to 10 seconds, never falling back to direct UDP.
Offline/overflow packets are dropped rather than indefinitely buffered; WireGuard
and inner TCP perform their normal retries. Use `persistent_keepalive` to maintain
idle proxy UDP mappings. Silent blackholes without stream errors remain UDP loss.
Queues hold at most 64 packets per destination and 64 aggregate received packets,
with a 2048-byte outer datagram limit, above the supported inner MTU plus WireGuard
overhead. Shutdown waits for workers to release their associations.

The peer chain can itself start with another WireGuard client. Dependencies
start first, regardless of declaration order; self-dependencies and indirect cycles
(including pool alternatives) are rejected. A direct WireGuard-in-WireGuard carrier
requires `round_up(inner_mtu, 16) + 80 <= carrier_mtu`, conservatively accounting for
IPv6, UDP and WireGuard overhead. For example, inner MTU 1280 fits carrier MTU 1408.
A TCP proxy after the carrier segments packets instead. External path MTU still
needs operator tuning; UDP-over-TCP can introduce head-of-line blocking.

Identical clients share one device per configuration generation, even when copied
between different groups or inline locations. Identity is the configured peer
address, derived client public key, and server public key, not a resolved or
roaming address. WireGuard defaults and equivalent key/address/route encodings,
plus carrier interface and TCP socket defaults, are normalized before comparison.
Local address prefixes are canonicalized to host prefixes; routing prefixes retain
their meaning. Other carrier protocol settings are compared as configured.
Conflicting addresses, routes, PSKs, MTUs, limits, interfaces, or peer
chains for the same identity reject rather than silently merging. Different
identities and servers remain separate. Unused client groups open no sockets.
Unreferenced WireGuard-routed DNS groups are validated but not prepared; selecting
the group through a server or TUN `dns` field activates its devices.

DNS remains independently configured. Merely defining a WireGuard client
does not tunnel the application's default native DNS. Explicit TCP DNS,
DoT, and DoH client chains may use WireGuard with a literal upstream IP.
Use `server_name` for TLS authentication where needed. UDP DNS, HTTP/3 DNS,
hostname upstreams on WireGuard chains, and bootstrap dependencies on
WireGuard-routed DNS groups are rejected. Endpoint bootstrap uses a resolver
reachable before the tunnel starts.

This is TCP/UDP proxying, not arbitrary IP routing. Remote destinations see
the gateway's outgoing proxy connection, not the original client's source
address. A non-blazecore gateway must provide the required routes and forwarding
or NAT for destinations behind it. ICMP forwarding, IP fragment reassembly,
peer-to-peer IP forwarding, WARP reserved bytes, and
wg-quick import are not implemented.

Fragmented input and unsupported IPv6 extension chains are dropped before
transport parsing. TCP advertises an MSS derived from the MTU. Outbound UDP
writes larger than MTU minus 28 bytes (IPv4) or 48 bytes (IPv6) are dropped and
counted without closing the flow; they are never truncated. UDP queue-budget
exhaustion also drops individual writes. At MTU 1408 the payload limits are 1380 and 1360
bytes. Oversized UDP responses on inbound forwarding are dropped. Large DNS
replies should use TCP-based transports. Reduce MTU for constrained underlays;
automatic path-MTU discovery is not provided.
Packets received from a peer above the local MTU are also dropped. Configure
matching MTUs on both sides, including peers whose default is 1420 rather than
blazecore' 1408; TCP MSS negotiation does not protect UDP traffic.

Default admission limits are 256 TCP connections, 32 KiB TCP buffers, a
32 MiB TCP buffer budget, 1024 UDP sessions, 4096 UDP destinations, 64
destinations per inbound UDP session, and 8 MiB queued UDP payloads.
UDP forwarding and outbound associations have separate bounded pools.
Missing or null limit fields use WireGuard defaults rather than the unlimited
TUN defaults. Stack packet and command queues are bounded at 64; inbound UDP
session and destination upload queues are bounded at 128 and drop when full.
Inbound UDP replies wait for bounded forwarding queue capacity; a destination
closes if response-queue space remains unavailable for 30 seconds. These budgets
cover modeled blazecore-owned state, not total process RSS or all GotaTun state.

The TCP buffers bound the advertised receive window and in-flight data across
the tunnel. A 32 KiB window limits a single flow to roughly 5 Mbit/s at 50 ms RTT
or 2.6 Mbit/s at 100 ms RTT, before other bottlenecks. For higher-bandwidth,
higher-latency links, set `resource_limits.tcp_buffer_size` to, for example,
262144 (256 KiB). Four buffers are budgeted per flow, so retaining 256 connections
at that size also requires `tcp_memory_bytes: 268435456` (256 MiB); the default
32 MiB budget would admit only 32 connections. Tune against measured RTT,
throughput, and available memory rather than increasing buffers unconditionally.

Periodic logs report endpoint flow/drop counts and each peer's public key,
handshake age, and byte counters. Private keys and PSKs are redacted.

Preparation failures retain the old configuration. Reload activation stops
existing tunnel flows and rebuilds endpoints; sessions are not migrated.
Bind failures during activation trigger rollback to the previous configuration,
but disconnected tunnel sessions are not restored. If rollback fails, blazecore
exits with status 1. Shutdown waits for buffered UDP tasks to release their
sockets before rebind. No host route cleanup is necessary.
