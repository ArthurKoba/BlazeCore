# Native Linux WireGuard IP routing

The `global_settings.linux_wireguard` profile borrows operator-provisioned Linux
WireGuard or AmneziaWG interfaces. It routes IP packets through the kernel FIB;
it does not export a `PacketIo` connector. To join it to the portable `raw_ip`
router, configure the optional `packet_bridge` with a persistent Linux TUN
descriptor. The kernel FIB and the userspace packet router forward between
their respective peers through that interface, preserving IP addresses.

This profile requires root/CAP_NET_ADMIN, registered kernel protocol families,
trusted system `nft`, and existing interfaces, addresses, routing tables and
policy rules. Core acquires the native identities and its own nft guard. It does
not provision an arbitrary host's adapter or forwarding policy automatically.
Windows WGNT has a separate platform contract; Linux fwmark evidence does not
establish Windows support. Android kernel interfaces and Windows native AWG are
not implied by this profile.

Profiles with physical LAN source scopes also require the kernel nftables `fib`
expression for the `inet` family, including IPv6 support. Kernels built without
`CONFIG_NFT_FIB_IPV6`/`CONFIG_NFT_FIB_INET` cannot activate these guard rules;
portable userspace RawIp remains a separate available data plane.

The marked-only underlay policy also requires compatible reverse-path filtering.
With a terminal protected-table default, use `rp_filter=0` for `all` and the
underlay interface; otherwise unmarked incoming WireGuard UDP can fail the
reverse lookup before reaching the socket. Source ownership remains enforced by
the kernel peer AllowedIPs and the owned nft source guard.

## Bridge to userspace WireGuard or AmneziaWG

1. Provision a persistent single-queue L3 TUN with `IFF_NO_PI` and no virtio
   header in the same network namespace as the native profile. Persistence
   keeps the interface and routes available for lease cleanup after the packet
   session closes. Bring it up with the declared MTU.
2. Set `linux_wireguard.packet_bridge` to `{device_name: wg-packet, mtu: 1408}`
   and declare a `raw_ip` TUN entry with the same `device_name` and `mtu`. BlazeCore
   opens the provisioned TUN by name. Alternatively, set `device_fd` and pass the
   open descriptor to the launcher with `--inherit-tun-fd FD`. The external
   network configuration owns the TUN routes.
3. Put userspace site prefixes in the protected table as on-link routes to the
   TUN. Declare those same prefixes in `local_routes` and `local_sources`.
   Give the raw TUN the native-side prefixes as `source_prefixes`. Each needs
   a protected return route through the interface authorized for that source.
4. Configure the userspace peers' AllowedIPs and packet rules to reach both
   sides of the bridge. Declare a protected host route to each userspace
   endpoint in `local_routes` with `output_only: true`. The guard allows
   locally originated packets on that route and blocks forwarded packets to
   the same endpoint. Keep the terminal unreachable route in the protected
   table at a higher metric than the bridge routes.

For full-tunnel forwarding through the userspace peer, declare
`0.0.0.0/0` and/or `::/0` on the bridge in both `local_routes` and
`local_sources`. The bridge may return traffic from those families to
the native sites with protected return routes. More-specific native source
ownership still prevents the userspace peer from impersonating a native
site. Give the userspace exit peer the matching default AllowedIPs and
keep the endpoint host routes as `output_only`. For a directly connected
userspace peer without `bind_interface`, BlazeCore skips resolved addresses
that would use the bridge default. Locally assigned addresses still use
the local table.

The native profile checks the TUN link type, interface index and MTU. The
packet attachment checks the descriptor's name, framing and network
namespace. The guard checks source ownership and permitted egress interfaces
on both sides. The isolated `native_l3_lab.sh` cases `bridge` and `bridge-awg`
exercise both directions with TCP, UDP, ICMP and a raw IP protocol over IPv4
and IPv6. They pair native WireGuard with userspace WireGuard and AmneziaWG,
respectively. The `bridge-default` and `bridge-awg-default` variants also
exchange those protocols with IPv4 and IPv6 destinations outside the site
prefixes. The AmneziaWG cases use Python 3.12 or later for namespace entry.

## Configuration

`linux_wireguard` contains a private `protected_table`, optional `local_routes` and `local_sources`,
and 1РІР‚вЂњ16 `interfaces`. Every interface has an explicit `role: client|server`,
a nonempty set of up to 64 peers, its own identity, fixed UDP listen port,
operator alias, native backend policy, MTU, addresses and protected routes.
Names, local keys, listen ports, encrypted fwmarks and underlay tables must be
unique within a generation. Protected and underlay tables must be distinct and
outside the reserved routing-table IDs. Prefix counts are bounded.

Each interface specifies `underlay_device` and `underlay_routes`, whose entries
contain a canonical `prefix` and optional same-family `gateway`. The encrypted
socket's fwmark is allowed to use only this separately verified underlay policy.
A client requires a fixed literal endpoint. A server may omit an endpoint;
authenticated kernel roaming can learn an endpoint only within that policy.
No DNS endpoint resolution or arbitrary policy rules are inferred.

Peer AllowedIPs on one device have disjoint ownership. A native server cannot
own an entire source family through a default AllowedIPs prefix. Server site
source ownership and explicit local source scopes use one ingress longest-prefix
policy; equal prefixes with different owners are rejected. A client upstream
may use `/0`; more-specific site routes on other native interfaces remain valid.
Equal protected prefixes assigned to multiple devices are rejected. Different
prefix lengths use deterministic longest-prefix matching.

`local_routes` authorize egress routes in the protected FIB. Each entry contains
`prefix`, `device_name` and optional `gateway`. They allow return traffic to a
city LAN when an upstream captures `/0`, or explicit physical gateway egress.
An egress route, including a physical `/0`, grants no source ownership.

`local_sources` separately declares each LAN's ingress source authority using
`device_name` and bounded `prefixes`. Every declared source needs an egress route
on the same interface. These scopes and native server peer sites share canonical
ingress longest-prefix ownership. The owned filter clamps native ingress to its
configured peer union and declared LAN ingress to its source prefixes. A matching
packet from another interface is rejected; equally specific conflicting owners
are invalid. Local and underlay
interface indices are acquired and rechecked for the lease; recreating a link
with the same name does not inherit the nft authorization.

The native policy permits every authorized site prefix to communicate through
this FIB. Richer user/protocol/port ACLs need a real owned OS-filter adapter for
that policy. Flow admission limits and synthetic-address remapping cannot be
silently applied to native packets; incompatible configurations are rejected.

## FIB and forwarding contract

For each IP family, an encrypted mark must encounter its exact underlay lookup
before any potentially matching local/main rule. That table contains precisely
the declared underlay routes with metric `100` and an `unreachable default` with
metric `32760`. Every gateway and output interface must match the declared scope.
The terminal default prevents fallback to another policy table.

Unmarked IP traffic must look up `local`, then the protected table, then `main`,
with unambiguous increasing priorities. The protected table contains precisely
all declared native and LAN routes at metric `100`, and one unreachable default
per family at metric `32760`. A `/0` tunnel route and its unreachable backup have
different priorities. Missing/down tunnel routes cannot continue to `main`.
The core verifies both families independently, including the marked outer route.

Server, LAN-router and multi-interface generations require actual global and
per-involved-interface IPv4/IPv6 forwarding switches for their active families.
A successful client or interface-UP probe is not evidence of server forwarding.

## Packet filter and ownership

Before adding any private identity, core atomically creates its own inet nft
table. OUTPUT, FORWARD and final POSTROUTING guards enforce the canonical
longest-prefix output interface. An encrypted outer exception requires the exact
mark, native UDP source port, declared destination underlay prefix and acquired
underlay interface. Native and explicitly declared LAN source ingress have interface ownership guards.
Link-control exceptions permit IPv6 neighbor solicitation/advertisement with hop
limit 255: locally originated messages on declared non-tunnel interfaces, and
local/link-multicast delivery on declared LAN source interfaces with link-local
source, or unspecified-source NS for DAD. Globally sourced ND follows the regular
ingress source ownership rules.
There is no general physical-interface or arbitrary UDP exception.

The final-egress filter is the protection between reconciliation events: route
removal or replacement must not send plaintext to another interface. Periodic
route inspection is a drift detector, not a substitute for this guard.
Nft readback checks the complete owned table semantics and interface identities,
ignoring handles and only equivalent kernel JSON formatting.

One private namespace journal binds the entire canonical interface/peer/profile
generation. Identity installation is journaled before netlink mutation.
Partial activation rolls back interfaces in reverse order. Shutdown/recovery
cleans only matching local identities and matching peer subsets; foreign peer or
profile changes are retained with recovery authority rather than cleared.
Still-owned interfaces can be cleaned even when another interface was changed.
Before activation, the journal durably reserves the deterministic exact stop-table
identity, policy generation and acquired indices. A later stop-phase journal I/O
failure still attempts and verifies that already authorized guard, then reports
the persistence failure; it cannot skip the packet fence.
Before cleanup, an independently journaled exact stop table atomically drops
protected destinations and native ingress. It remains if foreign WG identity or
filter changes prevent cleanup, so a same-prefix peer hijack cannot keep passing
payload after failure. The original filter is never flushed to remove foreign
additions. Both owned tables are deleted only after all borrowed identities were returned to
their declared down-empty or up-keyless operator preset. A foreign or changed
filter table is not flushed. Cancellation/crash leaves durable cleanup authority.
The journal binds boot and network namespace. The native UDP sockets and routing
must be provisioned in the intended namespace, with no independent operator
auto-UP owner. A durable keyless acquisition probe precedes private identity installation. For
an UP preset it records the exact current dual-stack socket tuples, UID and inode,
then temporarily changes to a random port absent in both family inventories.
The original sockets must disappear and unique new sockets must appear; the
original port is restored and reverified before activation. A DOWN preset uses a
journaled keyless port/UP transition and returns to DOWN/empty before activation.
Every mutation requires unchanged interface, profile, empty keys/peers, mark and
expected port. Recovery changes only proven journaled probe states. Moved-origin,
conflicting and coincident foreign sockets fail acquisition. Procfs does not expose
WG socket cookies or the creating namespace; this causal proof assumes a trusted
operator and excludes a privileged actor racing kernel state. It is not a
cryptographic namespace attestation or a claim that RTNL exposes creating_net.

## Verification

The isolated [native L3 lab](../tests/cases/privileged/wireguard_kernel/native_l3_lab.sh)
creates a hub, two city routers and two LAN hosts inside private network/PID/mount
namespaces. `peers` uses one hub device with two peers; `interfaces` uses separate
hub devices. It checks bidirectional IPv4/IPv6 TCP, UDP, ICMP and IP protocol 253,
checks the observed LAN source addresses, and verifies identity/filter/journal
cleanup. It requires the real kernel WireGuard family and nft support; missing
prerequisites fail. The [existing native lab](../tests/cases/privileged/wireguard_kernel/native_lab.sh)
owns fixed-peer lifecycle and protocol-specific AWG profile cases.

Source compilation, unit tests and a namespace runtime are different evidence
levels. Linux WireGuard results do not establish native AmneziaWG module support,
Windows WGNT support, driver interoperability on another OS, or product release
readiness. Qualification must cover the selected protocol/driver separately.
