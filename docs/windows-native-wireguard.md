# Windows native WireGuard L3 contract

The operator-owned native profile uses WireGuardNT 1.1 and the dedicated
`BlazeCoreNativeGuard` SCM service. The ordinary proxy process sends bounded
control requests through a local pipe; it does not activate the driver and
receives no physical UDP exemption. The service runs only the native lease,
SDK and WFP control path. AWG remains a full userspace alternative.

## Eligible native profile

The administrator provisions DOWN adapters, private keys, canonical peer sets,
addresses, MTU, routes and forwarding state. A borrowed adapter must have no
other auto-UP owner. Every native adapter has a unique nonzero fixed listen
port. Peers use fixed literal endpoints with unique exact `/32` or `/128`
host routes through a verified Ethernet, Wi-Fi or WWAN underlay. Gateways are
allowed; an endpoint need not be on the local subnet. Native learned-endpoint
roaming has no qualified ownership contract and is rejected for this profile.
The runtime uses the primary Windows network compartment.

`windows_wireguard.interfaces` contains bounded client/server adapters and
peer collections. Peer AllowedIPs use longest-prefix ownership: an upstream
`/0` can coexist with more specific city prefixes; duplicate exact ownership
is rejected. Interface routes use the same longest-prefix authority.
`windows_wireguard.forwarding` declares individual directions with
`ingress_guid`, `source`, `egress_guid`, and `destination`. At least one end
is a forwarding-enabled native server adapter. A physical LAN egress requires
a specific destination route; it cannot own `/0`. Reverse directions require
separate entries. Same-interface hub forwarding is permitted when explicitly
declared. A packet needs both an authorized ingress/source and the actual
configured destination egress. This applies to IP packets and fragments,
without a TCP/UDP proxy conversion.

## Bridge to userspace WireGuard or AmneziaWG

Provision a Wintun adapter, matching interface MTU, routes and forwarding state.
Set `windows_wireguard.packet_bridge` with its `device_name`, `adapter_guid` and
`mtu`. Add one `stack: raw_ip` TUN entry with the same `device_name` and `mtu`.
Core opens the provisioned adapter and verifies its GUID before starting the
packet session. Configure addresses and routes on the adapter through Windows.

Declare forwarding rules for each direction between the Wintun GUID and the
native server GUID. Use the userspace site prefixes on the Wintun side of the
forwarding rules and the native site prefixes on the other side. The raw TUN's
`source_prefixes` lists the native-side sources covered by those rules. The
userspace peers' AllowedIPs and packet rules provide the routes on the
userspace side. The forwarded IP packets retain their addresses. The guard checks
both forwarding directions before opening the data path and during active
verification. Loss of a required route or interface puts the native session
back into its protected, inactive state.

For full-tunnel forwarding, declare the default route for each family on
the Wintun adapter. The forward rule uses the native site as its source and
`0.0.0.0/0` or `::/0` as its destination. The reverse rule uses that same
default as its source and the native site as its destination. The raw
userspace peer needs matching default AllowedIPs. Keep explicit host routes
for the encrypted endpoints through the physical underlay so the tunnel
does not route its own transport traffic back through Wintun. A directly
connected userspace peer without `bind_interface` skips endpoint addresses
that Windows would send through the Wintun default. BlazeCore checks the
selected transport again when Windows reports a network change.

## Installation and ownership

Provision `blazecore.exe` and the approved `wireguard.dll` in the Windows system
directory with privileged ownership and no unprivileged write/delete access.
The executable, its ancestors and SDK are checked and pinned against writes
and replacement. Install with
[install-windows-native-guard.ps1](../downstream/scripts/install-windows-native-guard.ps1)
in an administrator shell. Installation enables the unique service SID, uses
LocalSystem/own-process/automatic startup and depends on BFE. It does not
provision or change unrelated VPN adapters.

Before any UP, a durable generation journal binds service identity, executable
hash, canonical configuration, interface identities and exact WFP object
specifications. Per-adapter journals bind the verified complete peer profile.
One persistent WFP transaction reserves native ports, restricts local traffic
to the actual tunnel next-hop, and constrains forwarded traffic at IPFORWARD.
The service re-enumerates UDP bindings while all adapters are DOWN and rejects
every existing reserved-port binding. Crypto permits require exact AppID,
enabled service SID, fixed local/remote UDP tuple and actual underlay LUID.
Permits remain soft so other firewall blocks are respected. Filters never
provide an outer UDP bypass to forwarded packets.

Authenticated lease Release first installs the exact owned quiesce filters,
then returns verified adapters DOWN, and finally removes only exact owned WFP
objects. SCM Stop/Shutdown, a client disconnect and generation failure retain
quiesced protection and the durable journal. Restart closes a previous active
generation before SDK profile recovery and stays quiesced until fresh
activation. If a changed profile cannot safely be returned DOWN, the foreign
adapter configuration remains untouched and highest-priority blocks stop
local native ingress/egress and forwarded traffic through it. The complete
active/quiesced object sets are declared in the durable generation before UP.
Service crash leaves persistent protection and journals for verified recovery.
Unexpected missing or foreign filter/profile identities cause an error and
are not deleted. Persistent guards do not establish pre-BFE boot
protection. Reboot recovery and native roaming require separate qualification.
For administrator recovery, restore the exact operator-provisioned adapter
profile and routes, reconnect through the same installed guard executable and
operator SID, and request authenticated Release through the owning core
session. Release verifies DOWN before deletion. Do not manually delete unknown
filters or replace the pinned service executable while an owned journal is
still armed; release first, then stop/update the daemon. A foreign profile
requires its administrator to restore it; the guard does not overwrite keys.

The fixed-underlay profile assumes underlay addressing and required neighbor
state are provisioned; it does not grant broad DHCP, DNS or physical ICMP
exceptions.

## Qualification boundary

Compilation and pure policy/configuration tests cannot qualify WFP behavior.
Run kernel acceptance only in a disposable Windows VM or dedicated system
with the approved SDK and provisioned peers. Qualification must cover IPv4
and IPv6 local and forwarded non-TCP/UDP traffic/fragments, same-port hub
forwarding, fixed endpoints through gateways, and preservation of foreign
firewall blocks. During established flows, remove native routes, take links
DOWN and add physical more-specific routes; protected payload must never
escape. Verify ordinary proxy/process UDP bind and tuple-spoof denial, partial
startup rollback, crash/pipe EOF, BFE restart and exact foreign-object refusal.
No runtime claim follows from a fake driver or policy fixture.

The contract follows [WireGuardNT 1.1 socket ownership](https://github.com/WireGuard/wireguard-nt/tree/1.1/driver),
[WFP layer conditions](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer),
[filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration), and
[persistent-filter semantics](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0).
