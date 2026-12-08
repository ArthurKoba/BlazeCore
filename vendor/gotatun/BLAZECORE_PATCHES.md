# GotaTun source

Source: `mullvad/gotatun` at `c06582e41022bcecbf33751631fd5a63d5794dc5`,
package `gotatun` version 0.10.2. MPL-2.0 notices are retained. The manifest
expands upstream workspace metadata/dependencies; packet and crypto packages
remain pinned to the same upstream revision.

BlazeCore changes the device's authenticated inbound IP decoder to accept the
complete IPv4 header, including options, and truncate padding to the declared
IP length. The previous transport-oriented decoder required IHL=5 and dropped
valid site-to-site traffic before it reached the packet router. The existing
most-specific AllowedIPs source-to-peer check still runs on every packet.
Cryptography, handshake, key handling, replay protection and peer selection
are unchanged. Real encrypted WG/AWG regression tests live in
`src/wireguard/packet_wire_tests.rs`.
