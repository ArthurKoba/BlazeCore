# AmneziaWG 3.1

On Unix and Windows, a WireGuard client or server can opt into AmneziaWG 3.1 by adding an
`amnezia` mapping inside its existing `protocol` configuration. Each server
uses one AmneziaWG profile for all its peers. Omit the mapping to use plain
WireGuard. Keep the existing keys, addresses, routes, and peer settings.
The Windows port uses ordinary UDP sockets and routes internal to the userspace
proxy. On Windows x64, a native client and server exchanged TCP and UDP traffic
through SOCKS using both WireGuard and AmneziaWG 3.1. A mismatched AmneziaWG
profile failed closed. The client also recovered when the server started after
its first packet.

Add the same wire-format settings to both sides of the tunnel. This fragment
shows where the profile belongs inside a WireGuard configuration.

```yaml
protocol:
  type: wireguard
  amnezia:
    version: "3.1"
    s1: 12
    s2: 12
    s3: 12
    s4: 12
    h1: "101-110"
    h2: "201-210"
    h3: 301
    h4: "401-410"
    random_trailers: true
```

| Field | Meaning |
| --- | --- |
| `version` | Required string `"3.1"`. |
| `jc`, `jmin`, `jmax` | Number and byte sizes of junk datagrams before initiation. Defaults to disabled. |
| `s1`–`s4` | Byte prefixes for initiation, response, cookie, and transport packets. Default to zero. |
| `h1`–`h4` | Message types as an unsigned integer or an inclusive `"min-max"` range. Defaults are 1, 2, 3, and 4. Ranges cannot overlap. |
| `i1`–`i5` | Optional CPS strings for initialization datagrams, sent in slot order. |
| `header_protection_key` | Optional 64-character hexadecimal key. When enabled, each of `s1`–`s4` must be at least 12. |
| `content_padding_addition` | Extra encrypted padding in bytes, as an integer or inclusive range. |
| `rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, `persistent_keepalive_interval` | Seconds, as integers or inclusive ranges. Zero uses the WireGuard default, or the peer's `persistent_keepalive` setting for the persistent interval. |
| `max_handshake_attempts` | Count as an integer or inclusive range. Zero uses the WireGuard default. |
| `random_trailers`, `disable_cookies` | AmneziaWG 3.1 flags. Both default to `false`. |

BlazeCore caps each encrypted or auxiliary datagram at 2,048 bytes and the junk
batch at 256 KiB, including per-packet storage overhead. The existing
`protocol.mtu` controls the inner IP MTU.

If `peer_client_chain` carries encrypted AWG datagrams through another
WireGuard device, the carrier's inner MTU must accommodate the AWG datagrams
plus UDP and IP headers. This nested transport remains unverified. Servers
using `peer_client_chain` still require an endpoint and a nonzero
`persistent_keepalive` on every peer.

See the [WireGuard configuration reference](src/content/docs/protocols/wireguard.md)
for the surrounding client and server settings, and the [provider documentation](../vendor/awgtun/README.md)
for CPS syntax.
