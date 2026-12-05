# quinn-proto 0.11.19

The source comes from the crates.io release of quinn-proto 0.11.19 at upstream
commit `8192ed399a26a6e8f0aba43d10ec8badaa5b905e`. The archive SHA-256 is
`0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`.

BlazeCore adds an opt-in QUIC v1 client profile. The
encoder uses Quinn's configured flow control and stream caps and includes
RFC 9368 version information and the connection options seen in Xray
v26.11.9. The client sends its first Initial with packet number 1 and sizes
subsequent packet numbers using the congestion window and prior padding.
It splits and shuffles Initial CRYPTO frames with PING and PADDING and
sends each encryption level in its own datagram. The Chrome profile sends
the Handshake ACK and fresh CRYPTO in separate datagrams, and can combine
ACKs with retransmitted CRYPTO. Native clients and servers use the upstream
packet layout.

An endpoint configured with only QUIC v2 supports the v2 long-header types,
Retry integrity, and authenticated `version_information` transport parameter.
Retry tokens are bound to their wire version. This configuration uses fresh
handshakes and opts out of compatible version switching, TLS resumption,
0-RTT, and persistent `NEW_TOKEN` exchange. BlazeCore uses it for explicitly
configured outgoing HTTP/3 probes. See [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html)
and [RFC 9368](https://www.rfc-editor.org/rfc/rfc9368.html).

Endpoints can disable sending stateless resets while retaining reset tokens
and validation of resets sent by peers. XHTTP exposes this on HTTP/3 listeners.

The transport can install a congestion controller after the handshake.
Controllers may supply an independent send deadline and observe sent bytes,
lost packets and smoothed RTT. XHTTP uses the rate pacer for `force-brutal`
and for its BBR profiles. BBR profiles also set phase gains, startup rounds,
loss response and ACK aggregation. The profiles sample delivery from
the packet's send state and apply ACK and loss feedback together. The
default Quinn BBR configuration retains its upstream estimator and pacing.

[MIT license](LICENSE-MIT) · [Apache 2.0](LICENSE-APACHE) ·
[Xray reference transport parameters](https://github.com/apernet/quic-go/blob/184d081eef3e/internal/wire/transport_parameters_chrome.go) ·
[Reference packet layout](https://github.com/apernet/quic-go/blob/184d081eef3e/packet_packer_chaos.go) ·
[Reference BBR sampler](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/hysteria/congestion/bbr/bandwidth_sampler.go) ·
[quic-go MIT notice](../../THIRD_PARTY_NOTICES.md#quic-client-packet-layout)
