# Rustls source

The library source comes from cfal/rustls revision
`f1a23c187330386e9e7f14a21dbae368034dc430`, including its REALITY patches.
The standalone manifest uses the original workspace dependency requirements.

BlazeCore adds optional TCP ClientHello profiles before transcript hashing
and REALITY authentication. The tables contain stable fields captured on
loopback from Xray v26.11.9 (`676eaf6`), using uTLS `a13c59ffe98b`.
The connection generates its own randoms, key shares and ECH GREASE.
The provider must support any suite, version and group selected by the
server. A separate key exchange tracks independent classical shares.
XHTTP has a separate QUIC v1 ClientHello profile based on Xray's pinned
quic-go revision. It preserves the ALPN list and takes transport parameters
from Quinn. The configured provider generates the hybrid and classical keys.
[Reference QUIC ClientHello](https://github.com/apernet/quic-go/blob/184d081eef3e/internal/handshake/chrome_client_hello.go)
Chrome 115 PQ and 120 PQ use the uTLS draft group identifier and
wire order. The existing X25519 and ML-KEM providers supply the keys,
with the draft secret derivation from uTLS `u_key_schedule.go`.
Profiled certificate compression uses bounded Rust decompressors.
The five generated profiles follow the uTLS weight and ALPN policies.
Xray aliases use process seeds. Native names generate a seed per connection.
Chrome PSK profiles use the TLS 1.3 ticket cache and native binders.
The first ClientHello requires a ticket and puts the PSK extension last.
360 7.5 enables ECDHE AES-CBC in the client. The server offers those
TLS 1.2 suites on explicit opt-in. The sibling `aws-lc-tls12-cbc` crate
wraps the existing AWS-LC TLS record API and owns its FFI.
The Rustls license texts sit next to this file. The uTLS license is in
`../../licenses/utls-BSD-3-Clause.txt`.
