# Dependency Notices

## Go math/rand Compatibility

`src/sudoku_mask/go_rng/` contains the cooked state constants from Go 1.27.3
`src/math/rand/rng.go`. The accompanying Rust generator implements Go's legacy
random-source and shuffle contract for Xray-compatible password permutations.
Source: https://github.com/golang/go/blob/go1.27.3/src/math/rand/rng.go

```text
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## QUIC Client Packet Layout

The vendored Quinn client profile adapts packet layout from
[apernet/quic-go at 184d081eef3e](https://github.com/apernet/quic-go/tree/184d081eef3e),
the QUIC implementation used by Xray v26.11.9.

```text
MIT License

Copyright (c) 2016 the quic-go authors & Google, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Dependency Bundle

The patched h2 0.4.20 source and original MIT license are in [`vendor/h2`](vendor/h2).
The patched quinn-proto 0.11.19 source and original MIT and Apache-2.0 licenses
are in [`vendor/quinn-proto`](vendor/quinn-proto).

`licenses/dependencies.txt` reproduces the license texts and attributions for
BlazeCore' production and build dependencies, including transitive dependencies
across all target platforms. A given binary may link only a subset of them.
The release tarballs include this bundle and the additional GotaTun, awgtun
and anytls-rs notices below. Applications embedding BlazeCore' native libraries must
also distribute these notices and corresponding source information.

Regenerate the bundle after changing Cargo.lock, using cargo-about 0.9.3:

```sh
cargo install --locked --features cli cargo-about@0.9.3
python3 scripts/generate-release-notices.py
cargo fetch --locked
rustup component add rust-src --toolchain 1.99.1
python3 scripts/test-release-notices.py
```

Generation requires network access for the checksummed upstream blake2b_simd
and alloc-stdlib license clarifications. The generator rejects warnings, including failed
clarifications, without replacing the existing bundle.

`about.toml` records the license choices and verified clarifications. CI checks
that regeneration is clean and that every production/build dependency appears.
`licenses/curve25519-dalek-4.1.3-BSD-3-Clause.txt` preserves the complete
attribution for that release, including the original Go authors' notice.
`scripts/check-release-notices.py <artifact>` checks the exact notice bytes in
a release tarball. The binary release workflow (`.github/workflows/build.yml`)
invokes it before uploading tarballs. Do not remove the bundle when redistributing.

## Rust Standard Library

Release builds use Rust 1.99.1. `licenses/rust-1.99.1-COPYRIGHT-library.html`
reproduces the toolchain's standard-library copyright and dependency notices.
`licenses/rust-1.99.1-sysroot-supplement.txt` supplies the exact vendored licenses
for sysroot package versions missing from that upstream document, plus the
in-tree `core::slice::memchr` attribution. The notice tests reconcile the matching
`rust-src` lockfile against these files. MIPS builds compile
this sysroot from the matching `rust-src` rather than using a prebuilt standard
library. `licenses/rust-1.99.1-compiler-builtins.txt` additionally reproduces
the compiler-builtins and bundled libm licenses and their source-file notices.
These files are separate from the Cargo dependency bundle above.

Source: https://github.com/rust-lang/rust/tree/1.99.1/library.

## MIPS C Runtime

The static MIPS executable includes musl 1.2.5 from the OpenWrt 24.10.4
ath79 toolchain. `licenses/musl-1.2.5.txt` reproduces its `COPYRIGHT` and
copyright, permission, and redistribution notice blocks from the upstream
source files, including third-party math and sorting code. The source is
available at https://musl.libc.org/releases/musl-1.2.5.tar.gz; OpenWrt's
patches are at https://github.com/openwrt/openwrt/tree/v24.10.4/toolchain/musl/patches.

This executable also links GCC 13.3.0 runtime and unwinder code under
GPL-3.0-or-later WITH GCC-exception-3.1. The GCC Runtime Library Exception
permits the combined executable to be distributed under its own terms:
https://github.com/gcc-mirror/gcc/blob/b71f1de6e9cf7181a288c0f39f9b1ef6580cf5c8/COPYING.RUNTIME.

## Wintun driver for Windows

Windows builds with TUN support use the Wintun driver from WireGuard LLC. The
unmodified `wintun.dll` is taken from the distribution bundled with the pinned
`wintun-bindings` crate. Windows artifacts ship it beside `blazecore.exe` along
with [the prebuilt binaries license](licenses/wintun-prebuilt.txt).

## WireGuard Source

Unix and Windows builds with the `wireguard` Cargo feature link GotaTun 0.10.2
and its `gotatun-crypto` and `gotatun-packet` crates from upstream commit
`c06582e41022bcecbf33751631fd5a63d5794dc5`, an implementation of the WireGuard
protocol. GotaTun is copyright Mullvad VPN AB
and incorporates work copyright Cloudflare, Inc. Its source files are covered
by the Mozilla Public License 2.0 and the notices reproduced in
`licenses/MPL-2.0.txt` and `licenses/gotatun-CLOUDFLARE.txt`.

The unmodified corresponding source is available at:

- https://github.com/mullvad/gotatun/tree/c06582e41022bcecbf33751631fd5a63d5794dc5
- https://github.com/mullvad/gotatun/archive/c06582e41022bcecbf33751631fd5a63d5794dc5.tar.gz

Recipients may obtain, modify, and redistribute the covered source under the
MPL 2.0. BlazeCore carries the device crate in `vendor/gotatun`, with a
plaintext IP parser correction recorded in `vendor/gotatun/BLAZECORE_PATCHES.md`.
That directory is corresponding modified covered source and must accompany
distribution or be made available at the matching BlazeCore release source ref.
The separately pinned crypto and packet crates retain the upstream revision.
BlazeCore's own source is under the MIT license; the vendored crate remains
under MPL 2.0. Distributors of modified GotaTun builds must also
provide the corresponding modified covered source and retain these notices.
Embedding a BlazeCore static or dynamic library does not remove these obligations.

BlazeCore also uses x25519-dalek 2.0.1 directly for WireGuard key validation.
Its BSD 3-Clause notice appears in `licenses/dependencies.txt`.

These source-availability details supplement the reproduced dependency licenses.

## AmneziaWG Source

Unix and Windows builds with the `amneziawg` Cargo feature link awgtun 0.12.0,
an implementation of the AmneziaWG protocol derived from Cloudflare's
BoringTun. Its BSD 3-Clause license is reproduced in
`licenses/awgtun-BSD-3-Clause.txt`.

The corresponding code, with its local changes recorded in
`vendor/awgtun/BLAZECORE-PATCHES.md`, is included in the BlazeCore source tree under
`vendor/awgtun`. The upstream revision is
`738ce7e26b520dd621571e913a53bdc9795fc2f5`.

- https://github.com/AYastrebov/awgtun/tree/738ce7e26b520dd621571e913a53bdc9795fc2f5
- https://github.com/AYastrebov/awgtun/archive/738ce7e26b520dd621571e913a53bdc9795fc2f5.tar.gz

## TLS ClientHello Profiles

BlazeCore includes Rustls 0.23.46 from
[cfal/rustls](https://github.com/cfal/rustls/tree/f1a23c187330386e9e7f14a21dbae368034dc430).
The vendor directory includes the Apache-2.0, ISC and MIT license texts.
The Firefox profile definitions follow
[uTLS](https://github.com/refraction-networking/utls/blob/a13c59ffe98b/u_parrots.go),
whose BSD 3-Clause license is reproduced in
`licenses/utls-BSD-3-Clause.txt`. See
`vendor/rustls/BLAZECORE-PATCHES.md` for the local changes. Certificate
decompression licenses for the newly linked Brotli and zlib crates and
their allocators are reproduced in
`licenses/xray-certificate-compression.txt`.

## AnyTLS Source

Portions of the AnyTLS implementation in `src/anytls/`, including the padding
scheme, frame definitions, settings map and stream tests, are derived from
anytls-rs (https://github.com/jxo-me/anytls-rs), which is distributed under the
following license:

```text
MIT License

Copyright (c) 2024 Mickey and AnyTLS Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
