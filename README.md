# BlazeCore

![BlazeCore logo](docs/public/blaze-core.svg)

BlazeCore is an open-source VPN and multi-protocol proxy core written in Rust.
One instance can accept inbound connections, route TCP and UDP traffic, and
send it through outbound VPN tunnels or proxy chains. It can run as a
standalone proxy process or serve as the network engine of a separate client.

BlazeCore supports AmneziaWG alongside userspace WireGuard. Development priorities
include low memory use, energy efficiency, and configurable routing on desktop,
mobile, and routers. The [platform status](docs/platforms.md) records what has
been tested, including local TCP and UDP forwarding through both VPN backends
on Windows x64.

| Where to start | Documentation |
| --- | --- |
| Configure listeners, protocols, routing, and DNS | [English](docs/src/content/docs/index.mdx) · [Simplified Chinese](docs/src/content/docs/zh-cn/index.mdx) |
| Manage inbound access, traffic totals, and configuration reloads | [Local Management API](docs/src/content/docs/operations/management-api.md) |
| Build the CLI and native libraries | [Development](docs/development.md) |
| Configure a WireGuard-compatible peer with AmneziaWG | [AmneziaWG](docs/amneziawg.md) |
| Understand the core and client boundaries | [Project goals](docs/vision.md) · [Architecture](docs/architecture.md) |

BlazeCore is an independent MIT-licensed project based on
[Shoes](https://github.com/cfal/shoes) by Alex Lau. See the [license](LICENSE)
and [third-party notices](THIRD_PARTY_NOTICES.md).

## Quick start

With blazecore installed, validate and run the loopback-only SOCKS5 example from
this checkout:

```sh
blazecore check examples/quickstart_socks.yaml
blazecore examples/quickstart_socks.yaml
```

See the [first-configuration guide](docs/src/content/docs/start/first-config.mdx),
[CLI reference](docs/src/content/docs/operations/cli.md), and
[example catalog](docs/src/content/docs/start/examples.mdx). The
[tracked YAML files](examples/) are the source of those example pages.

## Supported Protocols

### Proxy Protocols
- **HTTP/HTTPS**
- **SOCKS5** (with UDP ASSOCIATE)
- **Mixed** (auto-detect HTTP/SOCKS5)
- **VMess AEAD**
- **VLESS** (native encryption, resumption, and fallback for unencrypted VLESS)
- **Shadowsocks**
- **Trojan**
- **Snell v3**
- **Hysteria2**
- **TUIC v5**
- **AnyTLS**
- **NaiveProxy**
- **H2MUX** (supported with VMess, VLESS, Trojan, Shadowsocks, Snell)

### Transport Protocols
All server protocols plus:
- **SagerNet UDP over TCP** (for Shadowsocks, SOCKS5, AnyTLS, NaiveProxy)
- **ShadowTLS v3**
- **TLS**
- **WebSocket** (Shadowsocks SIP003)
- **XHTTP / SplitHTTP** (packet-up, stream-up, stream-one over HTTP/1.1, HTTP/2, HTTP/3)
- **XTLS Reality**
  - Hybrid-first X25519MLKEM768 key exchange and optional ML-DSA-65 server authentication
- **XTLS Vision** (for VLESS)
- **Sudoku TCP mask** (Xray FinalMask-compatible, composable client/server wrapper; [configuration](docs/src/content/docs/protocols/sudoku.md))

### TUN/VPN Mode
- **WireGuard and AmneziaWG** - Userspace TCP/UDP server and client protocols
  without an OS TUN or host route changes. See [WireGuard configuration](docs/src/content/docs/protocols/wireguard.md)
  and [AmneziaWG configuration](docs/amneziawg.md).
- **TUN device support** - Layer 3 VPN for transparent proxying
- Supported platforms: Linux, Android, iOS

### Supported Ciphers
- **VMess**: `aes-128-gcm`, `chacha20-poly1305`, `none`
- **Shadowsocks**: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-ietf-poly1305`
- **Snell v3**: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`

For Clash.Meta/Mihomo legacy Snell clients, use `chacha20-ietf-poly1305` with v1
or `aes-128-gcm` with v3. BlazeCore includes the corrected 16-byte Snell salts
from Shoes v0.3.3. These clients do not offer an AES-256 option. Do not use v2:
blazecore does not implement Snell v2 connection reuse or its half-close markers.
Older Clash.Meta clients fail requests on reused v2 connections.
Connections between BlazeCore instances can also use `aes-256-gcm` when both
ends use the same cipher.

## Features

- **Multi-transport**: TCP or QUIC for all protocols
- **TLS with SNI routing**: Select the outer TLS handler by Server Name Indication
- **Opt-in TCP hostname sniffing**: Match inner TLS SNI or cleartext HTTP/1 Host without changing the connection destination ([TLS example](examples/sni_sniffing.yaml), [HTTP example](examples/http_host_sniffing.yaml), [semantics](docs/src/content/docs/routing/rules.md#tcp-hostname-sniffing))
- **Upstream proxy chaining**: Multi-hop chains with load balancing
- **Rule-based routing**: Route by IP/CIDR or hostname masks
- **Named PEM certificates**: Define once, reference everywhere
- **Live certificate sources**: Shared TLS/QUIC file rotation and built-in ACME HTTP-01/TLS-ALPN-01 ([configuration](docs/src/content/docs/security/certificates.md))
- **TLS fingerprint authentication**: Certificate pinning for TLS/QUIC
- **Hot reloading**: Apply config changes without restart
- **Unix socket support**: Bind to Unix domain sockets
- **Upstream groups and optional Clash controller**: Round-robin, manual selectors, and automatic URL tests (without an API listener); connection monitoring/cancellation and optional selector persistence ([configuration](docs/src/content/docs/routing/clash-controller.md), [example](examples/clash_api.yaml), [URL-test example](examples/url_test.yaml))

For advanced access control (IP allowlist/blocklists), see [tobaru](https://github.com/cfal/tobaru).

## Installation

Building BlazeCore requires Rust 1.99.1 or newer. On Unix and Windows, builds
with the `wireguard` feature include MPL-2.0-covered GotaTun code. Binary and
library distributors must retain
[the dependency notices and corresponding source information](THIRD_PARTY_NOTICES.md).
See [dependency maintenance](DEPENDENCIES.md) for protected forks, update
constraints and required integration checks.

From a local checkout, run `cargo build --locked --release`. The executable
is `target/release/blazecore` (`blazecore.exe` on Windows). See
[development instructions](docs/development.md) for the pinned toolchain and
the build script that packages the executable and native libraries.

The [platform notes](docs/platforms.md) record tested targets and known limits.
The upstream [Shoes releases](https://github.com/cfal/shoes/releases) document
historical binaries and their attestations.

When moving a consumer from Shoes to BlazeCore, update the executable and
library names, build environment variables to the `BLAZECORE_` prefix, and
native entry points to `blazecore_*` for C or `com.blazecore.BlazeCoreNative`
for Android. The default CLI configuration filename is
`config.blazecore.yaml`. The [CLI reference](docs/src/content/docs/operations/cli.md)
documents the new command and paths.
For managed Linux TUN, stop the Shoes service and run its cleanup command
before switching to BlazeCore. BlazeCore keeps new managed state under
`/run/blazecore`.

GitHub release builds pin `h3` and `h3-quinn` to the
[`cfal/h3` fork](https://github.com/cfal/h3/tree/90e3013710e35143d1969dc3421f5951fbe49966),
including the [empty-DATA fix](https://github.com/hyperium/h3/pull/373).
Empty HTTP/3 DATA frames must not be treated as body EOF; XHTTP uses them for
idle cancellation probes. The fork also backports
[bounded frame buffering](https://github.com/hyperium/h3/pull/366): oversized
buffered frames are rejected from their declared lengths, and unknown-frame
payloads are skipped incrementally. The fork defaults the local decoded-header
limit to 64 KiB; callers can set their own limit. DATA payloads remain streamed.
The workspace patches cover direct and transitive
dependencies, including DNS over HTTP/3. The experimental zero-copy change in
[h3 #368](https://github.com/hyperium/h3/pull/368) is not included.

The `blake3` patch pins our [binary-context fork](https://github.com/cfal/BLAKE3/tree/cd98c1c4112ed3b2cf2140e1844f266b3d665b53),
rebased onto upstream buffer-alignment and AVX-512 soundness fixes. VLESS Encryption
requires `derive_key_bytes` for contexts that are not valid UTF-8. Retain the patch
until a registry release provides equivalent binary-context derivation; validate
updates against the fork's tests and blazecore' Go-derived VLESS vectors.

The `nix` patch pins an [upstream commit](https://github.com/nix-rust/nix/commit/3eae6d68ec6382fef7b38cd58f97458e59a71af9)
containing [nix #2821](https://github.com/nix-rust/nix/pull/2821) for iOS socket
compatibility. Retain it until adopting a registry release containing that fix.

The `smoltcp` patch pins our [rebased TCP recovery fork](https://github.com/cfal/smoltcp/tree/7ef43e497f575cb0340a43e4f414f0f0b8760bf6)
to preserve TCP ACK sequencing during partial retransmission in TUN and WireGuard.
It tracks unreleased upstream main after 0.14.0, including keepalive cancellation;
see [fork maintenance notes](DEPENDENCIES.md#smoltcp) for provenance and invariants.
Retain it until adopting a registry release with equivalent loss-recovery fixes.
When updating the pin, run the fork's `socket::tcp::test::` regressions with Reno
and CUBIC enabled, plus blazecore' rootless TUN and WireGuard suites.

GitHub releases and checkout builds retain these patches. Crates.io publishing
remains disabled because Cargo removes workspace patches from published packages.
Remove the H3 patches only after adopting fixed registry versions that pass the
H3 empty-DATA and idle-stream regressions. Remove the publishing guard only when
all workspace patches have been replaced with registry dependencies. To install
this revision from its checkout:

```bash
cargo install --path . --locked
```

After updating the H3 pins, run the empty-DATA and idle-stream regressions:

```sh
CARGO_BUILD_JOBS=1 cargo test --locked --lib --features ffi h3_ -- --test-threads=1
```

### WireGuard build options

The default features include both plain WireGuard (`wireguard`) and
AmneziaWG (`amneziawg`). To select a single backend or omit both, use one of
these commands.

| Build | Command |
| --- | --- |
| Plain WireGuard only | `cargo build --locked --release --no-default-features --features wireguard` |
| AmneziaWG only | `cargo build --locked --release --no-default-features --features amneziawg` |
| Neither backend | `cargo build --locked --release --no-default-features` |

A configuration that uses a disabled backend fails validation with
`Unsupported`. The CLI's `check` and `--dry-run` report the required Cargo
feature. If an existing embedder sets `default-features = false`, explicitly
enable the backend its configuration selects. The `ffi` feature can be
combined with any of these builds.

### Mobile Embedding

Android and iOS embedding remains supported through the Rust JNI/C interfaces.
This repository does not ship Kotlin wrappers, AARs, or XCFrameworks. Applications
own their platform glue and packaging, including Android `VpnService` or iOS
Network Extension setup.

Socket protection now belongs to each service. Rust embedders that previously
installed a global protector should call
`tun::run_tun_from_config_protected(config, shutdown_rx, close_fd_on_drop, resolver, protector, resources)`
and pass an `Arc<dyn Resolver>` and an `Arc<dyn SocketProtector>`. The supplied
resolver is responsible for its DNS I/O, including any DNS socket protection.
The protector covers outbound sockets created by the core for the lifetime of
the run future.

Unix Rust APIs duplicate numeric TUN descriptors, including when a legacy
`close_fd_on_drop` setting is supplied. The caller retains the original and
must keep it open until BlazeCore duplicates it during startup. To
transfer ownership, use an API that accepts `std::os::fd::OwnedFd`, such as
`tun::run_tun_from_config_with_owned_fd` or
`tun::run_tun_from_config_protected_with_owned_fd`, and omit `device_fd`
from the configuration. Synchronous setup on Linux and macOS accepts a
transferred descriptor through
`tun::TunServerConfig::create_sync_device_with_owned_fd`.

For Android, install `cargo-ndk` 4.1.2, set `ANDROID_NDK_HOME` to an installed Android
NDK, and build the native libraries:

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi
CARGO_BUILD_JOBS=1 cargo ndk -t arm64-v8a -t armeabi-v7a -P 21 -- build --release --lib --locked
```

The resulting `target/<target>/release/libblazecore.so` files expose the JNI methods
in `src/ffi/android.rs`. The app supplies the matching
`com.blazecore.BlazeCoreNative` declarations and socket-protection callback.
The callback object must expose `protect(fd: Int): Boolean`, delegating to
`VpnService.protect`; a plain Kotlin lambda does not satisfy this JNI contract.

For iOS, build on macOS with Xcode installed. These commands match CI's deployment
target; set it to match the consuming app when integrating:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
export IPHONEOS_DEPLOYMENT_TARGET=16.0
CARGO_BUILD_JOBS=1 cargo build --release --lib --locked --target aarch64-apple-ios
CARGO_BUILD_JOBS=1 cargo build --release --lib --locked --target aarch64-apple-ios-sim
```

Link `target/<target>/release/libblazecore.a` using `include/blazecore.h` through the app's
bridging header or module map. After changing the C interface, use cbindgen 0.29.4
to regenerate the header with
`cbindgen --config cbindgen.toml --output include/blazecore.h`. CI verifies the header
matches the Rust interface.

On both platforms, the app supplies `device_fd` in the TUN configuration and
retains ownership of that descriptor until the native service has stopped.
Distribute [the dependency notices and source information](THIRD_PARTY_NOTICES.md)
with the app. CI cross-compiles the native libraries without packaging or
publishing a mobile SDK.

### Docker

Build an optimized local binary and its runtime image from the checkout:

```sh
docker build -t blazecore:local \
  --build-arg BLAZECORE_BUILD_REVISION="$(git describe --always --exclude='*' --abbrev=12 --dirty=.dirty)" .
```

The build argument preserves the checkout revision without copying `.git` into
the image. Omitting it produces a `+unknown` version. See
[build metadata](docs/src/content/docs/start/installation.md#build-metadata) and
[CLI build information](docs/src/content/docs/operations/cli.md#build-information).

Verify the image on Linux with Python 3.11 or newer:

```sh
python3 scripts/smoke-docker.py blazecore:local
```

The image runs as UID/GID `65532:65532` and reads `/etc/blazecore/config.yaml` by
default. Create a `config` directory containing `config.yaml`, for example:

```yaml
- address: "0.0.0.0:1080"
  protocol:
    type: socks
```

Mount the whole directory so configuration reloads also see files replaced by
an editor. Configuration, certificates, and keys must be readable by the
container user; relative paths resolve from `/etc/blazecore`.

```sh
docker run --rm --name blazecore \
  --publish 127.0.0.1:1080:1080 \
  --mount type=bind,src="$(pwd)/config",dst=/etc/blazecore,readonly \
  blazecore:local
```

Files blazecore writes cannot live in the read-only `/etc/blazecore` mount. Give
`cache_file_path`, fake DNS `state_file`, Unix socket listeners, and `--log-file`
targets absolute paths on a separate writable mount owned by the container
user. For example, create a private state directory:

```sh
mkdir -p state
sudo chown 65532:65532 state
sudo chmod 700 state
```

Set `cache_file_path: /var/lib/blazecore/cache.db` in the configuration and add this
option to `docker run`:

```sh
--mount type=bind,src="$(pwd)/state",dst=/var/lib/blazecore
```

Publish UDP ports separately for UDP listeners. Bind listeners to `0.0.0.0`
inside the container; host port bindings control which clients can reach them.
Configure authentication before exposing a proxy beyond the host.

Arguments after the image name replace the default configuration argument:

```sh
docker run --rm blazecore:local --version
docker run --rm \
  --mount type=bind,src="$(pwd)/config",dst=/etc/blazecore,readonly \
  blazecore:local check /etc/blazecore/config.yaml
```

The runtime includes CA certificates and the license/source notices under
`/usr/share/doc/blazecore`. No configuration or credentials are baked into it.
Ordinary proxy and userspace WireGuard listeners need no extra capabilities.
Linux TUN configurations require `--user 0:0`, `--cap-add NET_ADMIN`, and
`--device /dev/net/tun`; their network changes remain in the container's network
namespace unless host networking is explicitly selected.

### WireGuard Kernel Interoperability

Linux kernel peer tests require kernel WireGuard support, network/PID namespaces,
passwordless sudo, `ip`, `wg`, `unshare`, and `timeout`. They run both blazecore roles
inside isolated namespaces without changing host routes. Coverage includes
inner IPv4/IPv6 TCP and UDP, TCP half-close, PSK/no-PSK, MTUs 1280/1408, and VLESS
chaining in both directions. Kernel handshake and byte counters verify that
payloads actually cross WireGuard. Outer-chain cases require SOCKS -> VLESS before
WireGuard, optionally with VLESS after it, and use an unreachable destination that
only the outer proxy can translate, including IPv6 outer destinations. The 64-case
matrix is supplemented by carrier outage/recovery, a real two-minute rekey with
the same TCP flow, concurrent kernel peers, cross-peer source spoofing rejection,
and wrong-PSK rejection/recovery. Missing prerequisites fail rather than skip.
Set `BLAZECORE_TEST_WG_BIN` to an absolute path to override `wg`.

```sh
CARGO_BUILD_JOBS=1 cargo test --locked --features privileged-tests --test privileged wireguard_kernel:: -- --test-threads=1
```

## Similar Projects

- [apernet/hysteria](https://github.com/apernet/hysteria)
- [ihciah/shadow-tls](https://github.com/ihciah/shadow-tls)
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box)
- [shadowsocks/shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust)
- [EAimTY/tuic](https://github.com/EAimTY/tuic)
- [v2fly/v2ray-core](https://github.com/v2fly/v2ray-core)
- [XTLS/Xray-core](https://github.com/XTLS/Xray-core)
