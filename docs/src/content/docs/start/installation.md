---
title: Installation
description: Install blazecore and check which version your configuration targets.
---

## Build from source

The current source requires Rust 1.99.1 or newer. Build the revision you intend
to run, using its committed dependency lockfile:

```sh
git clone https://github.com/KobaProduction/BlazeCore.git blazecore
cd blazecore
# Select the release tag or source commit you intend to run before building.
cargo build --release --locked
./target/release/blazecore --version
```

Use `CARGO_BUILD_JOBS=1` on memory-constrained machines. The resulting binary
is `target/release/blazecore`. Unix WireGuard builds include MPL-2.0-covered GotaTun
code; distributors must retain the repository's dependency notices and
corresponding source information.

Put the built executable on your `PATH`, or replace `blazecore` in the following
guides with `./target/release/blazecore` when running from the repository root.

### Linux runtime compatibility

The Linux `linux-gnu` release archive is built on Ubuntu 24.04 and uses the
host's glibc. Check the binary's required versions with
`readelf --version-info ./blazecore` before deploying it on an older distribution.
The [Stable v0.1 compatibility report](https://github.com/KobaProduction/BlazeCore/issues/16)
records a Debian 12 native startup failure due to newer glibc symbols.
For an older Linux distribution, build on that host or use the Stable OCI
image once available. The image carries its own Debian 12 userspace.

Use the digest recorded by the Stable OCI publishing job to pin a deployment.
Verify the image attestation and pull access with the identity that will run it.
The GitHub repository and the GHCR package have separate visibility settings.

### Build metadata

Local builds include their commit hash even when built with `--release` or from
a release tag. Official Stable and Nightly workflows set
`BLAZECORE_DISTRIBUTION_VERSION`, its matching `BLAZECORE_RELEASE_TAG`
(`stable-<version>` or `nightly-<version>`), and the source revision.
The build rejects mismatched tags and dirty official source. Verify the
artifact's attestation for provenance.

Git-less builds, including Docker build contexts and source archives, can supply
`BLAZECORE_BUILD_REVISION` as a 12-64 digit hexadecimal Git revision, optionally
followed by `.dirty`. Without Git or an explicit revision, non-release builds
show `+unknown`. These variables are read at build time. Docker builds accept
the same names as `--build-arg` values.

After adding or removing Git metadata from an existing source tree, or restoring
a deleted tracked file without Git, run `cargo clean -p blazecore` before rebuilding.
Local smoke checks require any explicit
revision to include `.dirty` when the binary was built from tracked changes;
omit the revision input to accept either local development form.

Continue with [your first configuration](/start/first-config/).
