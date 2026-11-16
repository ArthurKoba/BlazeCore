---
title: Installation
description: Install blazecore and check which version your configuration targets.
---

## Build from source

The current source requires Rust 1.99.1 or newer. Build the revision you intend
to run, using its committed dependency lockfile:

```sh
git clone https://github.com/ArthurKoba/BlazeCore.git blazecore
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

### Build metadata

Local builds include their commit hash even when built with `--release` or from
a release tag. Official release workflows explicitly set `BLAZECORE_RELEASE_TAG` to
`v` followed by the package version; mismatches and known dirty checkouts fail
the build. This is a build label, not proof of artifact provenance.

Git-less builds, including Docker build contexts and source archives, can supply
`BLAZECORE_BUILD_REVISION` as a 12-64 digit hexadecimal Git revision, optionally
followed by `.dirty`. Without Git or an explicit revision, non-release builds
show `+unknown`. Both inputs are build-time environment variables, also forwarded
by the repository's `Cross.toml`; setting them when running BlazeCore has no effect.
Docker builds accept the same names as `--build-arg` values.

After adding or removing Git metadata from an existing source tree, or restoring
a deleted tracked file without Git, run `cargo clean -p blazecore` before rebuilding.
Local smoke checks require any explicit
revision to include `.dirty` when the binary was built from tracked changes;
omit the revision input to accept either local development form.

Continue with [your first configuration](/start/first-config/).
