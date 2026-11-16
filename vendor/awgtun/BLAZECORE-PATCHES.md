# Vendored awgtun

Source: https://github.com/AYastrebov/awgtun
Revision: 738ce7e26b520dd621571e913a53bdc9795fc2f5 (awgtun 0.12.0).
Upstream archive SHA256: 195d4300489a956cd668c46f2af97633e09343eb08a89d2c318eddf7e49858f6.

The library crate is vendored with its original BSD-3-Clause license. The original
library manifest is retained as UPSTREAM-Cargo.toml. CLI, FFI and device packages
are not used by BlazeCore.

Local changes:

- Adjust the README path for the standalone vendored library directory.
- Pin parking_lot to 0.12.5, matching BlazeCore' retained Android futex compatibility
  constraint. No cryptographic implementation is changed by this manifest patch.
- Expose the provider's verified-packet processing and reuse packet classification,
  header protection and the rate limiter in the BlazeCore transport adapter.
- Grow the transport padding window only after a data packet passes authentication
  and replay checks.
- Check an init packet's length against the transport limit without summing
  untrusted lengths.

Keep the original source revision and local changes explicit when updating this
dependency. Do not refresh the provider or its cryptographic dependencies as part
of unrelated BlazeCore changes.
