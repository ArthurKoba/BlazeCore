//! FFI (Foreign Function Interface) for Android and Apple platforms.
//!
//! This module provides C-compatible functions that can be called from
//! Android (via JNI) and iOS/macOS (via Swift/ObjC).
//!
//! # Android Usage
//!
//! Apps supply `com.blazecore.BlazeCoreNative` declarations matching the JNI exports
//! in `android.rs`. Use `startWithFd` with a descriptor from `VpnService` and a
//! callback object exposing `protect(fd: Int): Boolean`. The core owns a duplicate.
//!
//! # Apple Usage
//!
//! Use `blazecore_start_packet_flow` with `NEPacketTunnelFlow`.
//! Submit batches of IP packets with `blazecore_submit_packets` and send
//! outgoing packets to the flow from the write callback.
//!
//! # Thread Safety
//!
//! - `blazecore_init` must be called once before any other function
//! - `blazecore_start` / Android `start` starts a background runtime for the TUN service
//! - `blazecore_stop` signals shutdown and waits for cleanup

#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
#[cfg_attr(
    not(any(target_os = "android", target_vendor = "apple")),
    allow(dead_code)
)]
mod common;

#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
mod selection;

#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi")
))]
pub use selection::{
    BLAZECORE_CAP_SELECTOR_CONTROL, SelectorStatus, blazecore_get_capabilities,
    blazecore_select_outbound,
};

#[cfg(target_os = "android")]
mod android;

#[cfg(target_os = "android")]
pub use android::*;

#[cfg(any(
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
mod ios;

#[cfg(any(target_os = "ios", all(target_os = "macos", feature = "ffi")))]
pub use ios::*;

#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "macos")))]
mod stub;

#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "macos")))]
pub use stub::*;
