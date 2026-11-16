//! FFI (Foreign Function Interface) for mobile platforms.
//!
//! This module provides C-compatible functions that can be called from
//! Android (via JNI) and iOS (via Swift/ObjC).
//!
//! # Android Usage
//!
//! Apps supply `com.blazecore.BlazeCoreNative` declarations matching the JNI exports
//! in `android.rs`. Use `startWithFd` with a descriptor from `VpnService` and a
//! callback object exposing `protect(fd: Int): Boolean`. The core owns a duplicate.
//!
//! # iOS Usage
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

// Common utilities shared between iOS and Android
#[cfg(any(target_os = "android", target_os = "ios", all(test, feature = "ffi")))]
#[cfg_attr(not(any(target_os = "android", target_os = "ios")), allow(dead_code))]
mod common;

#[cfg(target_os = "android")]
mod android;

#[cfg(target_os = "android")]
pub use android::*;

#[cfg(any(target_os = "ios", all(test, unix, feature = "ffi")))]
mod ios;

#[cfg(target_os = "ios")]
pub use ios::*;

// Re-export for non-mobile platforms (stub implementations)
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod stub;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use stub::*;
