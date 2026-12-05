use std::ffi::{CString, c_char};
use std::sync::OnceLock;

use crate::outbound_capabilities::snapshot;

/// Return this build's outbound capabilities as versioned UTF-8 JSON.
/// The returned NUL-terminated string is read-only and valid while the library is loaded.
/// Do not modify or free it. Returns NULL if serialization fails.
/// This function requires no initialization or active session.
#[unsafe(no_mangle)]
pub extern "C" fn blazecore_get_outbound_capabilities_json() -> *const c_char {
    static JSON: OnceLock<Option<CString>> = OnceLock::new();
    JSON.get_or_init(|| {
        serde_json::to_string(&snapshot())
            .ok()
            .and_then(|json| CString::new(json).ok())
    })
    .as_ref()
    .map_or(std::ptr::null(), |json| json.as_ptr())
}
