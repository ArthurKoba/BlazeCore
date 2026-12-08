#[cfg(unix)]
#[path = "wake_unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "wake_windows.rs"]
mod platform;

pub(crate) use platform::Wake;
pub(crate) use platform::WakeReceiver;
