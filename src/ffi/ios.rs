//! Apple Network Extension FFI bindings for BlazeCore.
//!
//! This module provides C-compatible functions that can be called from Swift
//! via a Network Extension (PacketTunnelProvider).
//!
//! Connect the public packet-flow APIs using the packet-flow C ABI.
//! The descriptor-based start function is available for embedders
//! that already have a packet descriptor.

use std::ffi::{CStr, c_char, c_int, c_long};
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use log::{error, info};
use parking_lot::Mutex;

use crate::config::MAX_CONFIG_FILE_BYTES;
use crate::logging::{DynamicFileLogWriter, LogWriter};

use super::common::{
    self, INITIALIZED, LOG_FILE, LOGGER_INITIALIZED, ServiceStart, TUN_SERVICE, TunnelSource,
    setup_log_file,
};

pub(super) mod packet_flow;
#[cfg(any(target_os = "ios", all(target_os = "macos", feature = "ffi")))]
pub use packet_flow::*;

/// Socket protector callback type.
/// Called from Rust to protect sockets from VPN routing.
/// The callback receives a file descriptor and should return true if protected successfully.
pub type ProtectSocketCallback = Option<extern "C" fn(fd: c_int) -> bool>;

struct AppleSocketProtector(extern "C" fn(fd: c_int) -> bool);

impl crate::tun::SocketProtector for AppleSocketProtector {
    fn protect(&self, fd: std::os::unix::io::RawFd) -> std::io::Result<()> {
        if common::with_callback(|| (self.0)(fd as c_int)) {
            Ok(())
        } else {
            Err(std::io::Error::other("Socket protection failed"))
        }
    }
}

/// Initialize the blazecore library.
///
/// # Arguments
/// * `log_level` - Log level string: "error", "warn", "info", "debug", "trace"
///
/// # Returns
/// * 0 on success
/// * -1 on error
///
/// # Safety
/// `log_level` must be a valid null-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_init(log_level: *const c_char) -> c_int {
    let _setup = common::LOGGER_SETUP.lock();
    if INITIALIZED.load(Ordering::SeqCst) {
        return 0;
    }

    let level_str = if log_level.is_null() {
        "info"
    } else {
        unsafe { CStr::from_ptr(log_level) }
            .to_str()
            .unwrap_or("info")
    };

    let filter = crate::logging::parse_log_level(level_str).unwrap_or(log::LevelFilter::Info);

    if !LOGGER_INITIALIZED.load(Ordering::SeqCst) {
        LOG_FILE.get_or_init(|| parking_lot::Mutex::new(None));

        // File-only logging inside the extension.
        let writers: Vec<Box<dyn LogWriter>> = vec![Box::new(DynamicFileLogWriter::new(&LOG_FILE))];
        let directives = vec![crate::logging::Directive {
            name: None,
            level: filter,
        }];
        if crate::logging::init_multi_logger(writers, directives).is_err() {
            return -1;
        }
        LOGGER_INITIALIZED.store(true, Ordering::SeqCst);
    }

    TUN_SERVICE.get_or_init(|| Mutex::new(None));
    INITIALIZED.store(true, Ordering::SeqCst);

    info!("BlazeCore initialized with log level: {}", level_str);
    0
}

/// Start the blazecore VPN service.
///
/// # Arguments
/// * `config_yaml` - YAML configuration string (must include device_fd in TUN config)
/// * `protect_callback` - Required callback to protect sockets from VPN routing. NULL returns -1.
///
/// # Returns
/// * Handle (> 0) on success
/// * -1 on error
///
/// # Safety
/// `config_yaml` must be a valid null-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_start(
    config_yaml: *const c_char,
    protect_callback: ProtectSocketCallback,
) -> c_long {
    let Some(protect_callback) = protect_callback else {
        return -1;
    };
    unsafe {
        start_apple(
            config_yaml,
            AppleSocketProtector(protect_callback),
            TunnelSource::ConfiguredFd,
            None,
        )
    }
}

unsafe fn start_apple(
    config_yaml: *const c_char,
    protector: AppleSocketProtector,
    source: TunnelSource,
    packet_flow: Option<crate::tun::PacketFlowInput>,
) -> c_long {
    if packet_flow::in_callback() {
        return -1;
    }
    let Some(start) = ServiceStart::acquire() else {
        return -1;
    };
    // SAFETY: Both Apple start entry points require a valid NUL-terminated string.
    let config_str = match unsafe { copy_config_yaml(config_yaml) } {
        Ok(config) => config,
        Err(error) => {
            error!("blazecore_start: {error}");
            return -1;
        }
    };

    info!(
        "blazecore_start: config length = {} bytes",
        config_str.len()
    );

    let id = start.id();
    if let Err(error) = start.start(config_str, source, Arc::new(protector), packet_flow) {
        error!("blazecore_start: failed to create runtime: {error}");
        return -1;
    }

    id
}

/// # Safety
/// A non-null pointer must point to a valid NUL-terminated C string.
unsafe fn copy_config_yaml(config: *const c_char) -> io::Result<String> {
    if config.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "config_yaml is null",
        ));
    }

    let length = (0..=MAX_CONFIG_FILE_BYTES as usize)
        .find(|&offset| {
            // SAFETY: The caller guarantees readable bytes through the first NUL.
            // Earlier iterations found no NUL, so this byte is within the string.
            unsafe { config.add(offset).read() == 0 }
        })
        .ok_or_else(common::config_too_large)?;
    // SAFETY: The preceding scan read these initialized bytes in the same
    // allocation, which the caller keeps valid for the duration of this call.
    let bytes = unsafe { std::slice::from_raw_parts(config.cast::<u8>(), length) };
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid UTF-8 in config_yaml: {error}"),
            )
        })
}

/// Stop the blazecore VPN service.
///
/// # Arguments
/// Pass the handle returned by start. Packet-flow sessions require their own handle.
#[unsafe(no_mangle)]
pub extern "C" fn blazecore_stop(handle: c_long) {
    if !packet_flow::in_callback() {
        common::stop_service_if(|active| active.id == handle);
    }
}

/// Report an underlying network change for the matching VPN session.
#[unsafe(no_mangle)]
pub extern "C" fn blazecore_notify_network_changed(handle: c_long) -> bool {
    common::notify_network_changed(handle)
}

/// Check if the blazecore service is running.
///
/// # Returns
/// * true if running
/// * false if not running
#[unsafe(no_mangle)]
pub extern "C" fn blazecore_is_running() -> bool {
    common::is_service_running()
}

/// Get the blazecore library version.
///
/// # Returns
/// A static string containing the version. Do not free this pointer.
#[unsafe(no_mangle)]
pub extern "C" fn blazecore_get_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

/// Set the log file path for file-based logging.
///
/// # Arguments
/// * `path` - Absolute path to a regular log file. Symlinks are followed.
///
/// # Returns
/// * 0 on success
/// * -1 on error
///
/// # Safety
/// `path` must be a valid null-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_set_log_file(path: *const c_char) -> c_int {
    if path.is_null() {
        return -1;
    }

    let path_str = match unsafe { CStr::from_ptr(path) }.to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };

    setup_log_file(path_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::SocketProtector;

    #[test]
    fn configuration_scan_checks_the_terminator_at_the_byte_limit() {
        let limit = MAX_CONFIG_FILE_BYTES as usize;
        let mut yaml = vec![b'x'; limit + 2];
        yaml[limit] = 0;
        yaml[limit + 1] = 0;
        // SAFETY: The byte buffer contains a NUL and lives through both calls.
        let config = unsafe { copy_config_yaml(yaml.as_ptr().cast()) }.unwrap();
        assert_eq!(config.len(), limit);
        drop(config);
        yaml[limit] = b'x';
        let error = unsafe { copy_config_yaml(yaml.as_ptr().cast()) }.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("exceeds 8 MiB"));
    }

    // Logger installation is process-global, so these cases need isolated children.
    fn run_in_subprocess(test_name: &str, marker: &str) -> bool {
        if std::env::var_os(marker).is_some() {
            return false;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env(marker, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "subprocess {test_name} failed:\n{stdout}\n{stderr}"
        );
        assert!(
            stdout
                .lines()
                .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed;")),
            "subprocess did not execute exactly one test: {test_name}\n{stdout}\n{stderr}"
        );
        true
    }

    #[test]
    #[should_panic(expected = "subprocess did not execute exactly one test")]
    fn subprocess_rejects_missing_test() {
        run_in_subprocess(
            "ffi::ios::tests::__missing_subprocess_case__",
            "BLAZECORE_FILE_LOG_MISSING_CHILD",
        );
    }

    #[test]
    fn file_logging_stop_flushes_buffered_records_without_closing_sink() {
        if run_in_subprocess(
            "ffi::ios::tests::file_logging_stop_flushes_buffered_records_without_closing_sink",
            "BLAZECORE_FILE_LOG_BUFFERED_CHILD",
        ) {
            return;
        }
        struct BufferedOutput {
            pending: Vec<u8>,
            visible: Arc<Mutex<Vec<u8>>>,
        }
        impl std::io::Write for BufferedOutput {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.pending.extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                self.visible.lock().append(&mut self.pending);
                Ok(())
            }
        }

        assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, 0);
        let visible = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::new(
            crate::logging::FileLogWriter::with_test_writer(BufferedOutput {
                pending: Vec::new(),
                visible: visible.clone(),
            })
            .unwrap(),
        );
        *LOG_FILE.get().unwrap().lock() = Some(writer.clone());
        info!("buffered before stop");
        assert!(visible.lock().is_empty());

        blazecore_stop(0);

        let contents = String::from_utf8(visible.lock().clone()).unwrap();
        assert!(
            contents.contains("buffered before stop"),
            "stop must flush pending file records"
        );
        assert!(contents.contains("TUN service stop completed"));
        assert!(!writer.is_finished());
        assert!(Arc::ptr_eq(
            &writer,
            LOG_FILE.get().unwrap().lock().as_ref().unwrap()
        ));
        let stats = writer.stats();
        assert_eq!(stats.written_records, stats.accepted_records);
        assert_eq!(stats.pending_records, 0);

        LOG_FILE.get().unwrap().lock().take();
        writer
            .shutdown_timeout(crate::logging::FILE_LOG_FLUSH_TIMEOUT)
            .unwrap();
    }

    #[test]
    fn file_logging_stalled_replacement_retains_one_worker() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        if run_in_subprocess(
            "ffi::ios::tests::file_logging_stalled_replacement_retains_one_worker",
            "BLAZECORE_FILE_LOG_STALL_CHILD",
        ) {
            return;
        }
        struct Gate {
            entered: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
        }
        impl std::io::Write for Gate {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.entered.send(()).unwrap();
                self.release.recv().unwrap();
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("replacement.log");
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, 0);
        let writer = Arc::new(
            crate::logging::FileLogWriter::with_test_writer(Gate {
                entered: entered_tx,
                release: release_rx,
            })
            .unwrap(),
        );
        *LOG_FILE.get().unwrap().lock() = Some(writer.clone());
        info!("blocked write");
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        for _ in 0..2 {
            let started = Instant::now();
            assert_eq!(setup_log_file(path.to_str().unwrap()), -1);
            assert!(started.elapsed() < Duration::from_secs(3));
            assert!(Arc::ptr_eq(
                &writer,
                LOG_FILE.get().unwrap().lock().as_ref().unwrap()
            ));
        }
        info!("dropped after failed replacement");
        assert_eq!(writer.stats().dropped_records, 1);
        release_tx.send(()).unwrap();
        writer.shutdown_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(setup_log_file(path.to_str().unwrap()), 0);
        let current = LOG_FILE.get().unwrap().lock().take().unwrap();
        assert_ne!(current.stats().sink_id, writer.stats().sink_id);
        current.shutdown_timeout(Duration::from_secs(2)).unwrap();
    }

    fn assert_logged(path: &std::path::Path, message: &str) {
        assert!(std::fs::read_to_string(path).unwrap().contains(message));
    }

    #[test]
    fn file_logging_repeated_init_replacement_and_stop() {
        if run_in_subprocess(
            "ffi::ios::tests::file_logging_repeated_init_replacement_and_stop",
            "BLAZECORE_FILE_LOG_TEST_CHILD",
        ) {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first.log");
        let second = directory.path().join("second.log");
        assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, 0);
        assert_eq!(setup_log_file(first.to_str().unwrap()), 0);
        let writer = LOG_FILE.get().unwrap().lock().clone().unwrap();
        info!("before stop");
        blazecore_stop(0);
        assert_logged(&first, "before stop");
        assert!(!writer.is_finished());
        assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, 0);
        assert!(Arc::ptr_eq(
            &writer,
            LOG_FILE.get().unwrap().lock().as_ref().unwrap()
        ));
        info!("after repeated init");
        assert_eq!(setup_log_file(directory.path().to_str().unwrap()), -1);
        assert!(Arc::ptr_eq(
            &writer,
            LOG_FILE.get().unwrap().lock().as_ref().unwrap()
        ));
        assert_eq!(setup_log_file(second.to_str().unwrap()), 0);
        assert!(writer.is_finished());
        assert_logged(&first, "after repeated init");
        common::write_to_log_file(log::Level::Info, "test", "new\n\u{1b}[31m record");
        blazecore_stop(0);
        assert_logged(&second, "new\\n\\u{1b}[31m record");
        let writer = LOG_FILE.get().unwrap().lock().take().unwrap();
        writer
            .shutdown_timeout(crate::logging::FILE_LOG_FLUSH_TIMEOUT)
            .unwrap();
    }

    #[test]
    fn file_logging_init_failure_does_not_mark_initialized() {
        if run_in_subprocess(
            "ffi::ios::tests::file_logging_init_failure_does_not_mark_initialized",
            "BLAZECORE_FILE_LOG_FAILURE_CHILD",
        ) {
            return;
        }
        let _capture = crate::logging::test_capture::Capture::new();
        assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, -1);
        assert_eq!(unsafe { blazecore_init(std::ptr::null()) }, -1);
        assert!(!INITIALIZED.load(Ordering::SeqCst));
        assert!(!LOGGER_INITIALIZED.load(Ordering::SeqCst));
    }

    #[test]
    fn protectors_keep_their_own_callback_across_replacement() {
        extern "C" fn old(fd: c_int) -> bool {
            fd == 1
        }
        extern "C" fn new(fd: c_int) -> bool {
            fd == 2
        }
        let old = Arc::new(AppleSocketProtector(old));
        let new = AppleSocketProtector(new);
        old.protect(1).unwrap();
        assert!(old.protect(2).is_err());
        drop(old);
        new.protect(2).unwrap();
        assert!(new.protect(1).is_err());
    }
}
