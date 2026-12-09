//! Android JNI bindings for blazecore TUN service.
//!
//! This module provides JNI-compatible functions for Android integration.
//!
//! # JNI Function Naming
//!
//! JNI function names follow the pattern:
//! `Java_<package>_<class>_<method>`
//!
//! For example, if your Kotlin class is:
//! ```kotlin
//! package com.blazecore
//!
//! class BlazeCoreNative {
//!     external fun init(logLevel: String): Int
//! }
//! ```
//!
//! The JNI function would be:
//! `Java_com_blazecore_BlazeCoreNative_init`

use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use jni::objects::{Global, JClass, JObject, JString, JValue};
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong};
use jni::{EnvUnowned, Outcome};
use log::{Record, error, info};

use crate::logging::{DynamicFileLogWriter, LogWriter};
use crate::tun::FnSocketProtector;

use super::common::{self, LOG_FILE, LOGGER_INITIALIZED, ServiceStart, setup_log_file};

#[cfg(target_pointer_width = "64")]
fn java_handle(handle: std::ffi::c_long) -> jlong {
    handle
}

#[cfg(target_pointer_width = "32")]
fn java_handle(handle: std::ffi::c_long) -> jlong {
    jlong::from(handle)
}

/// Writes to Android logcat. Uses the `record` arg for level mapping;
/// logcat has its own formatting so the pre-formatted string is ignored.
struct LogcatWriter;

impl LogWriter for LogcatWriter {
    fn write_log(&self, record: &Record, _formatted: &str) {
        #[cfg(target_os = "android")]
        {
            use std::ffi::CString;
            let tag = CString::new("blazecore").unwrap_or_default();
            let msg = CString::new(format!("{}", record.args())).unwrap_or_default();
            let priority = match record.level() {
                log::Level::Error => 6, // ANDROID_LOG_ERROR
                log::Level::Warn => 5,  // ANDROID_LOG_WARN
                log::Level::Info => 4,  // ANDROID_LOG_INFO
                log::Level::Debug => 3, // ANDROID_LOG_DEBUG
                log::Level::Trace => 2, // ANDROID_LOG_VERBOSE
            };
            unsafe {
                ndk_sys::__android_log_write(priority, tag.as_ptr(), msg.as_ptr());
            }
        }
        #[cfg(not(target_os = "android"))]
        let _ = record;
    }

    fn flush(&self) {}
}

/// Initialize the blazecore library.
///
/// # Arguments
/// * `unowned` - JNI environment
/// * `_class` - Java class (unused)
/// * `log_level` - Log level string ("error", "warn", "info", "debug", "trace")
///
/// # Returns
/// * 0 on success
/// * -1 on error
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blazecore_BlazeCoreNative_init<'local>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    log_level: JString<'local>,
) -> jint {
    let level_str: String = match unowned
        .with_env(|env| log_level.try_to_string(env))
        .into_outcome()
    {
        Outcome::Ok(s) => s,
        Outcome::Err(e) => {
            let _ = writeln!(io::stderr().lock(), "Failed to get log level string: {e}");
            return -1;
        }
        Outcome::Panic(_) => return -1,
    };

    let level = crate::logging::parse_log_level(&level_str).unwrap_or(log::LevelFilter::Info);

    // Initialize logger (only once)
    let _setup = common::LOGGER_SETUP.lock();
    if !LOGGER_INITIALIZED.load(Ordering::SeqCst) {
        LOG_FILE.get_or_init(|| parking_lot::Mutex::new(None));

        let writers: Vec<Box<dyn LogWriter>> = vec![
            Box::new(LogcatWriter),
            Box::new(DynamicFileLogWriter::new(&LOG_FILE)),
        ];
        let directives = vec![crate::logging::Directive { name: None, level }];
        if crate::logging::init_multi_logger(writers, directives).is_err() {
            return -1;
        }
        LOGGER_INITIALIZED.store(true, Ordering::SeqCst);
    }

    info!("blazecore initialized with log level: {}", level_str);
    0
}

/// Get the blazecore library version.
///
/// # Returns
/// * Version string from Cargo.toml (e.g., "0.1.0")
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blazecore_BlazeCoreNative_getVersion<'local>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> JString<'local> {
    let version = env!("CARGO_PKG_VERSION");
    match unowned
        .with_env(|env| env.new_string(version))
        .into_outcome()
    {
        Outcome::Ok(s) => s,
        // Can fail under JVM OOM; return null to avoid panicking across FFI.
        _ => JString::null(),
    }
}

/// Set the log file path for file-based logging.
///
/// # Arguments
/// * `unowned` - JNI environment
/// * `_class` - Java class (unused)
/// * `log_path` - Absolute path to the log file
///
/// # Returns
/// * 0 on success
/// * -1 on error
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blazecore_BlazeCoreNative_setLogFile<'local>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    log_path: JString<'local>,
) -> jint {
    let path_str: String = match unowned
        .with_env(|env| log_path.try_to_string(env))
        .into_outcome()
    {
        Outcome::Ok(s) => s,
        Outcome::Err(e) => {
            error!("Failed to get log path string: {}", e);
            return -1;
        }
        Outcome::Panic(_) => return -1,
    };

    setup_log_file(&path_str)
}

/// Start the blazecore service.
///
/// # Arguments
/// * `unowned` - JNI environment
/// * `_class` - Java class (unused)
/// * `config_yaml` - YAML configuration string (includes TUN config with device_fd and optional Server configs like mixed)
/// * `protect_callback` - Java object with protect(int fd) method
///
/// # Returns
/// * Handle (> 0) on success
/// * -1 on error
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blazecore_BlazeCoreNative_start<'local>(
    unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    config_yaml: JString<'local>,
    protect_callback: JObject<'local>,
) -> jlong {
    start_android(unowned, config_yaml, protect_callback, None)
}

/// Start with a descriptor borrowed from the Android VPN service.
/// BlazeCore duplicates it before this call returns.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blazecore_BlazeCoreNative_startWithFd<'local>(
    unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    config_yaml: JString<'local>,
    fd: jint,
    protect_callback: JObject<'local>,
) -> jlong {
    start_android(unowned, config_yaml, protect_callback, Some(fd))
}

fn start_android<'local>(
    mut unowned: EnvUnowned<'local>,
    config_yaml: JString<'local>,
    protect_callback: JObject<'local>,
    fd: Option<jint>,
) -> jlong {
    let Some(start) = ServiceStart::acquire() else {
        return -1;
    };
    info!("Starting blazecore service");

    let result = unowned
        .with_env(|env| -> Result<_, Box<dyn std::error::Error>> {
            let length = env
                .call_method(
                    &config_yaml,
                    jni::jni_str!("length"),
                    jni::jni_sig!("()I"),
                    &[],
                )?
                .i()?;
            // String.length() counts UTF-16 code units. A UTF-8 String
            // takes at least that many bytes.
            common::check_config_size(length as usize)?;
            let config_str = config_yaml.try_to_string(env)?;
            common::check_config_size(config_str.len())?;
            let callback_ref = env.new_global_ref(protect_callback)?;
            let jvm = env.get_java_vm()?;
            Ok((config_str, callback_ref, jvm))
        })
        .into_outcome();

    let (config_str, callback_ref, jvm) = match result {
        Outcome::Ok(v) => v,
        Outcome::Err(e) => {
            error!("Failed to extract JNI values for start: {}", e);
            return -1;
        }
        Outcome::Panic(_) => return -1,
    };
    let source = match fd {
        Some(fd) => match crate::tun::duplicate_mobile_tun_fd(fd) {
            Ok(fd) => common::TunnelSource::AttachedFd(fd),
            Err(error) => {
                error!("Invalid Android TUN descriptor: {error}");
                return -1;
            }
        },
        None => common::TunnelSource::ConfiguredFd,
    };
    let jvm: Arc<jni::JavaVM> = Arc::new(jvm);

    // Socket protector calls VpnService.protect() to exempt sockets from VPN routing
    let callback_ref: Arc<Global<JObject<'static>>> = Arc::new(callback_ref);
    let jvm_clone = jvm.clone();
    let callback_clone = callback_ref.clone();

    let protector = FnSocketProtector::new(move |fd: i32| {
        let protect_ok = common::with_callback(|| {
            jvm_clone
                .attach_current_thread(|env: &mut jni::Env| -> jni::errors::Result<bool> {
                    let v = env.call_method(
                        &*callback_clone,
                        jni::jni_str!("protect"),
                        jni::jni_sig!("(I)Z"),
                        &[JValue::Int(fd)],
                    )?;
                    Ok(v.z().unwrap_or(false))
                })
                .map_err(|e| std::io::Error::other(e.to_string()))
        })?;

        if protect_ok {
            Ok(())
        } else {
            Err(std::io::Error::other("VpnService.protect() returned false"))
        }
    });

    let id = start.id();
    if let Err(error) = start.start(
        config_str,
        source,
        Arc::new(protector),
        #[cfg(all(test, feature = "ffi"))]
        None,
    ) {
        error!("Failed to create tokio runtime: {error}");
        return -1;
    }

    info!("TUN service started successfully");
    java_handle(id)
}

/// Stop the TUN service.
///
/// # Arguments
/// * `_env` - JNI environment (unused)
/// * `_class` - Java class (unused)
/// * `handle` - Handle returned by the matching start
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blazecore_BlazeCoreNative_stop(
    _env: EnvUnowned,
    _class: JClass,
    handle: jlong,
) {
    common::stop_service_if(|active| java_handle(active.id) == handle);
}

/// Report a change to the default underlying network for this VPN session.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blazecore_BlazeCoreNative_notifyNetworkChanged(
    _env: EnvUnowned,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    if handle > 0
        && handle <= java_handle(std::ffi::c_long::MAX)
        && common::notify_network_changed(handle as std::ffi::c_long)
    {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// Return the capabilities of this native library without starting a session.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blazecore_BlazeCoreNative_getCapabilities(
    _env: EnvUnowned,
    _class: JClass,
) -> jlong {
    super::selection::blazecore_get_capabilities() as jlong
}

/// Select a member for future connections in the matching session.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blazecore_BlazeCoreNative_selectOutbound<'local>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    group: JString<'local>,
    member: JString<'local>,
) -> jint {
    let names = unowned
        .with_env(|env| -> jni::errors::Result<Option<(String, String)>> {
            let group = selector_name(env, &group)?;
            let member = selector_name(env, &member)?;
            Ok(group.zip(member))
        })
        .into_outcome();
    let Outcome::Ok(Some((group, member))) = names else {
        return super::selection::SelectorStatus::InvalidArgument as jint;
    };
    if handle <= 0 || handle > java_handle(std::ffi::c_long::MAX) {
        return super::selection::SelectorStatus::NotRunning as jint;
    }
    super::selection::select_outbound(handle as std::ffi::c_long, &group, &member) as jint
}

fn selector_name(
    env: &mut jni::Env<'_>,
    value: &JString<'_>,
) -> jni::errors::Result<Option<String>> {
    if value.is_null() {
        return Ok(None);
    }
    let length = env
        .call_method(value, jni::jni_str!("length"), jni::jni_sig!("()I"), &[])?
        .i()?;
    if !(1..=127).contains(&length) {
        return Ok(None);
    }
    let mut utf16 = Vec::with_capacity(length as usize);
    for index in 0..length {
        utf16.push(
            env.call_method(
                value,
                jni::jni_str!("charAt"),
                jni::jni_sig!("(I)C"),
                &[JValue::Int(index)],
            )?
            .c()?,
        );
    }
    Ok(String::from_utf16(&utf16)
        .ok()
        .filter(|name| super::selection::valid_name(name)))
}

/// Check if the TUN service is running.
///
/// # Returns
/// * JNI_TRUE if running
/// * JNI_FALSE if not running
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blazecore_BlazeCoreNative_isRunning(
    _env: EnvUnowned,
    _class: JClass,
) -> jboolean {
    if common::is_service_running() {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}
