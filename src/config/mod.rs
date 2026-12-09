//! Configuration module for the proxy server.
//!
//! This module provides:
//! - [`types`]: All configuration types (server, client, rules, etc.)
//! - [`pem`]: PEM file handling and certificate loading
//! - [`validate`]: Configuration validation and server config creation
//! - [`singbox`]: Sing-box JSON configuration conversion
//! - [`convert_util`]: Utilities for preprocessing JSON-like configs
//!
//! The main entry points are:
//! - [`load_configs`]: Load config files from disk
//! - [`convert_cert_paths`]: Convert PEM file paths to inline data
//! - [`create_server_configs`]: Validate and create final server configs
//! - [`singbox::convert_singbox_config`]: Convert sing-box configs to blazecore format

mod anti_dpi;
pub(crate) mod client_visit;
mod compiler;
pub(crate) mod composition;
#[cfg(test)]
mod composition_tests;
mod fake_dns;
pub(crate) mod input;
pub(crate) mod linux_wireguard;
pub use linux_wireguard::{
    LinuxWireguardConfig, LinuxWireguardInitialState, LinuxWireguardPacketBridge,
};
pub(crate) mod windows_wireguard;
pub use windows_wireguard::{
    WindowsWireguardConfig, WindowsWireguardForwardRule, WindowsWireguardInterfaceConfig,
    WindowsWireguardPacketBridge, WindowsWireguardPeer, WindowsWireguardRole,
};
mod lower;
mod outbound_selection;
mod pem;
mod plan_ops;
mod profiled_direct;
pub(crate) mod raw_tun;
pub mod resolved;
pub(crate) mod resolved_visit;
pub(crate) mod rule_visit;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
mod types;
mod validate;
#[cfg(any(unix, windows))]
mod wireguard_devices;

pub(crate) use anti_dpi::UDP_REPEAT_HOP_LIMIT_AVAILABLE;
pub use anti_dpi::{AntiDpiProfileConfig, AntiDpiProfileRef};
#[cfg(unix)]
pub(crate) use fake_dns::source_tun_endpoint_ips;
pub(crate) use fake_dns::{protects_tun_endpoints, tun_endpoint_ips, validate_tun_endpoints};
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
pub(crate) use input::MAX_CONFIG_FILE_BYTES;
pub(crate) use input::read_pem_bytes;
pub use outbound_selection::AutoProfileConfig;
pub(crate) use pem::PemExpansionBudget;
pub use pem::convert_cert_paths;
pub(crate) use pem::{is_pem_file_path, pem_candidate_dependencies, pem_reload_dependencies};
pub(crate) use profiled_direct::{
    DIRECT_IP_OPTIONS_AVAILABLE, DIRECT_TCP_OPTIONS_AVAILABLE, MAX_SEGMENT_SIZE_MAX_BYTES,
    MAX_SEGMENT_SIZE_MIN_BYTES, RECEIVE_WINDOW_CLAMP_MAX_BYTES, RECEIVE_WINDOW_CLAMP_MIN_BYTES,
};
pub use resolved::*;
pub use types::*;
#[cfg(all(test, unix))]
pub(crate) use validate::validate_rule_bootstrap;
#[cfg(unix)]
pub(crate) use validate::validate_rule_bootstrap_with_browser;
pub use validate::{ValidatedConfigs, create_server_configs};
pub(crate) use validate::{
    validate_resolved_client_vision_protocol, validate_resolved_server_vision,
};

#[cfg(test)]
fn parse_config_yaml(config_str: &str) -> Result<Vec<Config>, String> {
    parse_config_file(config_str, false, &mut input::YamlBudget::default())
}

fn decode_config_list<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Config>, D::Error> {
    use serde::de::{Error, SeqAccess, Visitor};

    struct ConfigList;

    impl<'de> Visitor<'de> for ConfigList {
        type Value = Vec<Config>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a sequence of BlazeCore configuration entries")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut configs = Vec::new();
            // Preserve decoder locations and reject duplicate map keys in both formats.
            while let Some(value) = seq.next_element::<serde_yaml::Value>()? {
                let config = serde_yaml::from_value(value).map_err(|error| {
                    A::Error::custom(format!("config[{}]: {error}", configs.len()))
                })?;
                configs.push(config);
            }
            Ok(configs)
        }
    }

    deserializer.deserialize_seq(ConfigList)
}

/// Loads configuration files from the provided paths.
///
/// Reads YAML or strict `.json` files and returns the combined list of configs.
/// File-backed PEMs are prepared by [`create_server_configs`] or [`compile_configs`].
pub async fn load_configs(args: &[String]) -> std::io::Result<Vec<Config>> {
    let mut configs = load_config_files(args).await?;
    let files: Vec<_> = args.iter().map(std::path::PathBuf::from).collect();
    crate::rule_set::validate_remote_paths(&mut configs, &files)?;
    Ok(configs)
}

pub(crate) async fn load_config_files(args: &[String]) -> std::io::Result<Vec<Config>> {
    load_config_files_with_budget(args, input::YamlBudget::default()).await
}

async fn load_config_files_with_budget(
    args: &[String],
    mut yaml_budget: input::YamlBudget,
) -> std::io::Result<Vec<Config>> {
    let mut all_configs = vec![];
    let mut remaining = input::MAX_CONFIG_BATCH_BYTES;
    for config_filename in args {
        let config_bytes = match input::read_config(config_filename, remaining).await {
            Ok(b) => b,
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Could not read config file {config_filename}: {e}"),
                ));
            }
        };
        remaining -= config_bytes.len() as u64;

        let config_str = match String::from_utf8(config_bytes) {
            Ok(s) => s,
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Could not parse config file {config_filename} as UTF8: {e}"),
                ));
            }
        };

        let is_json = std::path::Path::new(config_filename)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("json"));
        let (parsed, updated_budget) = tokio::task::spawn_blocking(move || {
            let parsed = parse_config_file(&config_str, is_json, &mut yaml_budget);
            (parsed, yaml_budget)
        })
        .await
        .map_err(std::io::Error::other)?;
        yaml_budget = updated_budget;
        let mut configs = match parsed {
            Ok(c) => c,
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Could not parse config file {config_filename}: {e}"),
                ));
            }
        };
        crate::rule_set::anchor(&mut configs, std::path::Path::new(config_filename))?;
        all_configs.append(&mut configs)
    }

    Ok(all_configs)
}

fn parse_config_file(
    input: &str,
    is_json: bool,
    yaml_budget: &mut input::YamlBudget,
) -> Result<Vec<Config>, String> {
    if !is_json {
        input::check_yaml(input, yaml_budget)?;
        return decode_config_list(serde_yaml::Deserializer::from_str(input))
            .map_err(|error| error.to_string());
    }
    let mut json = serde_json::Deserializer::from_str(input);
    let configs = decode_config_list(&mut json).map_err(|error| error.to_string())?;
    json.end().map_err(|error| error.to_string())?;
    Ok(configs)
}

/// Prepares file-backed PEMs asynchronously and validates configs on a blocking worker.
pub async fn compile_configs(configs: Vec<Config>) -> std::io::Result<ValidatedConfigs> {
    compile_configs_with_memory(configs, None).await
}

pub(crate) async fn compile_configs_with_memory(
    mut configs: Vec<Config>,
    memory: Option<crate::rule_set::MemorySources>,
) -> std::io::Result<ValidatedConfigs> {
    let pem_dependencies = pem_reload_dependencies(&mut configs)?;
    let (configs, _) = convert_cert_paths(configs).await?;
    let validated = compile_for_runtime(
        configs,
        memory,
        false,
        crate::thread_util::WorkerCount::STANDALONE,
        crate::xhttp::browser::Dialer::Native,
    )
    .await?;
    Ok(with_pem_reload_dependencies(validated, pem_dependencies))
}

fn compile_with_pem_paths(mut configs: Vec<Config>) -> std::io::Result<ValidatedConfigs> {
    let pem_dependencies = pem_reload_dependencies(&mut configs)?;
    let configs = pem::convert_cert_paths_blocking(configs)?;
    let validated = validate::create_server_configs_with_memory(
        configs,
        None,
        false,
        crate::thread_util::WorkerCount::STANDALONE,
        &crate::xhttp::browser::Dialer::Native,
    )?;
    Ok(with_pem_reload_dependencies(validated, pem_dependencies))
}

fn with_pem_reload_dependencies(
    mut validated: ValidatedConfigs,
    pem_dependencies: Vec<std::path::PathBuf>,
) -> ValidatedConfigs {
    if !pem_dependencies.is_empty() {
        validated.reload_files.extend(pem_dependencies);
        validated.reload_files.sort_unstable();
        validated.reload_files.dedup();
    }
    validated
}

// Runtime callers prepare PEMs before rule bootstrapping or FFI validation.
pub(crate) async fn compile_for_runtime(
    configs: Vec<Config>,
    memory: Option<crate::rule_set::MemorySources>,
    attached_tun: bool,
    workers: crate::thread_util::WorkerCount,
    browser: crate::xhttp::browser::Dialer,
) -> std::io::Result<ValidatedConfigs> {
    blocking_compile(move || {
        validate::create_server_configs_with_memory(
            configs,
            memory,
            attached_tun,
            workers,
            &browser,
        )
    })
    .await
}

#[cfg(all(test, unix, feature = "ffi"))]
pub(crate) async fn compile_configs_with_attached_tun(
    configs: Vec<Config>,
) -> std::io::Result<ValidatedConfigs> {
    compile_for_runtime(
        configs,
        None,
        true,
        crate::thread_util::WorkerCount::STANDALONE,
        crate::xhttp::browser::Dialer::Native,
    )
    .await
}

pub(crate) async fn blocking_compile<T: Send + 'static>(
    compile: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    static COMPILER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let permit = COMPILER.acquire().await.map_err(std::io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        // A canceled caller cannot release the permit while its build is still running.
        let _permit = permit;
        compile()
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Load config from a string (used by FFI targets).
#[cfg(any(test, target_os = "android", target_os = "ios", feature = "ffi"))]
#[cfg_attr(
    all(feature = "ffi", not(any(target_os = "android", target_os = "ios"))),
    allow(dead_code)
)]
pub fn load_config_str(config_str: &str) -> std::io::Result<Vec<Config>> {
    if config_str.len() as u64 > input::MAX_CONFIG_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "configuration string exceeds 8 MiB",
        ));
    }
    parse_config_file(config_str, false, &mut input::YamlBudget::default()).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Could not parse config string as config YAML: {e}"),
        )
    })
}
