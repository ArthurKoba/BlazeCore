//! Shared FFI service lifecycle for Android and Apple platforms.

use std::borrow::Cow;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use blazecore_application::runtime_preparation as preparation;
use log::info;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::clock::RuntimeClock;
use crate::config::ResolvedConfig;
use crate::config::{Config, MAX_CONFIG_FILE_BYTES, convert_cert_paths, load_config_str};
use crate::dns::DnsRegistry;
use crate::logging::{FILE_LOG_FLUSH_TIMEOUT, FileLogWriter, LogWriter};
use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::tcp_server::start_servers_with_listeners;
use crate::tcp::tcp_server_handler_factory::ServerSecurity;
use crate::thread_util::WorkerCount;
#[cfg(unix)]
use crate::tun::run_tun_from_config_for_workers;

/// Global log file handle for file-based logging.
pub static LOG_FILE: OnceLock<parking_lot::Mutex<Option<Arc<FileLogWriter>>>> = OnceLock::new();
static LOG_FILE_SETUP: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
pub static LOGGER_SETUP: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// Global flag to track if logger has been initialized.
pub static LOGGER_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Global state for the TUN service.
pub static TUN_SERVICE: OnceLock<parking_lot::Mutex<Option<TunServiceHandle>>> = OnceLock::new();

/// Global flag to track initialization.
#[cfg(not(target_os = "android"))]
pub static INITIALIZED: AtomicBool = AtomicBool::new(false);
static SERVICE_LIFECYCLE: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
static NEXT_SESSION: crate::atomic::AtomicU64 = crate::atomic::AtomicU64::new(2);

thread_local! {
    static IN_CALLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn in_callback() -> bool {
    IN_CALLBACK.get()
}

pub(super) fn with_callback<T>(call: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            IN_CALLBACK.set(self.0);
        }
    }
    let _reset = Reset(IN_CALLBACK.replace(true));
    call()
}

/// Handle to a running TUN service.
pub struct TunServiceHandle {
    pub id: std::ffi::c_long,
    pub(super) selection: Arc<super::selection::SessionSelection>,
    network: crate::resources::NetworkRevision,
    /// Tokio runtime running the service.
    pub runtime: tokio::runtime::Runtime,
    /// Channel to signal shutdown.
    pub shutdown_tx: Option<oneshot::Sender<()>>,
    /// Flag indicating if service is running.
    pub running: Arc<AtomicBool>,
    pub task: JoinHandle<std::io::Result<()>>,
    egress: EgressSockets,
    #[cfg(any(
        target_os = "ios",
        all(target_os = "macos", feature = "ffi"),
        all(test, unix, feature = "ffi")
    ))]
    pub packet_flow: Option<(std::ffi::c_long, crate::tun::PacketFlowInput)>,
}

pub(super) enum TunnelSource {
    ConfiguredFd,
    #[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
    AttachedFd(std::os::fd::OwnedFd),
    #[cfg(any(
        target_os = "ios",
        all(target_os = "macos", feature = "ffi"),
        all(test, unix, feature = "ffi")
    ))]
    PacketFlow(crate::tun::PacketFlowDevice),
}

impl TunnelSource {
    #[cfg(unix)]
    async fn run(
        self,
        config: crate::config::ResolvedTunConfig,
        shutdown: oneshot::Receiver<()>,
        resolver: Arc<dyn crate::resolver::Resolver>,
        transport: &ClientTransportFactory<'_>,
    ) -> std::io::Result<()> {
        match self {
            Self::ConfiguredFd => {
                run_tun_from_config_for_workers(config, shutdown, None, resolver, transport).await
            }
            #[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
            Self::AttachedFd(fd) => {
                crate::tun::run_mobile_tun_fd(config, fd, shutdown, resolver, transport).await
            }
            #[cfg(any(
                target_os = "ios",
                all(target_os = "macos", feature = "ffi"),
                all(test, unix, feature = "ffi")
            ))]
            Self::PacketFlow(device) => {
                crate::tun::run_packet_flow_for_workers(
                    config, device, shutdown, resolver, transport,
                )
                .await
            }
        }
    }
}

#[cfg(unix)]
pub(super) struct ServiceStart {
    id: std::ffi::c_long,
    _lifecycle: parking_lot::MutexGuard<'static, ()>,
}

pub(super) fn check_config_size(size: usize) -> io::Result<()> {
    if size as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(config_too_large());
    }
    Ok(())
}

pub(super) fn config_too_large() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "configuration string exceeds 8 MiB",
    )
}

#[cfg(unix)]
impl ServiceStart {
    pub(super) fn id(&self) -> std::ffi::c_long {
        self.id
    }

    pub(super) fn acquire() -> Option<Self> {
        if !is_lifecycle_thread() {
            return None;
        }
        let lifecycle = SERVICE_LIFECYCLE.lock();
        if TUN_SERVICE
            .get()
            .is_some_and(|service| service.lock().is_some())
        {
            log::error!("Stop the previous blazecore service before starting another");
            return None;
        }
        // The lifecycle guard serializes allocation across every start entry.
        let id = NEXT_SESSION.load(Ordering::Relaxed);
        if id >= std::ffi::c_long::MAX as u64 {
            return None;
        }
        NEXT_SESSION.store(id + 1, Ordering::Relaxed);
        let id = id as std::ffi::c_long;
        Some(Self {
            id,
            _lifecycle: lifecycle,
        })
    }

    pub(super) fn start(
        self,
        config: String,
        source: TunnelSource,
        protector: Arc<dyn crate::tun::SocketProtector>,
        #[cfg(any(
            target_os = "ios",
            all(target_os = "macos", feature = "ffi"),
            all(test, unix, feature = "ffi")
        ))]
        packet_flow: Option<crate::tun::PacketFlowInput>,
    ) -> std::io::Result<std::ffi::c_long> {
        check_config_size(config.len())?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(MOBILE_WORKERS.get())
            .enable_all()
            .build()?;
        let egress = EgressSockets::required(protector);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let running = Arc::new(AtomicBool::new(true));
        let selection = super::selection::SessionSelection::new();
        let (network, work) = run_with_selection(
            config.into(),
            shutdown_rx,
            source,
            selection.clone(),
            egress.clone(),
        )?;
        let guard = ServiceRunGuard {
            selection: selection.clone(),
            running: running.clone(),
            egress: egress.clone(),
        };
        let task = runtime.spawn(async move {
            let _guard = guard;
            let result = work.await;
            if let Err(error) = &result {
                log::error!("BlazeCore service failed: {error}");
            }
            result
        });
        *TUN_SERVICE
            .get_or_init(|| parking_lot::Mutex::new(None))
            .lock() = Some(TunServiceHandle {
            id: self.id,
            selection,
            network,
            runtime,
            shutdown_tx: Some(shutdown_tx),
            running,
            task,
            egress,
            #[cfg(any(
                target_os = "ios",
                all(target_os = "macos", feature = "ffi"),
                all(test, unix, feature = "ffi")
            ))]
            packet_flow: packet_flow.map(|input| (self.id, input)),
        });
        Ok(self.id)
    }
}

struct ServiceRunGuard {
    selection: Arc<super::selection::SessionSelection>,
    running: Arc<AtomicBool>,
    #[cfg(unix)]
    egress: EgressSockets,
}

impl Drop for ServiceRunGuard {
    fn drop(&mut self) {
        self.selection.close();
        self.running.store(false, Ordering::SeqCst);
        #[cfg(unix)]
        self.egress.revoke();
    }
}

struct ServerTasks(Vec<JoinHandle<()>>);

impl ServerTasks {
    async fn stop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
        for task in self.0.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for ServerTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Set up log file for file-based logging.
///
/// Returns 0 on success, -1 on error.
pub fn setup_log_file(path_str: &str) -> i32 {
    let _setup = LOG_FILE_SETUP.lock();
    let file_mutex = LOG_FILE.get_or_init(|| parking_lot::Mutex::new(None));
    let writer = match FileLogWriter::new(path_str) {
        Ok(writer) => Arc::new(writer),
        Err(_) => return -1,
    };
    let previous = file_mutex.lock().clone();
    if let Some(previous) = previous {
        // Retain a stalled worker and refuse replacement rather than accumulating
        // uninterruptible threads across repeated set-log-file calls.
        if previous.shutdown_timeout(FILE_LOG_FLUSH_TIMEOUT).is_err() && !previous.is_finished() {
            return -1;
        }
    }
    *file_mutex.lock() = Some(writer);
    info!("Log file set to: {}", path_str);
    0
}

/// Write a log message to the log file if configured.
#[cfg(test)]
pub fn write_to_log_file(level: log::Level, target: &str, message: &str) {
    let writer = LOG_FILE.get().and_then(|slot| slot.lock().clone());
    if let Some(writer) = writer {
        writer.write_log(
            &log::Record::builder().level(level).target(target).build(),
            &format!("{} [{}] {}", level, target, message),
        );
    }
}

/// Flush the log file.
pub fn flush_log_file() {
    let writer = LOG_FILE.get().and_then(|slot| slot.lock().clone());
    if let Some(writer) = writer {
        writer.flush();
    }
}

/// Stop the TUN service and wait for shutdown.
///
/// This is the common shutdown logic used by both iOS and Android.
#[cfg(test)]
pub fn stop_service() -> bool {
    stop_service_if(|_| true)
}

pub(super) fn stop_service_if(should_stop: impl FnOnce(&TunServiceHandle) -> bool) -> bool {
    if !is_lifecycle_thread() {
        return false;
    }
    let _lifecycle = SERVICE_LIFECYCLE.lock();
    info!("Stopping TUN service");

    let handle = if let Some(service) = TUN_SERVICE.get() {
        let mut slot = service.lock();
        if slot.as_ref().is_some_and(|handle| !should_stop(handle)) {
            return false;
        }
        slot.take()
    } else {
        None
    };

    if let Some(mut handle) = handle {
        handle.selection.close();
        #[cfg(unix)]
        handle.egress.revoke();
        if let Some(tx) = handle.shutdown_tx.take() {
            let _ = tx.send(());
        }

        match handle.runtime.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(5), &mut handle.task).await
        }) {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => log::error!("TUN service task failed: {e}"),
            Err(_) => handle.task.abort(),
        }
        handle
            .runtime
            .shutdown_timeout(std::time::Duration::from_secs(5));
        handle.running.store(false, Ordering::SeqCst);
        info!("TUN runtime dropped");
    }

    info!("TUN service stop completed");
    // The process-global logger survives stop/start; reuse its single worker.
    flush_log_file();
    true
}

pub fn is_lifecycle_thread() -> bool {
    if in_callback() || tokio::runtime::Handle::try_current().is_ok() {
        log::error!("Synchronous service lifecycle calls require a thread outside Tokio");
        false
    } else {
        true
    }
}

/// Check if the TUN service is running.
pub fn is_service_running() -> bool {
    if let Some(service) = TUN_SERVICE.get() {
        let guard = service.lock();
        if let Some(ref handle) = *guard {
            return handle.running.load(Ordering::SeqCst);
        }
    }
    false
}

pub(super) fn notify_network_changed(handle: std::ffi::c_long) -> bool {
    if in_callback() {
        return false;
    }
    let Some(service) = TUN_SERVICE.get() else {
        return false;
    };
    let slot = service.lock();
    let Some(active) = slot
        .as_ref()
        .filter(|active| active.id == handle && active.running.load(Ordering::Acquire))
    else {
        return false;
    };
    active.network.embedded_path_changed();
    true
}

/// Start the service from a config YAML string.
///
/// This parses the config YAML and starts both TUN and any Server configs
/// (like mixed HTTP+SOCKS5 servers) that are defined in the config.
/// The config YAML must already have device_fd set in the TUN config.
#[cfg(test)]
pub async fn start_from_config(
    config_yaml: &str,
    shutdown: oneshot::Receiver<()>,
) -> std::io::Result<()> {
    start_from_source(config_yaml, shutdown, TunnelSource::ConfiguredFd).await
}

#[cfg(test)]
async fn start_from_source(
    config_yaml: &str,
    shutdown_rx: oneshot::Receiver<()>,
    source: TunnelSource,
) -> std::io::Result<()> {
    let (_, work) = run_with_selection(
        config_yaml.into(),
        shutdown_rx,
        source,
        super::selection::SessionSelection::new(),
        EgressSockets::Standalone,
    )?;
    work.await
}

const MOBILE_WORKERS: WorkerCount = WorkerCount::new(2);

async fn prepare_config(
    config_yaml: Cow<'_, str>,
    attached_tun: bool,
) -> std::io::Result<crate::config::ValidatedConfigs> {
    info!("Parsing config for TUN server");

    check_config_size(config_yaml.len())?;
    let config_yaml = config_yaml.into_owned();
    let mut configs: Vec<Config> =
        tokio::task::spawn_blocking(move || load_config_str(&config_yaml))
            .await
            .map_err(std::io::Error::other)??;

    let mut remote_refresh = configs
        .iter()
        .any(|config| matches!(config, Config::GlobalSettings(settings) if settings.rule_cache_dir.is_some()));
    if !remote_refresh {
        crate::rule_set::visit_sources(&mut configs, &mut |source| {
            remote_refresh |= source.parsed_url()?.is_some();
            Ok(())
        })?;
    }
    if remote_refresh {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "remote rule refresh requires the process runtime and is not supported by FFI",
        ));
    }

    let (configs, pem_count) = convert_cert_paths(configs).await?;
    if pem_count > 0 {
        info!("Loaded {} PEM files", pem_count);
    }

    let attached_tun = attached_tun
        && cfg!(any(
            target_os = "android",
            target_os = "ios",
            all(target_os = "macos", feature = "ffi"),
            all(test, unix, feature = "ffi")
        ));
    let validated = crate::config::compile_for_runtime(
        configs,
        None,
        attached_tun,
        MOBILE_WORKERS,
        crate::xhttp::browser::Dialer::Native,
    )
    .await?;
    validated.validate_ffi_support()?;
    Ok(validated)
}

fn validate_mobile_tun(configs: &[ResolvedConfig], attached_tun: bool) -> std::io::Result<usize> {
    let mut tuns = configs
        .iter()
        .enumerate()
        .filter_map(|(index, config)| match config {
            ResolvedConfig::TunServer(tun) => Some((index, tun)),
            ResolvedConfig::Server(_) => None,
        });
    let (index, tun) = tuns.next().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "No TUN config found")
    })?;
    if !attached_tun && tun.device_fd.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TUN config missing device_fd - must be injected by caller",
        ));
    }
    if tuns.next().is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Multiple TUN configs found - only one is allowed for mobile",
        ));
    }
    info!(
        "Mobile TUN config: mtu={}, tcp={}, udp={}, icmp={}",
        tun.mtu, tun.tcp_enabled, tun.udp_enabled, tun.icmp_enabled
    );
    Ok(index)
}

fn split_listeners(
    mut configs: Vec<ResolvedConfig>,
    tun_index: usize,
) -> (
    crate::config::ResolvedTunConfig,
    Vec<crate::config::ResolvedServerConfig>,
) {
    // Resource preparation updates listener settings without reordering the entries.
    let ResolvedConfig::TunServer(tun) = configs.remove(tun_index) else {
        unreachable!("validated mobile TUN index");
    };
    let servers = configs
        .into_iter()
        .filter_map(|config| match config {
            ResolvedConfig::Server(server) => Some(server),
            ResolvedConfig::TunServer(_) => None,
        })
        .collect();
    (tun, servers)
}

async fn start_ntp(
    config: Option<crate::config::NtpConfig>,
    shutdown: &mut oneshot::Receiver<()>,
    forbidden: Arc<[ipnetwork::IpNetwork]>,
    transport: &ClientTransportFactory<'_>,
) -> Option<crate::ntp::Running> {
    let prepared = crate::ntp::Prepared::new(config, None);
    tokio::select! {
        biased;
        _ = shutdown => None,
        _running = prepared.start(transport, forbidden) => Some(_running),
    }
}

async fn start_listeners(
    configs: Vec<crate::config::ResolvedServerConfig>,
    dns: &mut crate::dns::DnsRegistry,
    tasks: &mut ServerTasks,
    transport: &ClientTransportFactory<'_>,
    security: &ServerSecurity,
) -> std::io::Result<()> {
    for config in configs {
        let resolver = dns.get_for_server(config.dns.as_ref());
        tasks.0.extend(
            start_servers_with_listeners(
                ResolvedConfig::Server(config),
                resolver,
                &mut crate::tcp::tcp_server::TcpListeners::default(),
                transport,
                security,
            )
            .await?,
        );
    }
    Ok(())
}

struct PreparedRuntime {
    resources: Arc<crate::resources::ResourceScope>,
    config: crate::config::ValidatedConfigs,
    tun_index: usize,
    certificates: crate::certificates::Registry,
    dns: crate::dns::DnsRegistry,
    #[cfg(unix)]
    wireguard: crate::wireguard::Prepared,
    _reporter: crate::resources::ResourceReporter,
}

async fn prepare_runtime(
    config_yaml: Cow<'_, str>,
    attached_tun: bool,
    transport: &ClientTransportFactory<'_>,
) -> std::io::Result<PreparedRuntime> {
    let resources = transport.resources();
    let mut validated = prepare_config(config_yaml, attached_tun).await?;
    let tun_index = validate_mobile_tun(&validated.configs, attached_tun)?;
    crate::dns::check_interception(
        &validated.configs,
        &validated.dns_groups,
        transport.egress(),
    )
    .await?;
    crate::resources::designate_snapshot(resources);
    let preparation::MobilePrepared {
        resources:
            preparation::Prepared {
                wireguard,
                dns,
                certificates,
            },
        reporter,
    } = preparation::prepare_mobile(&mut MobilePreparation(transport), &mut validated).await?;
    #[cfg(not(unix))]
    let _ = wireguard;
    Ok(PreparedRuntime {
        resources: resources.clone(),
        config: validated,
        tun_index,
        certificates,
        dns,
        #[cfg(unix)]
        wireguard,
        _reporter: reporter,
    })
}

struct MobilePreparation<'a, 'transport>(&'a ClientTransportFactory<'transport>);

impl preparation::Resources for MobilePreparation<'_, '_> {
    type Config = crate::config::ValidatedConfigs;
    #[cfg(unix)]
    type WireGuard = crate::wireguard::Prepared;
    #[cfg(not(unix))]
    type WireGuard = ();
    type Certificates = crate::certificates::Registry;
    type Dns = DnsRegistry;
    type Error = std::io::Error;

    async fn prepare_wireguard(
        &mut self,
        config: &mut Self::Config,
    ) -> std::io::Result<Self::WireGuard> {
        #[cfg(unix)]
        {
            crate::wireguard::Prepared::for_workers(config, &[], self.0).await
        }
        #[cfg(not(unix))]
        {
            let _ = config;
            Ok(())
        }
    }

    async fn prepare_certificates(
        &mut self,
        config: &mut Self::Config,
    ) -> std::io::Result<Self::Certificates> {
        crate::certificates::Registry::prepare_with_retiring_at(config, None, &[], self.0).await
    }
}

impl preparation::MobileInitial for MobilePreparation<'_, '_> {
    type Reporter = crate::resources::ResourceReporter;

    fn configure_own_scope(&mut self, config: &Self::Config) -> std::io::Result<()> {
        self.0.resources().configure(config.global_limits)
    }

    fn start_reporter(&mut self) -> Self::Reporter {
        crate::resources::ResourceReporter::start(self.0.resources())
    }

    async fn prepare_mobile_dns(
        &mut self,
        config: &mut Self::Config,
    ) -> std::io::Result<Self::Dns> {
        let endpoints: Vec<_> = crate::config::tun_endpoint_ips(&config.configs).collect();
        let protect_endpoints = config.configs.iter().any(
            |entry| matches!(entry, ResolvedConfig::TunServer(tun) if tun.dns_hijack == Some(true)),
        );
        DnsRegistry::prepare_validated(
            config,
            None,
            crate::dns::TunProtection {
                endpoints: &endpoints,
                protect_endpoints,
            },
            self.0,
        )
        .await
    }
}

struct MobileResources {
    security: ServerSecurity,
    resources: Arc<crate::resources::ResourceScope>,
    certificates: crate::certificates::Registry,
    dns: crate::dns::DnsRegistry,
    #[cfg(unix)]
    wireguard: crate::wireguard::Prepared,
    _reporter: crate::resources::ResourceReporter,
}

struct MobilePrepared {
    runtime: MobileResources,
    ntp: Option<crate::config::NtpConfig>,
    catalog: Option<crate::control::catalog::Catalog>,
    servers: Vec<crate::config::ResolvedServerConfig>,
}

struct MobileRunning {
    ntp: Option<crate::ntp::Running>,
    servers: ServerTasks,
    snapshots: Option<crate::dns::DnsSnapshotTask>,
    #[cfg(unix)]
    wireguard: crate::wireguard::Running,
}

struct MobileEffects<'a> {
    egress: &'a EgressSockets,
    shutdown: Option<&'a mut oneshot::Receiver<()>>,
    selection: &'a super::selection::SessionSelection,
}

impl blazecore_application::runtime::Effects for MobileEffects<'_> {
    type Prepared = MobilePrepared;
    type Running = MobileRunning;
    type Error = std::io::Error;

    async fn perform(
        &mut self,
        step: blazecore_domain::runtime::Step,
        prepared: &mut MobilePrepared,
        running: &mut MobileRunning,
    ) -> std::io::Result<()> {
        use blazecore_domain::runtime::Step;
        let runtime = &mut prepared.runtime;
        let transport = ClientTransportFactory::new(
            &runtime.resources,
            MOBILE_WORKERS,
            runtime.security.clock(),
            self.egress,
        );
        match step {
            Step::Publish => self.selection.publish(prepared.catalog.take())?,
            Step::StartClock => {
                running.ntp = start_ntp(
                    prepared.ntp.take(),
                    self.shutdown
                        .as_mut()
                        .ok_or_else(|| std::io::Error::other("missing startup cancellation"))?,
                    runtime.dns.forbidden_ranges().to_vec().into(),
                    &transport,
                )
                .await;
                if running.ntp.is_none() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "startup cancelled",
                    ));
                }
            }
            Step::StartWireguard => {
                #[cfg(unix)]
                runtime
                    .wireguard
                    .start(&mut runtime.dns, &mut running.wireguard)
                    .await?;
            }
            Step::StartListeners => {
                start_listeners(
                    std::mem::take(&mut prepared.servers),
                    &mut runtime.dns,
                    &mut running.servers,
                    &transport,
                    &runtime.security,
                )
                .await?
            }
            Step::StartCertificates => runtime.certificates.start().await,
            Step::StopClock => {
                if let Some(ntp) = &mut running.ntp {
                    ntp.stop().await;
                }
            }
            Step::StopListeners => running.servers.stop().await,
            Step::StopCertificates => runtime.certificates.shutdown().await,
            Step::StopWireguard => {
                #[cfg(unix)]
                running.wireguard.stop().await;
            }
            Step::DropReporting => running.snapshots = None,
            Step::Checkpoint => runtime.dns.shutdown_checkpoint().await?,
            _ => return Err(std::io::Error::other("unsupported mobile lifecycle stage")),
        }
        Ok(())
    }
}

fn startup_cancelled(failure: &blazecore_domain::runtime::Failure<std::io::Error>) -> bool {
    failure.step == blazecore_domain::runtime::Step::StartClock
        && failure.error.kind() == std::io::ErrorKind::Interrupted
}

#[cfg(test)]
#[test]
fn interrupted_worker_failure_is_not_clock_cancellation() {
    use blazecore_domain::runtime::{Failure, Step};
    for step in [Step::StartWireguard, Step::StartListeners] {
        let failure = Failure {
            step,
            error: std::io::Error::from(std::io::ErrorKind::Interrupted),
            cleanup: Vec::new(),
        };
        assert!(!startup_cancelled(&failure));
    }
    let failure = Failure {
        step: Step::StartClock,
        error: std::io::Error::from(std::io::ErrorKind::Interrupted),
        cleanup: Vec::new(),
    };
    assert!(startup_cancelled(&failure));
}

fn run_with_selection<'a>(
    config_yaml: Cow<'a, str>,
    shutdown_rx: oneshot::Receiver<()>,
    source: TunnelSource,
    selection: Arc<super::selection::SessionSelection>,
    egress: EgressSockets,
) -> io::Result<(
    crate::resources::NetworkRevision,
    futures::future::BoxFuture<'a, io::Result<()>>,
)> {
    let runtime_scope =
        crate::resources::ResourceScope::new(crate::config::GlobalLimits::default())?;
    let network = runtime_scope.network_revision().clone();
    let work = Box::pin(async move {
        run_with_security(
            config_yaml,
            shutdown_rx,
            source,
            selection,
            ServerSecurity::new(Arc::new(RuntimeClock::default())),
            runtime_scope,
            egress,
        )
        .await
    });
    Ok((network, work))
}

async fn run_with_security<'a>(
    config_yaml: impl Into<Cow<'a, str>>,
    mut shutdown_rx: oneshot::Receiver<()>,
    source: TunnelSource,
    selection: Arc<super::selection::SessionSelection>,
    security: ServerSecurity,
    runtime_scope: Arc<crate::resources::ResourceScope>,
    egress: EgressSockets,
) -> std::io::Result<()> {
    use blazecore_application::runtime;
    use blazecore_domain::runtime::Mode;
    let attached_tun = !matches!(&source, TunnelSource::ConfiguredFd);
    let PreparedRuntime {
        resources,
        config,
        tun_index,
        certificates,
        dns,
        #[cfg(unix)]
        wireguard,
        _reporter,
    } = {
        let transport =
            ClientTransportFactory::new(&runtime_scope, MOBILE_WORKERS, security.clock(), &egress);
        prepare_runtime(config_yaml.into(), attached_tun, &transport).await?
    };
    drop(runtime_scope);
    let crate::config::ValidatedConfigs {
        configs,
        ntp,
        catalog,
        ..
    } = config;
    let snapshots = Some(dns.snapshot_task());
    let (tun_config, servers) = split_listeners(configs, tun_index);
    let mut prepared = MobilePrepared {
        runtime: MobileResources {
            security,
            resources,
            certificates,
            dns,
            #[cfg(unix)]
            wireguard,
            _reporter,
        },
        ntp,
        catalog,
        servers,
    };
    let mut running = MobileRunning {
        ntp: None,
        servers: ServerTasks(Vec::new()),
        snapshots,
        #[cfg(unix)]
        wireguard: crate::wireguard::Running::default(),
    };
    {
        let mut effects = MobileEffects {
            egress: &egress,
            shutdown: Some(&mut shutdown_rx),
            selection: &selection,
        };
        runtime::before_workers(Mode::Mobile, &mut effects, &mut prepared, &mut running)
            .await
            .map_err(|failure| failure.error)?;
        let started =
            runtime::start_workers(Mode::Mobile, &mut effects, &mut prepared, &mut running).await;
        if let Err(failure) = started {
            if startup_cancelled(&failure) {
                return Ok(());
            }
            for cleanup in
                runtime::cleanup_failed_start(&mut effects, &mut prepared, &mut running).await
            {
                log::warn!(
                    "Startup cleanup failed at {:?}: {}",
                    cleanup.step,
                    cleanup.error
                );
            }
            return Err(failure.error);
        }
        runtime::after_mobile_workers(&mut effects, &mut prepared, &mut running)
            .await
            .map_err(|failure| failure.error)?;
    }
    #[cfg(unix)]
    let result = {
        let resolver = prepared.runtime.dns.get_for_server(tun_config.dns.as_ref());
        let transport = ClientTransportFactory::new(
            &prepared.runtime.resources,
            MOBILE_WORKERS,
            prepared.runtime.security.clock(),
            &egress,
        );
        source
            .run(tun_config, shutdown_rx, resolver, &transport)
            .await
    };
    #[cfg(not(unix))]
    let result = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "TUN is not supported on this platform",
    ));
    let failures = runtime::shutdown_mobile(
        &mut MobileEffects {
            egress: &egress,
            shutdown: None,
            selection: &selection,
        },
        &mut prepared,
        &mut running,
    )
    .await;
    if let Some(failure) = failures.into_iter().last() {
        return Err(failure.error);
    }
    result
}

#[cfg(all(test, unix))]
#[path = "certificate_tests.rs"]
mod certificate_tests;

#[cfg(all(test, unix, feature = "wireguard"))]
#[path = "wireguard_tests.rs"]
mod wireguard_tests;

#[cfg(all(test, unix))]
#[path = "rule_source_tests.rs"]
mod rule_source_tests;

#[cfg(all(test, unix))]
#[path = "ntp_tests.rs"]
mod ntp_tests;

#[cfg(all(test, unix))]
mod tests {
    #[cfg(unix)]
    #[tokio::test]
    async fn attached_mobile_tun_rejects_conflicting_yaml_device_settings() {
        for field in [
            "device_fd: 42",
            "packet_information: true",
            "segmentation_offload: true",
        ] {
            let config =
                crate::config::load_config_str(&format!("- device_name: Attached\n  {field}\n"))
                    .unwrap();
            let result = crate::config::compile_configs_with_attached_tun(config).await;
            assert!(
                matches!(result, Err(error) if error.kind() == std::io::ErrorKind::InvalidInput)
            );
        }
    }
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixDatagram;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn removed_fallback_configuration_is_rejected_before_resources_open() {
        let (_wire, tun) = UnixDatagram::pair().unwrap();
        let flags = unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFL) };
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut config = serde_json::json!([
            {"device_fd": tun.as_raw_fd()},
            {"address": occupied.local_addr().unwrap().to_string(), "protocol": {"type": "socks"}},
            {"client_group": "removed", "type": "fallback", "client_proxies": ["direct"]}
        ]);
        for check in [
            None,
            Some(serde_json::json!({
                "url": "http://probe.invalid/", "interval_secs": 30
            })),
        ] {
            let expected = if let Some(check) = check {
                config[2]["health_check"] = check;
                "unknown field `health_check`"
            } else {
                "unknown client group type: fallback"
            };
            let (_shutdown, shutdown) = oneshot::channel();
            let error = start_from_config(&config.to_string(), shutdown)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(
                unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFL) },
                flags
            );
        }
    }

    #[tokio::test]
    async fn url_test_configuration_is_rejected_without_a_process_supervisor() {
        let config = r#"
- client_group: automatic
  type: url-test
  url: http://probe.invalid/
  client_chains: [direct]
"#;
        let (_shutdown, shutdown) = oneshot::channel();
        let error = start_from_config(config, shutdown).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("url-test groups"));
    }

    #[test]
    fn lifecycle_requires_a_non_runtime_thread() {
        assert!(is_lifecycle_thread());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            assert!(!is_lifecycle_thread());
            assert!(ServiceStart::acquire().is_none());
            assert!(!stop_service());
        });
        assert!(is_lifecycle_thread());
    }

    #[test]
    fn session_handles_fail_closed_at_exhaustion() {
        const NAME: &str = "ffi::common::tests::session_handles_fail_closed_at_exhaustion";
        const CHILD: &str = "BLAZECORE_FFI_HANDLE_EXHAUSTION";
        if std::env::var_os(CHILD).is_none() {
            blazecore_test_support::isolated::run_isolated(NAME, CHILD, "1");
            return;
        }
        NEXT_SESSION.store(std::ffi::c_long::MAX as u64 - 1, Ordering::Relaxed);
        let start = ServiceStart::acquire().unwrap();
        assert_eq!(start.id(), std::ffi::c_long::MAX - 1);
        drop(start);
        assert!(ServiceStart::acquire().is_none());
        assert!(ServiceStart::acquire().is_none());
    }

    pub(super) fn start_test_service(
        config: String,
        protector: Arc<dyn crate::tun::SocketProtector>,
    ) -> (Arc<AtomicBool>, tokio::task::AbortHandle, EgressSockets) {
        ServiceStart::acquire()
            .unwrap()
            .start(config, TunnelSource::ConfiguredFd, protector, None)
            .unwrap();
        let service = TUN_SERVICE.get().unwrap().lock();
        let handle = service.as_ref().unwrap();
        (
            handle.running.clone(),
            handle.task.abort_handle(),
            handle.egress.clone(),
        )
    }

    pub(super) fn protect_test_socket(egress: &EgressSockets) -> std::io::Result<()> {
        egress
            .udp_bound(false, None, Some("127.0.0.1:0".parse().unwrap()), None)
            .map(drop)
    }

    fn assert_no_socket_protector(egress: &EgressSockets) {
        assert_eq!(
            protect_test_socket(egress).unwrap_err().kind(),
            std::io::ErrorKind::NotConnected,
        );
    }

    #[test]
    fn timed_out_service_cannot_clear_replacement_socket_protector() {
        if std::env::var_os("BLAZECORE_FFI_RESTART_TEST_CHILD").is_none() {
            blazecore_test_support::isolated::run_isolated(
                "ffi::common::tests::timed_out_service_cannot_clear_replacement_socket_protector",
                "BLAZECORE_FFI_RESTART_TEST_CHILD",
                "1",
            );
            return;
        }
        let (_old_peer, old_fd) = UnixDatagram::pair().unwrap();
        let (_new_peer, new_fd) = UnixDatagram::pair().unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = parking_lot::Mutex::new(release_rx);
        let old_protector = Arc::new(crate::tun::FnSocketProtector::new(move |_| {
            entered_tx.send(()).unwrap();
            release_rx
                .lock()
                .recv_timeout(Duration::from_secs(30))
                .unwrap();
            Ok(())
        }));
        let old_config = format!(
            r#"
- device_fd: {}
  rules:
    - masks: "0.0.0.0/0"
      action: allow
      client_chain:
        - address: "127.0.0.1:9"
          transport: quic
          quic_settings:
            verify: false
          protocol:
            type: socks
"#,
            old_fd.as_raw_fd(),
        );
        let (old_running, old_task, old_egress) = start_test_service(old_config, old_protector);
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let started = Instant::now();
        stop_service();
        assert!(started.elapsed() >= Duration::from_secs(9));
        assert!(!old_running.load(Ordering::SeqCst));
        assert!(!is_service_running());
        assert_no_socket_protector(&old_egress);

        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = calls.clone();
        let protector = Arc::new(crate::tun::FnSocketProtector::new(move |_| {
            callback_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        let config = format!("- device_fd: {}\n", new_fd.as_raw_fd());
        let (new_running, _, new_egress) = start_test_service(config, protector);
        protect_test_socket(&new_egress).unwrap();
        release_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !old_task.is_finished() {
            assert!(
                Instant::now() < deadline,
                "old service did not finish after release"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let protection = protect_test_socket(&new_egress);
        let replacement_running = is_service_running();
        stop_service();
        assert!(replacement_running);
        assert!(
            protection.is_ok(),
            "old cleanup removed the replacement protector: {protection:?}"
        );
        assert!(calls.load(Ordering::SeqCst) >= 2);
        assert!(!new_running.load(Ordering::SeqCst));
        assert_no_socket_protector(&new_egress);

        let (failed_running, _, failed_egress) =
            start_test_service("[]".into(), Arc::new(crate::tun::NoOpSocketProtector));
        let handle = TUN_SERVICE.get().unwrap().lock().take().unwrap();
        assert!(handle.runtime.block_on(handle.task).unwrap().is_err());
        assert!(!failed_running.load(Ordering::SeqCst));
        assert_no_socket_protector(&failed_egress);
    }
}
#[cfg(unix)]
#[tokio::test]
async fn attached_mobile_fd_owns_its_duplicate_until_service_stops() {
    use std::os::{fd::AsRawFd, unix::net::UnixStream};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UdpSocket, UnixStream as AsyncStream},
        time::{Duration, timeout},
    };
    let (peer, original) = UnixStream::pair().unwrap();
    assert!(crate::tun::duplicate_mobile_tun_fd(-1).is_err());
    let duplicate = crate::tun::duplicate_mobile_tun_fd(original.as_raw_fd()).unwrap();
    assert_ne!(
        unsafe { libc::fcntl(duplicate.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
        0
    );
    drop(original);
    peer.set_nonblocking(true).unwrap();
    let mut peer = AsyncStream::from_std(peer).unwrap();
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = echo.local_addr().unwrap();
    let source = "192.0.2.4:40001".parse().unwrap();
    let (stop, shutdown) = oneshot::channel();
    let service = tokio::spawn(start_from_source(
        "- device_name: AndroidFd\n  rules: allow-all-direct\n",
        shutdown,
        TunnelSource::AttachedFd(duplicate),
    ));
    let result = timeout(Duration::from_secs(5), async {
        let packet =
            crate::ip_stack::udp_packet::build_udp_packet(b"request", source, target).unwrap();
        peer.write_all(&packet).await.unwrap();
        let mut buffer = [0; 64];
        let (len, sender) = echo.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..len], b"request");
        echo.send_to(b"reply", sender).await.unwrap();
        let expected =
            crate::ip_stack::udp_packet::build_udp_packet(b"reply", target, source).unwrap();
        let mut received = vec![0; expected.len()];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received[..], &expected[..]);
    })
    .await;
    let _ = stop.send(());
    timeout(Duration::from_secs(5), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    result.unwrap();
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
}
