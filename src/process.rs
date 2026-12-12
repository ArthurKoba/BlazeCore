use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use blazecore_application::runtime_preparation as preparation;
use notify::RecommendedWatcher;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::address::NetLocation;
use crate::config::ResolvedConfig;
use crate::config::{self, BindLocation, Config, ValidatedConfigs};
use crate::dns::{self, DnsRegistry};
use crate::option_util::OneOrSome;
use crate::resources;
use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::tcp_server::TcpListeners;
use crate::thread_util::WorkerCount;
use crate::xhttp::browser::Dialer;

pub(crate) mod reload_requests;
mod supervisor;

#[cfg(unix)]
use crate::rule_updater::CacheLease;
#[cfg(not(unix))]
type CacheLease = std::fs::File;

const RELOAD_DEBOUNCE: Duration = Duration::from_secs(5);

type DiscoverDependencies<'a> = dyn FnMut(&[PathBuf], &[PathBuf], Option<&Path>) + Send + 'a;

async fn validate_configs(
    paths: &[String],
    configs: Vec<Config>,
    discovered: &mut DiscoverDependencies<'_>,
    workers: WorkerCount,
    browser: &Dialer,
) -> io::Result<ValidatedConfigs> {
    let resources = resources::ResourceScope::new(config::GlobalLimits::default())?;
    let clock = Arc::new(crate::clock::RuntimeClock::default());
    load_candidate(
        paths,
        configs,
        discovered,
        preparation::CandidateMode::Check,
        None,
        CandidateServices {
            browser,
            egress: &EgressSockets::Standalone,
            clock: &clock,
            cache_lease: &mut None,
            resources: &resources,
            workers,
        },
        &[],
    )
    .await
    .map(|(validated, _, _)| validated)
}

struct CandidateServices<'a> {
    browser: &'a Dialer,
    egress: &'a EgressSockets,
    clock: &'a Arc<crate::clock::RuntimeClock>,
    cache_lease: &'a mut Option<std::sync::Arc<CacheLease>>,
    resources: &'a std::sync::Arc<resources::ResourceScope>,
    workers: WorkerCount,
}

struct ProcessCandidateSources<'a> {
    cache_lease: &'a mut Option<Arc<CacheLease>>,
    #[cfg(unix)]
    factory: ClientTransportFactory<'a>,
    #[cfg(unix)]
    browser: &'a Dialer,
    #[cfg(unix)]
    previous_servers: Option<&'a PreparedServers>,
    #[cfg(unix)]
    retained_ranges: &'a [ipnetwork::IpNetwork],
}

impl preparation::CandidateSources for ProcessCandidateSources<'_> {
    type Configs = Vec<Config>;
    type Memory = crate::rule_set::MemorySources;
    type CacheDirectory = PathBuf;
    type Error = io::Error;

    fn has_cache_lease(&self) -> bool {
        self.cache_lease.is_some()
    }

    async fn acquire_cache_lease(&mut self, directory: PathBuf) -> io::Result<()> {
        #[cfg(unix)]
        {
            *self.cache_lease = Some(Arc::new(
                tokio::task::spawn_blocking(move || {
                    crate::rule_updater::create_cache_directory(&directory)?;
                    crate::rule_updater::cache_lease(&directory)
                })
                .await
                .map_err(io::Error::other)??,
            ));
        }
        #[cfg(not(unix))]
        let _ = directory;
        Ok(())
    }

    async fn convert_certificate_paths(&mut self, configs: Vec<Config>) -> io::Result<Vec<Config>> {
        config::convert_cert_paths(configs)
            .await
            .map(|(configs, _)| configs)
    }

    async fn bootstrap_rules(
        &mut self,
        configs: Vec<Config>,
    ) -> io::Result<(Vec<Config>, Self::Memory)> {
        #[cfg(unix)]
        {
            crate::rule_updater::bootstrap_for_workers(
                configs,
                self.retained_ranges,
                self.previous_servers
                    .map(|previous| previous.remote_rules.memory.clone())
                    .unwrap_or_default(),
                self.cache_lease.clone(),
                &self.factory,
                self.browser,
            )
            .await
        }
        #[cfg(not(unix))]
        Ok((configs, Self::Memory::new()))
    }

    fn has_memory_sources(&self, memory: &Self::Memory) -> bool {
        !memory.is_empty()
    }
}

async fn load_candidate(
    paths: &[String],
    mut configs: Vec<Config>,
    discovered: &mut DiscoverDependencies<'_>,
    mode: preparation::CandidateMode,
    previous_servers: Option<&PreparedServers>,
    services: CandidateServices<'_>,
    retained_ranges: &[ipnetwork::IpNetwork],
) -> io::Result<(
    ValidatedConfigs,
    Vec<Config>,
    crate::rule_set::MemorySources,
)> {
    let CandidateServices {
        browser,
        egress,
        clock,
        cache_lease,
        resources,
        workers,
    } = services;
    async {
        let expected_cache_dir =
            previous_servers.map(|previous| &previous.validated.rule_cache_dir);
        let cache_dir = crate::rule_set::cache_directory(&configs)?;
        let mut dependencies = crate::rule_set::dependencies(&mut configs)?;
        let mut recovery_dependencies = config::pem_candidate_dependencies(&mut configs)?;
        dependencies.extend(config::pem_reload_dependencies(&mut configs)?);
        recovery_dependencies.retain(|path| !dependencies.contains(path));
        discovered(
            &dependencies,
            &recovery_dependencies,
            expected_cache_dir.unwrap_or(&cache_dir).as_deref(),
        );
        let config_files: Vec<_> = paths.iter().map(PathBuf::from).collect();
        crate::rule_set::validate_remote_paths(&mut configs, &config_files)?;
        if let Some(expected) = expected_cache_dir
            && &cache_dir != expected
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "changing rule_cache_dir requires a restart",
            ));
        }
        #[cfg(not(unix))]
        let _ = (retained_ranges, clock, resources);
        let preparation::CandidateInputs {
            configs,
            snapshot,
            memory,
            compiler_memory,
        } = preparation::prepare_candidate_sources(
            &mut ProcessCandidateSources {
                cache_lease,
                #[cfg(unix)]
                factory: ClientTransportFactory::new(resources, workers, clock, egress),
                #[cfg(unix)]
                browser,
                #[cfg(unix)]
                previous_servers,
                #[cfg(unix)]
                retained_ranges,
            },
            mode,
            configs,
            cache_dir,
        )
        .await?;
        let snapshot = snapshot.unwrap_or_default();
        let mut validated =
            config::compile_for_runtime(configs, compiler_memory, false, workers, browser.clone())
                .await?;
        validated.reload_files = dependencies;
        let egress = egress.clone();
        tokio::task::spawn_blocking(move || {
            if validated.catalog.is_some() {
                crate::control::validation::validate_resources(&validated, &egress)?;
            }
            Ok((validated, snapshot, memory))
        })
        .await
        .map_err(io::Error::other)?
    }
    .await
    .map_err(|error: io::Error| {
        io::Error::new(
            error.kind(),
            format!("Could not validate config files {paths:?}: {error}"),
        )
    })
}

#[cfg(unix)]
type GenerationTunFds = std::collections::HashMap<std::os::fd::RawFd, Arc<std::os::fd::OwnedFd>>;

struct PreparedServers {
    accepted_configs: Vec<Config>,
    browser: Dialer,
    egress: EgressSockets,
    security: crate::tcp::tcp_server_handler_factory::ServerSecurity,
    resources: std::sync::Arc<resources::ResourceScope>,
    workers: WorkerCount,
    ntp: crate::ntp::Prepared,
    #[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
    capture: Option<crate::desktop::CaptureAttachment>,
    cache_lease: Option<std::sync::Arc<CacheLease>>,
    #[cfg(unix)]
    remote_rules: crate::rule_updater::Refresh,
    generation: Option<std::sync::Arc<crate::control::runtime::Generation>>,
    certificates: crate::certificates::Registry,
    validated: ValidatedConfigs,
    dns: DnsRegistry,
    tcp: TcpListeners,
    #[cfg(any(unix, windows))]
    wireguard: crate::wireguard::Prepared,
    #[cfg(unix)]
    tun_fds: GenerationTunFds,
}

#[cfg(test)]
async fn prepare(
    paths: &[String],
    previous: Option<&PreparedServers>,
) -> io::Result<PreparedServers> {
    let resources = match previous {
        Some(previous) => previous.resources.clone(),
        None => resources::test_support::new_scope(config::GlobalLimits::default()),
    };
    let security = previous.map_or_else(
        || {
            crate::tcp::tcp_server_handler_factory::ServerSecurity::new(Arc::new(
                crate::clock::RuntimeClock::default(),
            ))
        },
        |previous| previous.security.clone(),
    );
    prepare_tracking(
        paths,
        config::load_config_files(paths).await?,
        previous.map(|previous| &previous.dns),
        None,
        &mut |_, _, _| {},
        &mut None,
        PreparationServices {
            browser: previous.map_or(&Dialer::Native, |previous| &previous.browser),
            egress: previous.map_or(&EgressSockets::Standalone, |previous| &previous.egress),
            security: &security,
            network: &crate::desktop::NetworkSession::default(),
            resources: &resources,
            workers: previous.map_or(WorkerCount::STANDALONE, |previous| previous.workers),
        },
    )
    .await
}

async fn resolve_listener_bindings(
    configs: &mut [ResolvedConfig],
    egress: &EgressSockets,
) -> io::Result<()> {
    for config in configs {
        let ResolvedConfig::Server(server) = config else {
            continue;
        };
        let BindLocation::Address(addresses) = &server.bind_location else {
            continue;
        };
        let addresses = addresses.clone();
        let egress = egress.clone();
        let resolved = tokio::task::spawn_blocking(move || {
            let mut resolved = Vec::new();
            for address in addresses.iter() {
                let socket_addrs = address.to_socket_addrs_for(&egress)?;
                // NetLocation has no scope ID; retain scoped literals in their original form.
                if socket_addrs.iter().any(
                    |addr| matches!(addr, std::net::SocketAddr::V6(addr) if addr.scope_id() != 0),
                ) {
                    resolved.push(address.clone());
                    continue;
                }
                for socket_addr in socket_addrs {
                    resolved.push(
                        NetLocation::from_ip_addr(socket_addr.ip(), socket_addr.port()).into(),
                    );
                }
            }
            Ok::<_, io::Error>(resolved)
        })
        .await
        .map_err(io::Error::other)??;
        if resolved.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "listener address resolved to no addresses",
            ));
        }
        server.bind_location = BindLocation::Address(OneOrSome::Some(resolved));
    }
    Ok(())
}

fn apply_managed_tun_defaults(configs: &mut [ResolvedConfig]) {
    for config in configs {
        if let ResolvedConfig::TunServer(tun) = config
            && tun.auto_route
            && tun.dns_hijack.is_none()
        {
            tun.dns_hijack = Some(true);
        }
    }
}

fn initialize_controller(
    control: &mut Option<crate::control::runtime::ControlService>,
    validated: &ValidatedConfigs,
    reloading: bool,
) -> io::Result<()> {
    if control.is_some() || validated.catalog.is_none() {
        return Ok(());
    }
    if reloading
        && (!validated.control.listeners.is_empty() || validated.control.cache_file_path.is_some())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "enabling controller or cache_file_path requires a restart",
        ));
    }
    *control = Some(crate::control::runtime::ControlService::new(
        validated.control.clone(),
    )?);
    Ok(())
}

struct PreparationServices<'a> {
    browser: &'a Dialer,
    egress: &'a EgressSockets,
    security: &'a crate::tcp::tcp_server_handler_factory::ServerSecurity,
    network: &'a crate::desktop::NetworkSession,
    resources: &'a std::sync::Arc<resources::ResourceScope>,
    workers: WorkerCount,
}

struct ProcessPreparation<'a, 'transport> {
    factory: &'a ClientTransportFactory<'transport>,
    previous_dns: Option<&'a DnsRegistry>,
    previous_servers: Option<&'a PreparedServers>,
}

impl preparation::Resources for ProcessPreparation<'_, '_> {
    type Config = ValidatedConfigs;
    #[cfg(any(unix, windows))]
    type WireGuard = crate::wireguard::Prepared;
    #[cfg(not(any(unix, windows)))]
    type WireGuard = ();
    type Certificates = crate::certificates::Registry;
    type Dns = DnsRegistry;
    type Error = io::Error;

    async fn prepare_wireguard(
        &mut self,
        config: &mut Self::Config,
    ) -> io::Result<Self::WireGuard> {
        #[cfg(any(unix, windows))]
        {
            crate::wireguard::Prepared::for_workers(
                config,
                self.previous_dns.map_or(&[], DnsRegistry::forbidden_ranges),
                self.factory,
            )
            .await
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = config;
            Ok(())
        }
    }

    async fn prepare_certificates(
        &mut self,
        config: &mut Self::Config,
    ) -> io::Result<Self::Certificates> {
        let previous = self.previous_servers.map(|servers| &servers.certificates);
        let retiring = self
            .previous_servers
            .map_or(&[][..], |servers| servers.validated.configs.as_slice());
        crate::certificates::Registry::prepare_with_retiring_at(
            config,
            previous,
            retiring,
            self.factory,
        )
        .await
    }
}

impl preparation::ProcessCandidate for ProcessPreparation<'_, '_> {
    type TunEndpoints = Vec<std::net::IpAddr>;

    async fn resolve_listener_bindings(&mut self, config: &mut Self::Config) -> io::Result<()> {
        resolve_listener_bindings(&mut config.configs, self.factory.egress()).await
    }

    fn collect_tun_endpoints(&mut self, config: &Self::Config) -> Self::TunEndpoints {
        crate::config::tun_endpoint_ips(&config.configs).collect()
    }

    fn refresh_catalog(&mut self, config: &mut Self::Config) -> io::Result<()> {
        config.refresh_catalog()
    }

    async fn check_interception(&mut self, config: &Self::Config) -> io::Result<()> {
        dns::check_interception(&config.configs, &config.dns_groups, self.factory.egress()).await
    }

    async fn prepare_candidate_dns(
        &mut self,
        config: &mut Self::Config,
        endpoints: Self::TunEndpoints,
    ) -> io::Result<Self::Dns> {
        let protect_endpoints = config::protects_tun_endpoints(&config.configs);
        DnsRegistry::prepare_validated(
            config,
            self.previous_dns,
            dns::TunProtection {
                endpoints: &endpoints,
                protect_endpoints,
            },
            self.factory,
        )
        .await
    }

    fn dns_memory_limits(&mut self, config: &Self::Config) -> preparation::DnsMemoryLimits {
        preparation::DnsMemoryLimits {
            live: self.factory.resources().limits().quic_memory_bytes,
            candidate: config.global_limits.quic_memory_bytes,
        }
    }

    fn with_dns_limit_advisory(
        &mut self,
        error: Self::Error,
        limits: preparation::DnsMemoryLimits,
    ) -> Self::Error {
        let preparation::DnsMemoryLimits { live, candidate } = limits;
        io::Error::new(
            error.kind(),
            format!(
                "{error}; DNS preparation uses the live QUIC cap {live:?}, not the candidate cap {candidate:?}"
            ),
        )
    }
}

async fn prepare_tracking(
    paths: &[String],
    configs: Vec<Config>,
    previous: Option<&DnsRegistry>,
    previous_servers: Option<&PreparedServers>,
    discovered: &mut DiscoverDependencies<'_>,
    control: &mut Option<crate::control::runtime::ControlService>,
    services: PreparationServices<'_>,
) -> io::Result<PreparedServers> {
    let PreparationServices {
        browser,
        egress,
        security,
        network,
        resources,
        workers,
    } = services;
    let factory = ClientTransportFactory::new(resources, workers, security.clock(), egress);
    let accepted_configs = configs.clone();
    let mut cache_lease = previous_servers.and_then(|previous| previous.cache_lease.clone());
    let (mut validated, snapshot, memory) = load_candidate(
        paths,
        configs,
        discovered,
        preparation::CandidateMode::Runtime,
        previous_servers,
        CandidateServices {
            browser,
            egress,
            clock: security.clock(),
            cache_lease: &mut cache_lease,
            resources,
            workers,
        },
        previous.map_or(&[], DnsRegistry::forbidden_ranges),
    )
    .await?;
    #[cfg(not(unix))]
    let _ = (snapshot, memory);
    network.validate(&validated.configs)?;
    apply_managed_tun_defaults(&mut validated.configs);
    initialize_controller(control, &validated, previous.is_some())?;
    let control_generation = match control {
        Some(control) => Some(control.runtime.prepare(&mut validated).await?),
        None => None,
    };
    if let Some(previous) = previous {
        validated
            .protect_packet_tunnels_from_synthetic(previous.synthetic_ranges())
            .and_then(|_| validated.validate_network_endpoints(previous.forbidden_ranges()))
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("{error}; guard retained from the running configuration until restart"),
                )
            })?;
    }
    let preparation::Prepared {
        wireguard,
        mut dns,
        certificates,
    } = preparation::prepare_process(
        &mut ProcessPreparation {
            factory: &factory,
            previous_dns: previous,
            previous_servers,
        },
        &mut validated,
    )
    .await?;
    #[cfg(not(any(unix, windows)))]
    let _ = wireguard;
    if let Some(previous) = previous {
        dns.stage_new_fake_pools(previous);
    }
    let generation = if let (Some((id, rules)), Some(catalog)) =
        (control_generation, validated.catalog.take())
    {
        let leaf_udp_support = crate::clash_api::dto::leaf_udp_support(&catalog);
        let generation = std::sync::Arc::new(crate::control::runtime::Generation {
            id,
            catalog,
            rules,
            leaf_udp_support,
            probes: crate::control::probes::ProbeState::for_workers(
                dns.get_or_create_default(),
                dns.forbidden_ranges().to_vec(),
                &factory,
            ),
        });
        crate::clash_api::json_bytes(&crate::clash_api::dto::proxies(&generation))?;
        Some(generation)
    } else {
        None
    };
    #[cfg(unix)]
    let tun_fds = validated
        .configs
        .iter()
        .filter_map(|config| {
            let ResolvedConfig::TunServer(tun) = config else {
                return None;
            };
            let fd = tun.device_fd?;
            Some((fd, previous_servers?.tun_fds.get(&fd)?.clone()))
        })
        .collect();
    Ok(PreparedServers {
        accepted_configs,
        browser: browser.clone(),
        egress: egress.clone(),
        security: security.clone(),
        resources: resources.clone(),
        workers,
        ntp: crate::ntp::Prepared::new(
            validated.ntp.clone(),
            previous_servers.map(|previous| &previous.ntp),
        ),
        #[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
        capture: network.capture_attachment(),
        cache_lease: cache_lease.clone(),
        #[cfg(unix)]
        remote_rules: crate::rule_updater::Refresh::for_process(
            snapshot,
            &validated.remote_rules,
            memory,
            previous_servers.map(|servers| &servers.remote_rules),
            cache_lease,
            browser.clone(),
        )?,
        generation,
        certificates,
        validated,
        dns,
        tcp: TcpListeners::default(),
        #[cfg(any(unix, windows))]
        wireguard,
        #[cfg(unix)]
        tun_fds,
    })
}

#[derive(Default)]
pub(crate) struct InheritedTunFds {
    #[cfg(unix)]
    declared: std::collections::HashMap<std::os::fd::RawFd, Option<Arc<std::os::fd::OwnedFd>>>,
}

#[cfg(unix)]
impl InheritedTunFds {
    pub(crate) fn insert(&mut self, fd: std::os::fd::RawFd, owned: std::os::fd::OwnedFd) {
        self.declared.insert(fd, Some(Arc::new(owned)));
    }

    fn worker_fd(
        &self,
        tun_fds: &mut GenerationTunFds,
        fd: std::os::fd::RawFd,
    ) -> io::Result<Option<std::os::fd::OwnedFd>> {
        if let Some(existing) = tun_fds.get(&fd) {
            return existing.try_clone().map(Some);
        }
        let Some(declared) = self.declared.get(&fd) else {
            return Ok(None);
        };
        let original = declared.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("inherited TUN descriptor {fd} was released"),
            )
        })?;
        let worker = original.try_clone()?;
        tun_fds.insert(fd, Arc::clone(original));
        Ok(Some(worker))
    }

    fn commit(&mut self, prepared: &PreparedServers) {
        // The active generation now owns each used descriptor. Keep the number
        // reserved so a later configuration cannot attach to a recycled slot.
        for fd in prepared.tun_fds.keys() {
            self.declared.insert(*fd, None);
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
fn has_native_wireguard(prepared: &PreparedServers) -> bool {
    #[cfg(target_os = "linux")]
    let active = prepared.validated.linux_wireguard.is_some();
    #[cfg(windows)]
    let active = prepared.validated.windows_wireguard.is_some();
    active
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Default, PartialEq)]
enum NativeReadiness {
    #[default]
    Unchecked,
    Verified(resources::NetworkCheckpoint),
    Failed,
}

#[cfg(any(target_os = "linux", windows))]
impl NativeReadiness {
    fn commit(
        &mut self,
        revision: &resources::NetworkRevision,
        publish: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let Self::Verified(checkpoint) = std::mem::replace(self, Self::Failed) else {
            return Err(io::Error::other(
                "native WireGuard readiness has no verified scope",
            ));
        };
        let result = revision.if_current(checkpoint, publish).map_err(|_| {
            io::Error::new(
                io::ErrorKind::Interrupted,
                "native WireGuard scope changed before publishing readiness",
            )
        })?;
        // A controller-only failure can still restore after another live scope check.
        *self = Self::Unchecked;
        result
    }
}

#[derive(Default)]
struct RunningServers {
    #[cfg(unix)]
    inherited_tun_fds: InheritedTunFds,
    ntp: Option<crate::ntp::Running>,
    listeners: Vec<JoinHandle<()>>,
    #[cfg(any(unix, windows))]
    tun: Vec<crate::tun::TunTask>,
    reporter: Option<resources::ResourceReporter>,
    dns_snapshots: Option<dns::DnsSnapshotTask>,
    quic_retirements: crate::listener_tasks::QuicRetirements,
    #[cfg(any(unix, windows))]
    wireguard: crate::wireguard::Running,
    #[cfg(any(target_os = "linux", windows))]
    native_readiness: NativeReadiness,
}

impl RunningServers {
    #[cfg(unix)]
    fn use_inherited_tun_fds(&mut self, inherited_tun_fds: InheritedTunFds) {
        self.inherited_tun_fds = inherited_tun_fds;
    }

    #[cfg(unix)]
    fn commit_tun_descriptors(&mut self, prepared: &PreparedServers) {
        self.inherited_tun_fds.commit(prepared);
    }

    async fn shutdown_network(
        &mut self,
        registries: &[&PreparedServers],
        network: &mut crate::desktop::NetworkSession,
        control: Option<&crate::control::runtime::ControlService>,
    ) -> io::Result<()> {
        finish_shutdown(
            blazecore_application::runtime::shutdown_process(
                &mut ShutdownEffects(std::marker::PhantomData),
                &mut ShutdownResources {
                    registries,
                    network: Some(network),
                    control,
                },
                self,
                true,
            )
            .await,
        )
    }

    async fn tun_failure(&mut self) -> io::Error {
        #[cfg(any(unix, windows))]
        if !self.tun.is_empty() {
            let (result, index, _) =
                futures::future::select_all(self.tun.iter_mut().map(crate::tun::TunTask::task_mut))
                    .await;
            drop(self.tun.swap_remove(index));
            return match result {
                Ok(Err(error)) => error,
                Ok(Ok(())) => io::Error::other("TUN service stopped unexpectedly"),
                Err(error) => io::Error::other(error),
            };
        }
        std::future::pending().await
    }

    #[cfg(test)]
    async fn shutdown(&mut self, registries: &[&PreparedServers]) -> io::Result<()> {
        finish_shutdown(
            blazecore_application::runtime::shutdown_process(
                &mut ShutdownEffects(std::marker::PhantomData),
                &mut ShutdownResources {
                    registries,
                    network: None,
                    control: None,
                },
                self,
                false,
            )
            .await,
        )
    }

    #[cfg(test)]
    async fn stop(&mut self) {
        if let Some(ntp) = &mut self.ntp {
            ntp.stop().await;
        }
        self.stop_listeners().await;
        #[cfg(any(unix, windows))]
        self.wireguard.stop().await;
        self.reporter = None;
        self.dns_snapshots = None;
    }

    async fn stop_listeners(&mut self) {
        #[cfg(any(unix, windows))]
        {
            for task in &mut self.tun {
                task.request_stop();
            }
            // A cancelled reload can resume shutdown using the same handles.
            while let Some(task) = self.tun.last_mut() {
                let _ = task.task_mut().await;
                drop(self.tun.pop());
            }
        }
        for task in &self.listeners {
            task.abort();
        }
        while let Some(task) = self.listeners.last_mut() {
            let _ = task.await;
            drop(self.listeners.pop());
        }
    }

    async fn start(&mut self, prepared: &mut PreparedServers) -> io::Result<()> {
        blazecore_application::runtime::start_workers(
            blazecore_domain::runtime::Mode::Initial,
            &mut WorkerEffects,
            prepared,
            self,
        )
        .await
        .map_err(|failure| failure.error)
    }

    async fn start_listeners(&mut self, prepared: &mut PreparedServers) -> io::Result<()> {
        for index in 0..prepared.validated.configs.len() {
            let config = prepared.validated.configs[index].clone();
            self.start_listener(config, prepared).await?;
        }
        Ok(())
    }

    async fn start_listener(
        &mut self,
        config: ResolvedConfig,
        prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        #[cfg(any(unix, windows))]
        if let ResolvedConfig::TunServer(config) = config {
            return self.start_tun(config, prepared).await;
        }
        let dns_ref = match &config {
            ResolvedConfig::Server(server) => server.dns.as_ref(),
            ResolvedConfig::TunServer(tun) => tun.dns.as_ref(),
        };
        let resolver = prepared.dns.get_for_server(dns_ref);
        let factory = ClientTransportFactory::new(
            &prepared.resources,
            prepared.workers,
            prepared.security.clock(),
            &prepared.egress,
        );
        let startup = crate::tcp::tcp_server::start_servers_with_listeners(
            config,
            resolver,
            &mut prepared.tcp,
            &factory,
            &prepared.security,
        );
        self.listeners
            .extend(self.quic_retirements.track(startup).await?);
        Ok(())
    }

    #[cfg(any(unix, windows))]
    async fn start_tun(
        &mut self,
        config: crate::config::ResolvedTunConfig,
        prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        config.stack.validate_compiled_support()?;
        #[cfg(all(target_os = "linux", any(feature = "wireguard", feature = "amneziawg")))]
        if config.stack == crate::config::tun::TunStack::RawIp
            && (config.linux_packet_bridge || !cfg!(feature = "flow-stack"))
        {
            let fd = match config.device_fd {
                Some(fd) => self
                    .inherited_tun_fds
                    .worker_fd(&mut prepared.tun_fds, fd)?,
                None => None,
            };
            let task = crate::tun::start_raw_tun(fd, config).await?;
            self.tun.push(task);
            return Ok(());
        }
        #[cfg(any(not(target_os = "linux"), feature = "flow-stack"))]
        return self.start_flow_tun(config, prepared).await;
        #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
        {
            let _ = prepared;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "stack: raw_ip requires the wireguard or amneziawg Cargo feature",
            ))
        }
    }

    #[cfg(all(
        any(unix, windows),
        any(not(target_os = "linux"), feature = "flow-stack")
    ))]
    async fn start_flow_tun(
        &mut self,
        config: crate::config::ResolvedTunConfig,
        prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        let resolver = prepared.dns.get_for_server(config.dns.as_ref());
        let factory = ClientTransportFactory::new(
            &prepared.resources,
            prepared.workers,
            prepared.security.clock(),
            &prepared.egress,
        );
        #[cfg(any(target_os = "linux", windows))]
        if config.auto_route {
            if let Some(capture) = &prepared.capture {
                return capture
                    .start_tun(config, resolver, &factory, &mut self.tun)
                    .await;
            }
            #[cfg(target_os = "linux")]
            return Err(io::Error::other("managed TUN ingress is missing"));
        }
        #[cfg(unix)]
        let task = {
            let mut config = config;
            let owned_fd = match config.device_fd {
                Some(fd) => self
                    .inherited_tun_fds
                    .worker_fd(&mut prepared.tun_fds, fd)?,
                None => None,
            };
            if owned_fd.is_some() {
                config.device_fd = None;
            }
            crate::tun::start_tun_server_with_fd(config, resolver, owned_fd, &factory).await?
        };
        #[cfg(windows)]
        let task = crate::tun::start_tun_server_for_workers(config, resolver, &factory).await?;
        self.tun.push(task);
        Ok(())
    }

    async fn start_retry(&mut self, prepared: &mut PreparedServers) -> io::Result<()> {
        // Initial synchronization must not consume the listener rebind budget.
        let mut deadline = None;
        loop {
            let error = match self.start(prepared).await {
                Ok(()) => return Ok(()),
                Err(error) => error,
            };
            if error.kind() != io::ErrorKind::AddrInUse {
                return Err(error);
            }
            let now = tokio::time::Instant::now();
            let retry_deadline = *deadline
                .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(3));
            if now >= retry_deadline {
                return Err(error);
            }
            self.quic_retirements.wait().await?;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

struct ShutdownResources<'a> {
    registries: &'a [&'a PreparedServers],
    network: Option<&'a mut crate::desktop::NetworkSession>,
    control: Option<&'a crate::control::runtime::ControlService>,
}

struct ShutdownEffects<'a>(std::marker::PhantomData<&'a ()>);

impl<'a> blazecore_application::runtime::Effects for ShutdownEffects<'a> {
    type Prepared = ShutdownResources<'a>;
    type Running = RunningServers;
    type Error = io::Error;

    async fn perform(
        &mut self,
        step: blazecore_domain::runtime::Step,
        prepared: &mut ShutdownResources<'a>,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        use blazecore_domain::runtime::Step;
        match step {
            Step::WithdrawReadiness => {
                if let Some(control) = prepared.control {
                    control.runtime.withdraw_readiness();
                }
            }
            Step::StopClock => {
                if let Some(ntp) = &mut running.ntp {
                    ntp.stop().await;
                }
            }
            Step::DeactivateNetwork => {
                if let Some(network) = &mut prepared.network {
                    network.deactivate().await?;
                }
            }
            Step::StopListeners => running.stop_listeners().await,
            Step::StopWireguard => {
                #[cfg(any(unix, windows))]
                running.wireguard.stop().await;
            }
            Step::DropReporting => {
                running.reporter = None;
                running.dns_snapshots = None;
            }
            Step::DropClock => running.ntp = None,
            _ => return Err(io::Error::other("unsupported process cleanup stage")),
        }
        Ok(())
    }
}

impl<'a> blazecore_application::runtime::RegistryCleanup for ShutdownEffects<'a> {
    fn registry_count(&self, prepared: &ShutdownResources<'a>) -> usize {
        prepared.registries.len()
    }

    async fn close_registry(
        &mut self,
        index: usize,
        step: blazecore_domain::runtime::Step,
        prepared: &mut ShutdownResources<'a>,
    ) -> io::Result<()> {
        match step {
            blazecore_domain::runtime::Step::StopCertificates => {
                prepared.registries[index].certificates.stop().await
            }
            blazecore_domain::runtime::Step::Checkpoint => {
                prepared.registries[index].dns.shutdown_checkpoint().await?
            }
            _ => return Err(io::Error::other("unsupported registry cleanup stage")),
        }
        Ok(())
    }
}

fn finish_shutdown(
    report: blazecore_application::runtime::ProcessCleanupReport<io::Error>,
) -> io::Result<()> {
    let mut result = Ok(());
    for failure in report.workers {
        log::warn!("Final Fake DNS checkpoint failed: {}", failure.error);
        if result.is_ok() {
            result = Err(failure.error);
        }
    }
    match (report.network, result) {
        (None, result) => result,
        (Some(error), result) => Err(io::Error::other(format!(
            "network cleanup failed: {error}; worker cleanup: {result:?}"
        ))),
    }
}

struct CancellableReplacement<'a, 'b> {
    effects: ReloadEffects<'a>,
    shutdown: &'b mut ShutdownSignals,
}

impl blazecore_application::runtime::Effects for CancellableReplacement<'_, '_> {
    type Prepared = PreparedServers;
    type Running = RunningServers;
    type Error = io::Error;

    async fn perform(
        &mut self,
        step: blazecore_domain::runtime::Step,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        blazecore_application::runtime::Effects::perform(&mut self.effects, step, prepared, running)
            .await
    }
}

impl blazecore_application::runtime::ReplacementEffects for CancellableReplacement<'_, '_> {
    async fn phase(
        &mut self,
        phase: blazecore_domain::runtime::Phase,
        previous: &mut PreparedServers,
        candidate: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> blazecore_application::runtime::PhaseResult<io::Error> {
        use blazecore_application::runtime::{PhaseResult, replacement_phase};
        tokio::select! {
            biased;
            _ = self.shutdown.recv() => PhaseResult::Cancelled,

            // A replacement may restart listeners while the supervisor is still polling reload.
            // Keep the phase state on the heap to bound that nested call's stack use.
            _result = Box::pin(async {
                if phase == blazecore_domain::runtime::Phase::Restoring {
                    self.effects.recovery_epoch = None;
                    #[cfg(any(target_os = "linux", windows))]
                    if running.native_readiness == NativeReadiness::Failed {
                        return Err(io::Error::other(
                            "cannot restore while the shared native WireGuard lease is unverified",
                        ));
                    }
                }
                replacement_phase(phase, &mut self.effects, previous, candidate, running).await
            }) => PhaseResult::Completed(_result),
        }
    }

    async fn pair(
        &mut self,
        step: blazecore_domain::runtime::PairStep,
        previous: &mut PreparedServers,
        candidate: &mut PreparedServers,
    ) -> io::Result<()> {
        blazecore_application::runtime::ReplacementEffects::pair(
            &mut self.effects,
            step,
            previous,
            candidate,
        )
        .await
    }

    async fn retry_workers(
        &mut self,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        running.start_retry(prepared).await
    }
}

#[derive(Default)]
struct ReloadEffects<'a> {
    control: Option<&'a crate::control::runtime::ControlService>,
    recovery_epoch: Option<u64>,
    #[cfg(any(target_os = "linux", windows))]
    network: Option<&'a mut crate::desktop::NetworkSession>,
}

impl blazecore_application::runtime::Effects for ReloadEffects<'_> {
    type Prepared = PreparedServers;
    type Running = RunningServers;
    type Error = io::Error;

    async fn perform(
        &mut self,
        step: blazecore_domain::runtime::Step,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        use blazecore_domain::runtime::Step;
        match step {
            Step::CheckpointWarning => {
                if let Err(error) = prepared.dns.checkpoint().await {
                    log::warn!("Reload Fake DNS checkpoint failed; continuing: {error}");
                }
                Ok(())
            }
            Step::WaitQuic => running.quic_retirements.wait().await,
            Step::DeferAdmission => {
                prepared.tcp.defer_admission();
                Ok(())
            }
            Step::ShutdownCertificates => {
                prepared.certificates.shutdown().await;
                Ok(())
            }
            Step::ConfigureLimits
            | Step::StartClock
            | Step::BindCertificates
            | Step::StartReporting
            | Step::StartWireguard
            | Step::StartListeners
            | Step::StopClock
            | Step::StopListeners
            | Step::StopWireguard
            | Step::DropReporting => WorkerEffects.perform(step, prepared, running).await,
            _ => {
                if step == Step::Publish
                    && let Some(epoch) = self.recovery_epoch
                {
                    #[cfg(any(target_os = "linux", windows))]
                    if let Some(network) = self.network.as_mut() {
                        network.check_reconnect_epoch(epoch).await?;
                    }
                    #[cfg(not(any(target_os = "linux", windows)))]
                    let _ = epoch;
                }
                ActivationEffects {
                    control: self.control,
                    api: None,
                    api_reload: None,
                    #[cfg(any(target_os = "linux", windows))]
                    network: self.network.as_deref_mut(),
                    #[cfg(not(any(target_os = "linux", windows)))]
                    network: None,
                }
                .perform(step, prepared, running)
                .await
            }
        }
    }
}

impl blazecore_application::runtime::ReplacementEffects for ReloadEffects<'_> {
    async fn pair(
        &mut self,
        step: blazecore_domain::runtime::PairStep,
        previous: &mut PreparedServers,
        candidate: &mut PreparedServers,
    ) -> io::Result<()> {
        use blazecore_domain::runtime::PairStep;
        match step {
            PairStep::ReserveListeners => {
                candidate.tcp = TcpListeners::prepare_with_egress(
                    &candidate.validated.configs,
                    &previous.tcp,
                    &previous.certificates.listener_addresses(),
                    &candidate.egress,
                )?;
            }
            PairStep::RetainSharedListeners => previous.tcp.retain_shared(&candidate.tcp),
            PairStep::RetireUnusedCertificates => {
                previous
                    .certificates
                    .retire_unused(&candidate.certificates)
                    .await
            }
            PairStep::ReleaseCandidateListeners => candidate.tcp = TcpListeners::default(),
            PairStep::PreserveDescriptors => {
                // The session retains declarations until a generation commits them.
            }
        }
        Ok(())
    }

    async fn retry_workers(
        &mut self,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        running.start_retry(prepared).await
    }
}

struct ActivationEffects<'a> {
    control: Option<&'a crate::control::runtime::ControlService>,
    api: Option<&'a mut Option<crate::clash_api::ApiService>>,
    api_reload: Option<&'a tokio::sync::mpsc::Sender<reload_requests::Request>>,
    network: Option<&'a mut crate::desktop::NetworkSession>,
}

impl blazecore_application::runtime::Effects for ActivationEffects<'_> {
    type Prepared = PreparedServers;
    type Running = RunningServers;
    type Error = io::Error;

    async fn perform(
        &mut self,
        step: blazecore_domain::runtime::Step,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        use blazecore_domain::runtime::Step;
        match step {
            Step::BeginActivation => {
                if let (Some(control), Some(generation)) = (self.control, &prepared.generation) {
                    control.runtime.begin_activation(generation).await?;
                }
            }
            Step::Publish => {
                if let (Some(control), Some(generation)) = (self.control, &prepared.generation) {
                    control.runtime.publish(generation.clone()).await?;
                }
            }
            Step::StartApi => self.start_api(prepared).await?,
            Step::ResumeControl => {
                if let Some(control) = self.control {
                    control.runtime.resume().await?;
                }
            }
            Step::StartCertificates => prepared.certificates.start().await,
            Step::AdmitConnections => prepared.tcp.activate(),
            Step::ActivateNetwork => {
                if let Some(network) = self.network.as_mut() {
                    network.activate().await?;
                }
            }
            Step::CheckNativeNetwork => {
                #[cfg(any(target_os = "linux", windows))]
                self.check_native_network(prepared, running).await?;
            }
            Step::CheckTunWorkers => {
                use futures::FutureExt;
                // A completed task must be observed even if this poll exhausted its task budget.
                if let Some(error) =
                    tokio::task::unconstrained(running.tun_failure()).now_or_never()
                {
                    return Err(error);
                }
            }
            Step::CommitReadiness => {
                #[cfg(any(target_os = "linux", windows))]
                if has_native_wireguard(prepared) {
                    return running
                        .native_readiness
                        .commit(prepared.resources.network_revision(), || {
                            self.commit_readiness(prepared)
                        });
                }
                self.commit_readiness(prepared)?;
            }
            _ => return Err(io::Error::other("unsupported activation lifecycle stage")),
        }
        Ok(())
    }
}

impl ActivationEffects<'_> {
    #[cfg(any(target_os = "linux", windows))]
    async fn check_native_network(
        &mut self,
        prepared: &PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        if !has_native_wireguard(prepared) {
            return Ok(());
        }
        running.native_readiness = NativeReadiness::Failed;
        let network = self.network.as_deref().ok_or_else(|| {
            io::Error::other("native WireGuard readiness requires the process network session")
        })?;
        let checkpoint = network
            .check_native_readiness(prepared.resources.network_revision())
            .await?;
        running.native_readiness = NativeReadiness::Verified(checkpoint);
        Ok(())
    }

    fn commit_readiness(&self, prepared: &PreparedServers) -> io::Result<()> {
        let publish = || prepared.dns.publish_fake_pools();
        if let (Some(control), Some(generation)) = (self.control, &prepared.generation) {
            return control.runtime.commit_readiness(generation.id, publish);
        }
        publish();
        Ok(())
    }

    async fn start_api(&mut self, prepared: &PreparedServers) -> io::Result<()> {
        if prepared.generation.is_some()
            && let (Some(control), Some(api), Some(reload)) =
                (self.control, self.api.as_mut(), self.api_reload)
            && !control.runtime.config.listeners.is_empty()
        {
            **api = Some(
                crate::clash_api::ApiService::start(
                    control.runtime.clone(),
                    &prepared.egress,
                    &prepared.resources,
                    reload.clone(),
                )
                .await?,
            );
        }
        Ok(())
    }
}

struct WorkerEffects;

impl blazecore_application::runtime::Effects for WorkerEffects {
    type Prepared = PreparedServers;
    type Running = RunningServers;
    type Error = io::Error;

    async fn perform(
        &mut self,
        step: blazecore_domain::runtime::Step,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        use blazecore_domain::runtime::Step;
        match step {
            Step::ConfigureLimits => prepared
                .resources
                .configure(prepared.validated.global_limits)?,
            Step::StartClock => {
                let factory = ClientTransportFactory::new(
                    &prepared.resources,
                    prepared.workers,
                    prepared.security.clock(),
                    &prepared.egress,
                );
                running.ntp = Some(
                    prepared
                        .ntp
                        .start(&factory, prepared.dns.forbidden_ranges().to_vec().into())
                        .await,
                );
            }
            Step::BindCertificates => prepared.certificates.bind_pending().await?,
            Step::StartReporting => {
                running.reporter = Some(resources::ResourceReporter::start(&prepared.resources));
                running.dns_snapshots = Some(prepared.dns.snapshot_task());
            }
            Step::StartWireguard => {
                #[cfg(any(unix, windows))]
                prepared
                    .wireguard
                    .start(&mut prepared.dns, &mut running.wireguard)
                    .await?;
            }
            Step::StartListeners => running.start_listeners(prepared).await?,
            Step::StopClock => {
                if let Some(ntp) = &mut running.ntp {
                    ntp.stop().await;
                }
            }
            Step::StopListeners => running.stop_listeners().await,
            Step::StopWireguard => {
                #[cfg(any(unix, windows))]
                running.wireguard.stop().await;
            }
            Step::DropReporting => {
                running.reporter = None;
                running.dns_snapshots = None;
            }
            _ => return Err(io::Error::other("unsupported worker lifecycle stage")),
        }
        Ok(())
    }
}

impl Drop for RunningServers {
    fn drop(&mut self) {
        for task in &self.listeners {
            task.abort();
        }
    }
}

struct ConfigWatches {
    cache_dir: Option<PathBuf>,
    configs: Vec<PathBuf>,
    active: Vec<PathBuf>,
    candidate: Vec<PathBuf>,
    recovery: Vec<PathBuf>,
    watcher: Option<RecommendedWatcher>,
    recovery_watcher: Option<RecommendedWatcher>,
    events: crate::file_watcher::EventFilter,
    recovery_events: crate::file_watcher::EventFilter,
    tx: mpsc::Sender<()>,
    recovery_tx: mpsc::Sender<()>,
    recovery_changes: mpsc::Receiver<()>,
    disabled: bool,
}

impl ConfigWatches {
    fn new(paths: &[String], tx: mpsc::Sender<()>, disabled: bool) -> io::Result<Self> {
        let (recovery_tx, recovery_changes) = mpsc::channel(1);
        let mut state = Self {
            cache_dir: None,
            configs: paths.iter().map(PathBuf::from).collect(),
            active: Vec::new(),
            candidate: Vec::new(),
            recovery: Vec::new(),
            watcher: None,
            recovery_watcher: None,
            events: crate::file_watcher::EventFilter::default(),
            recovery_events: crate::file_watcher::EventFilter::default(),
            tx,
            recovery_tx,
            recovery_changes,
            disabled,
        };
        state.refresh()?;
        Ok(state)
    }

    fn refresh(&mut self) -> io::Result<()> {
        if !self.disabled {
            let paths: Vec<_> = self
                .configs
                .iter()
                .chain(&self.active)
                .chain(&self.candidate)
                .collect();
            // Construct the replacement before dropping the old watches.
            self.watcher = Some(crate::file_watcher::watch_excluding(
                &paths,
                self.tx.clone(),
                self.cache_dir.as_deref(),
                cfg!(target_os = "macos").then_some(&self.events),
            )?);
            self.recovery_watcher = if self.recovery.is_empty() {
                None
            } else {
                Some(crate::file_watcher::watch_excluding(
                    &self.recovery,
                    self.recovery_tx.clone(),
                    self.cache_dir.as_deref(),
                    cfg!(target_os = "macos").then_some(&self.recovery_events),
                )?)
            };
        }
        Ok(())
    }

    fn discovered(&mut self, paths: &[PathBuf], recovery: &[PathBuf], cache_dir: Option<&Path>) {
        self.cache_dir = cache_dir.map(Path::to_path_buf);
        self.candidate = paths.to_vec();
        self.recovery = recovery.to_vec();
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config dependency watches: {error}");
        }
    }

    fn activated(&mut self, paths: &[PathBuf]) {
        self.active = paths.to_vec();
        self.candidate.clear();
        self.recovery.clear();
        self.recovery_watcher = None;
        // Late callbacks and queued identity-only events belong to the candidate,
        // not the active generation. Preserve the separate config/reload queue.
        (self.recovery_tx, self.recovery_changes) = mpsc::channel(1);
        self.recovery_events = crate::file_watcher::EventFilter::default();
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config dependency watches: {error}");
        }
    }

    fn refresh_for_reload(&mut self, changes: &mut mpsc::Receiver<()>) {
        while changes.try_recv().is_ok() {}
        while self.recovery_changes.try_recv().is_ok() {}
        // Refresh symlink targets even when the candidate's YAML is invalid.
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config watches: {error}");
        }
    }

    async fn changed(&mut self, changes: &mut mpsc::Receiver<()>) {
        tokio::select! {
            _ = changes.recv() => {},
            _ = self.recovery_changes.recv() => {},
        }
    }

    async fn debounce(&mut self, changes: &mut mpsc::Receiver<()>) {
        loop {
            tokio::select! {
                biased;
                _ = self.changed(changes) => {},
                _ = tokio::time::sleep(RELOAD_DEBOUNCE) => return,
            }
        }
    }
}

#[cfg(unix)]
struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn new() -> io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    async fn recv(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {},
            _ = self.terminate.recv() => {},
        }
    }
}

#[cfg(windows)]
struct ShutdownSignals(tokio::signal::windows::CtrlC);

#[cfg(windows)]
impl ShutdownSignals {
    fn new() -> io::Result<Self> {
        tokio::signal::windows::ctrl_c().map(Self)
    }
    async fn recv(&mut self) {
        self.0.recv().await;
    }
}

struct ReloadSignal {
    #[cfg(unix)]
    signal: tokio::signal::unix::Signal,
}

impl ReloadSignal {
    fn new() -> io::Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            signal: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
        })
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        {
            self.signal.recv().await;
        }
        #[cfg(not(unix))]
        std::future::pending::<()>().await;
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) async fn run(
    paths: Vec<String>,
    dry_run: bool,
    no_reload: bool,
    workers: WorkerCount,
    browser: Dialer,
) -> io::Result<()> {
    run_with_inherited_tun(
        paths,
        dry_run,
        no_reload,
        workers,
        browser,
        InheritedTunFds::default(),
    )
    .await
}

pub(crate) async fn run_with_inherited_tun(
    paths: Vec<String>,
    dry_run: bool,
    no_reload: bool,
    workers: WorkerCount,
    browser: Dialer,
    inherited_tun_fds: InheritedTunFds,
) -> io::Result<()> {
    if dry_run {
        let configs = config::load_config_files(&paths).await?;
        let validated =
            validate_configs(&paths, configs, &mut |_, _, _| {}, workers, &browser).await?;
        validated.log_data_plane_plan();
        println!("Configuration valid");
        return Ok(());
    }
    let mut shutdown = ShutdownSignals::new()?;
    let mut reload = ReloadSignal::new()?;
    let mut network = crate::desktop::NetworkSession::default();
    let mut control = None;
    let mut api = None;
    let result = supervisor::run(
        supervisor::RunOptions {
            paths,
            no_reload,
            workers,
            browser,
            inherited_tun_fds,
        },
        &mut control,
        &mut api,
        &mut network,
        &mut shutdown,
        &mut reload,
    )
    .await;
    let cleanup = network.close().await;
    if let Some(api) = &mut api {
        api.shutdown().await;
    }
    drop(api);
    if let Some(control) = &mut control {
        control.shutdown().await;
    }
    drop(control);
    match (result, cleanup) {
        (result, Ok(())) => result,
        (result, Err(error)) => Err(io::Error::other(format!(
            "managed TUN cleanup failed: {error}; process: {result:?}"
        ))),
    }
}

async fn wait_with_reconciliation<T>(
    change: impl std::future::Future<Output = T>,
    network: &mut crate::desktop::NetworkSession,
) -> io::Result<T> {
    tokio::pin!(change);
    loop {
        tokio::select! {
            biased;
            _result = &mut change => return Ok(_result),
            _ = network.changed() => {
                // Retain in-flight refreshes and finish network mutations before handling reload/shutdown.
                network.reconcile().await?;
            }
        }
    }
}

async fn remote_rule_change(prepared: &mut PreparedServers) {
    #[cfg(unix)]
    prepared
        .remote_rules
        .changed(&prepared.dns, prepared.validated.global_limits)
        .await;
    #[cfg(not(unix))]
    {
        let _ = prepared;
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
#[path = "../tests/cases/retention/process.rs"]
mod retention_tests;

#[cfg(test)]
mod tests;
