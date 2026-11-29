//! Runtime preparation recipes. Concrete registries and scope ownership stay in adapters.

use core::future::Future;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateMode {
    Check,
    Runtime,
}

pub trait CandidateSources: Send {
    type Configs: Clone + Send;
    type Memory: Clone + Default + Send;
    type CacheDirectory: Send;
    type Error: Send;

    fn has_cache_lease(&self) -> bool;

    fn acquire_cache_lease(
        &mut self,
        directory: Self::CacheDirectory,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn convert_certificate_paths(
        &mut self,
        configs: Self::Configs,
    ) -> impl Future<Output = Result<Self::Configs, Self::Error>> + Send;

    fn bootstrap_rules(
        &mut self,
        configs: Self::Configs,
    ) -> impl Future<Output = Result<(Self::Configs, Self::Memory), Self::Error>> + Send;

    fn has_memory_sources(&self, memory: &Self::Memory) -> bool;
}

pub struct CandidateInputs<C, M> {
    pub configs: C,
    pub snapshot: Option<C>,
    pub memory: M,
    pub compiler_memory: Option<M>,
}

pub async fn prepare_candidate_sources<E: CandidateSources>(
    effects: &mut E,
    mode: CandidateMode,
    configs: E::Configs,
    directory: Option<E::CacheDirectory>,
) -> Result<CandidateInputs<E::Configs, E::Memory>, E::Error> {
    if mode == CandidateMode::Runtime
        && !effects.has_cache_lease()
        && let Some(directory) = directory
    {
        effects.acquire_cache_lease(directory).await?;
    }
    let configs = effects.convert_certificate_paths(configs).await?;
    let (configs, memory) = match mode {
        CandidateMode::Runtime => effects.bootstrap_rules(configs).await?,
        CandidateMode::Check => (configs, E::Memory::default()),
    };
    let snapshot = effects.has_memory_sources(&memory).then(|| configs.clone());
    let compiler_memory = (mode == CandidateMode::Runtime).then(|| memory.clone());
    Ok(CandidateInputs {
        configs,
        snapshot,
        memory,
        compiler_memory,
    })
}

pub trait Resources: Send {
    type Config: Send;
    type WireGuard: Send;
    type Certificates: Send;
    type Dns: Send;
    type Error: Send;

    fn prepare_wireguard(
        &mut self,
        config: &mut Self::Config,
    ) -> impl Future<Output = Result<Self::WireGuard, Self::Error>> + Send;

    fn prepare_certificates(
        &mut self,
        config: &mut Self::Config,
    ) -> impl Future<Output = Result<Self::Certificates, Self::Error>> + Send;
}

pub struct Prepared<E: Resources> {
    pub wireguard: E::WireGuard,
    pub dns: E::Dns,
    pub certificates: E::Certificates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsMemoryLimits {
    pub live: Option<usize>,
    pub candidate: Option<usize>,
}

pub trait ProcessCandidate: Resources {
    type TunEndpoints: Send;

    fn resolve_listener_bindings(
        &mut self,
        config: &mut Self::Config,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn collect_tun_endpoints(&mut self, config: &Self::Config) -> Self::TunEndpoints;

    fn refresh_catalog(&mut self, config: &mut Self::Config) -> Result<(), Self::Error>;

    fn check_interception(
        &mut self,
        config: &Self::Config,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Uses candidate settings and the existing live scope. The previous registry remains borrowed.
    fn prepare_candidate_dns(
        &mut self,
        config: &mut Self::Config,
        endpoints: Self::TunEndpoints,
    ) -> impl Future<Output = Result<Self::Dns, Self::Error>> + Send;

    fn dns_memory_limits(&mut self, config: &Self::Config) -> DnsMemoryLimits;

    fn with_dns_limit_advisory(
        &mut self,
        error: Self::Error,
        limits: DnsMemoryLimits,
    ) -> Self::Error;
}

/// Begins after early validation and leaves generation creation to the caller.
pub async fn prepare_process<E: ProcessCandidate>(
    effects: &mut E,
    config: &mut E::Config,
) -> Result<Prepared<E>, E::Error> {
    let wireguard = effects.prepare_wireguard(config).await?;
    effects.resolve_listener_bindings(config).await?;
    let endpoints = effects.collect_tun_endpoints(config);
    effects.refresh_catalog(config)?;
    effects.check_interception(config).await?;
    let dns = match effects.prepare_candidate_dns(config, endpoints).await {
        Ok(dns) => dns,
        Err(error) => {
            let limits = effects.dns_memory_limits(config);
            return Err(if limits.live == limits.candidate {
                error
            } else {
                effects.with_dns_limit_advisory(error, limits)
            });
        }
    };
    let certificates = effects.prepare_certificates(config).await?;
    Ok(Prepared {
        wireguard,
        dns,
        certificates,
    })
}

pub trait MobileInitial: Resources {
    type Reporter: Send;

    fn configure_own_scope(&mut self, config: &Self::Config) -> Result<(), Self::Error>;

    fn start_reporter(&mut self) -> Self::Reporter;

    /// Uses mobile's explicit DNS interception setting and its newly configured scope.
    fn prepare_mobile_dns(
        &mut self,
        config: &mut Self::Config,
    ) -> impl Future<Output = Result<Self::Dns, Self::Error>> + Send;
}

pub struct MobilePrepared<E: MobileInitial> {
    pub resources: Prepared<E>,
    pub reporter: E::Reporter,
}

/// The reporter is held across DNS preparation and released if preparation fails.
pub async fn prepare_mobile<E: MobileInitial>(
    effects: &mut E,
    config: &mut E::Config,
) -> Result<MobilePrepared<E>, E::Error> {
    let certificates = effects.prepare_certificates(config).await?;
    let wireguard = effects.prepare_wireguard(config).await?;
    effects.configure_own_scope(config)?;
    let reporter = effects.start_reporter();
    let dns = effects.prepare_mobile_dns(config).await?;
    Ok(MobilePrepared {
        resources: Prepared {
            wireguard,
            dns,
            certificates,
        },
        reporter,
    })
}

#[cfg(test)]
mod tests;
