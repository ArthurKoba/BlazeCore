//! Runtime-scoped HTTPS evidence for an explicitly configured Direct route.
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use blazecore_application::outbound_selection::{Retry, Selection, Winner};
use blazecore_domain::anti_dpi::{Strategy, UdpProfiles};
use blazecore_domain::endpoint::DirectIpFamily;
use tokio::sync::{Mutex, Semaphore};
use tokio::time::{Instant, timeout};

use crate::address::{NetLocation, ResolvedLocation};
use crate::anti_dpi::TcpPrefix;
use crate::async_stream::AsyncMessageStream;
use crate::control::connection_notes::{ConnectionNotes, Phase};
use crate::control::flows::{AutoSelection, AutoSelectionOutcome};
use crate::resolver::Resolver;
use crate::resources::{NetworkCheckpoint, ResourceScope};
use crate::sniff::QuicVersion;
use crate::socket_util::EgressSockets;
use crate::tcp::tcp_handler::TcpClientSetupResult;

mod probe;
mod quic;

const ROUND_BUDGET: Duration = Duration::from_secs(6);
const ATTEMPT_BUDGET: Duration = Duration::from_millis(1200);
const MAX_PARTICIPANTS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ProbeTransport {
    #[default]
    Https,
    Http3,
}

impl ProbeTransport {
    pub(crate) fn is_https(&self) -> bool {
        *self == Self::Https
    }
}

#[derive(Debug)]
pub(crate) struct ProbePlan {
    url: url::Url,
    target: NetLocation,
    tls: Arc<rustls::ClientConfig>,
    candidates: Vec<NamedProfile>,
    fallback: Option<NamedProfile>,
    transport: ProbeTransport,
    quic_version: QuicVersion,
}

#[derive(Debug, Clone)]
pub(crate) struct NamedProfile {
    pub(crate) name: Arc<str>,
    pub(crate) strategy: Strategy,
}

impl ProbePlan {
    pub(crate) fn new(
        url: url::Url,
        target: NetLocation,
        tls: rustls::ClientConfig,
        candidates: Vec<NamedProfile>,
        fallback: Option<NamedProfile>,
        transport: ProbeTransport,
        quic_version: QuicVersion,
    ) -> Self {
        Self {
            url,
            target,
            tls: Arc::new(tls),
            candidates,
            fallback,
            transport,
            quic_version,
        }
    }

    fn matches(&self, target: &NetLocation) -> bool {
        if self.target.port() != target.port() {
            return false;
        }
        match (
            self.target.address().hostname(),
            target.address().hostname(),
        ) {
            (Some(expected), Some(actual)) => matches_host(expected, actual),
            _ => self.target.address() == target.address(),
        }
    }
}

enum Choice {
    Verified(Winner<SocketAddr>),
    Fallback(SocketAddr),
}

pub(crate) struct SelectedProfile<'a, S> {
    pub target: ResolvedLocation,
    pub strategy: S,
    pub checkpoint: NetworkCheckpoint,
    pub selection: SelectionRecord<'a>,
}

#[derive(Clone, Copy)]
pub(crate) struct SelectionRecord<'a> {
    profile: &'a Arc<str>,
    outcome: AutoSelectionOutcome,
}

impl SelectionRecord<'_> {
    pub(crate) fn for_tracking(self) -> AutoSelection {
        AutoSelection {
            profile: Arc::clone(self.profile),
            outcome: self.outcome,
        }
    }
}

#[derive(Default)]
struct CachedSelection {
    network: NetworkCheckpoint,
    entries: Selection<SocketAddr>,
}

impl CachedSelection {
    fn for_network(&mut self, network: NetworkCheckpoint) -> &mut Selection<SocketAddr> {
        if self.network != network {
            self.network = network;
            self.entries = Selection::default();
        }
        &mut self.entries
    }
}

pub(crate) struct AutoProfile {
    plan: Arc<ProbePlan>,
    selection: Mutex<CachedSelection>,
    participants: Semaphore,
    resources: Arc<ResourceScope>,
    egress: EgressSockets,
}

impl AutoProfile {
    pub(crate) fn new(
        plan: Arc<ProbePlan>,
        resources: Arc<ResourceScope>,
        egress: EgressSockets,
    ) -> Self {
        Self {
            plan,
            selection: Mutex::default(),
            participants: Semaphore::new(MAX_PARTICIPANTS),
            resources,
            egress,
        }
    }

    pub(crate) fn transport(&self) -> ProbeTransport {
        self.plan.transport
    }

    pub(crate) fn quic_target(&self) -> Option<(&NetLocation, QuicVersion)> {
        (self.transport() == ProbeTransport::Http3)
            .then_some((&self.plan.target, self.plan.quic_version))
    }

    pub(crate) async fn connect_current<T>(
        &self,
        checkpoint: NetworkCheckpoint,
        dial: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        self.resources
            .network_revision()
            .while_current(checkpoint, dial)
            .await?
    }

    pub(crate) fn check_client_hello(&self, prefix: &TcpPrefix<'_>) -> io::Result<()> {
        if prefix.tls.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "anti_dpi_auto requires a validated TLS ClientHello",
            ));
        }
        if let Some(expected) = self.plan.target.address().hostname()
            && !crate::sniff::client_hello_server_name(prefix.bytes)
                .is_some_and(|actual| matches_host(expected, &actual))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TLS server name does not match the configured anti_dpi_auto authority",
            ));
        }
        Ok(())
    }

    pub(crate) async fn select_tcp<F, D>(
        &self,
        target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
        family: Option<DirectIpFamily>,
        notes: Option<&ConnectionNotes>,
        dial: D,
    ) -> io::Result<SelectedProfile<'_, &Strategy>>
    where
        F: Future<Output = io::Result<TcpClientSetupResult>>,
        D: Fn(ResolvedLocation) -> F,
    {
        if self.transport() != ProbeTransport::Https {
            return Err(wrong_transport());
        }
        self.select(target, resolver, family, notes, |strategy, target| {
            probe::request(&self.plan, strategy, dial(target))
        })
        .await
    }

    pub(crate) async fn select_udp<F, D>(
        &self,
        target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
        family: Option<DirectIpFamily>,
        info: &crate::control::flows::FlowInfo,
        dial: D,
    ) -> io::Result<SelectedProfile<'_, UdpProfiles>>
    where
        F: Future<Output = io::Result<Box<dyn AsyncMessageStream>>>,
        D: Fn(ResolvedLocation, UdpProfiles) -> F,
    {
        if self.transport() != ProbeTransport::Http3
            || info.sniff_protocol != Some(crate::rules::Protocol::Quic)
        {
            return Err(wrong_transport());
        }
        let selected = self
            .select(
                target,
                resolver,
                family,
                info.notes.as_deref(),
                |strategy, target| {
                    let pinned = target.resolved_addr().expect("resolved probe target");
                    let profile = as_udp(&strategy);
                    Box::pin(quic::request(
                        &self.plan,
                        pinned,
                        profile,
                        dial(target, profile),
                    ))
                },
            )
            .await?;
        Ok(SelectedProfile {
            target: selected.target,
            strategy: as_udp(selected.strategy),
            checkpoint: selected.checkpoint,
            selection: selected.selection,
        })
    }

    async fn select<F, V>(
        &self,
        mut target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
        family: Option<DirectIpFamily>,
        notes: Option<&ConnectionNotes>,
        verify: V,
    ) -> io::Result<SelectedProfile<'_, &Strategy>>
    where
        F: Future<Output = io::Result<()>>,
        V: Fn(Strategy, ResolvedLocation) -> F,
    {
        if !self.plan.matches(target.location()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination is outside the configured anti_dpi_auto authority",
            ));
        }
        let _participant = self.participants.try_acquire().map_err(|_| probes_busy())?;
        let network = self.resources.network_revision();
        let checkpoint = network.checkpoint();
        let selected = match network
            .while_current(
                checkpoint,
                timeout(
                    ROUND_BUDGET,
                    self.select_inner(&target, resolver, family, notes, checkpoint, verify),
                ),
            )
            .await
        {
            Ok(Ok(result)) => result,
            Err(error) => Err(error),
            Ok(Err(_)) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "anti_dpi_auto selection timed out",
            )),
        };
        let choice = match selected {
            Ok(choice) => choice,
            Err(error) => {
                note(
                    notes,
                    format_args!("anti_dpi_auto failed ({:?})", error.kind()),
                );
                return Err(error);
            }
        };
        let (address, profile, outcome) = self.chosen_profile(choice, notes);
        target.set_resolved(address);
        Ok(SelectedProfile {
            target,
            strategy: &profile.strategy,
            checkpoint,
            selection: SelectionRecord {
                profile: &profile.name,
                outcome,
            },
        })
    }

    fn chosen_profile(
        &self,
        choice: Choice,
        notes: Option<&ConnectionNotes>,
    ) -> (SocketAddr, &NamedProfile, AutoSelectionOutcome) {
        match choice {
            Choice::Verified(winner) => {
                let profile = &self.plan.candidates[winner.index];
                note(
                    notes,
                    format_args!(
                        "anti_dpi_auto selected candidate {} ({})",
                        winner.index + 1,
                        crate::anti_dpi::strategy_kind(profile.strategy)
                    ),
                );
                (winner.address, profile, AutoSelectionOutcome::Verified)
            }
            Choice::Fallback(address) => {
                let profile = self.plan.fallback.as_ref().expect("configured fallback");
                note(
                    notes,
                    format_args!(
                        "anti_dpi_auto candidates exhausted; applying explicit fallback ({})",
                        crate::anti_dpi::strategy_kind(profile.strategy)
                    ),
                );
                (address, profile, AutoSelectionOutcome::Fallback)
            }
        }
    }

    async fn select_inner<F, V>(
        &self,
        target: &ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
        family: Option<DirectIpFamily>,
        notes: Option<&ConnectionNotes>,
        checkpoint: NetworkCheckpoint,
        verify: V,
    ) -> io::Result<Choice>
    where
        F: Future<Output = io::Result<()>>,
        V: Fn(Strategy, ResolvedLocation) -> F,
    {
        let mut cached = self.selection.lock().await;
        let selection = cached.for_network(checkpoint);
        let now = Instant::now().into_std();
        let retry = selection.retry(now);
        if matches!(retry, Some(Retry::Hold)) {
            return Err(no_winner());
        }
        // An interrupted resolution cannot create a fallback record.
        if retry.is_none() {
            selection.defer_retry(now);
        }
        let addresses = match self.eligible_addresses(resolver, target, family).await {
            Ok(addresses) => addresses,
            Err(error) => {
                selection.defer_retry(Instant::now().into_std());
                return Err(error);
            }
        };
        let now = Instant::now().into_std();
        if let Some(winner) = selection.winner(&addresses, now) {
            selection.clear_retry();
            return Ok(Choice::Verified(winner));
        }
        if let Some(Retry::Exhausted(address)) = selection.retry(now)
            && addresses.contains(&address)
        {
            return self.fallback(address);
        }
        selection.clear_retry();
        self.run_candidates(selection, addresses[0], notes, checkpoint, verify)
            .await
    }

    async fn eligible_addresses(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
        family: Option<DirectIpFamily>,
    ) -> io::Result<Vec<SocketAddr>> {
        if self.transport() == ProbeTransport::Http3 {
            let peer = self
                .egress
                .resolve_direct_udp_peer(
                    resolver,
                    target.location(),
                    target.resolved_addr(),
                    family,
                )
                .await?;
            return Ok(vec![peer]);
        }
        self.egress
            .resolve_tcp_candidates(resolver, target, family)
            .await
    }

    async fn run_candidates<F, V>(
        &self,
        selection: &mut Selection<SocketAddr>,
        address: SocketAddr,
        notes: Option<&ConnectionNotes>,
        checkpoint: NetworkCheckpoint,
        verify: V,
    ) -> io::Result<Choice>
    where
        F: Future<Output = io::Result<()>>,
        V: Fn(Strategy, ResolvedLocation) -> F,
    {
        let _slot = self
            .resources
            .try_outbound_probe()
            .ok_or_else(probes_busy)?;
        note(notes, format_args!("anti_dpi_auto verification pending"));
        selection.defer_retry(Instant::now().into_std());
        let mut target = ResolvedLocation::new(self.plan.target.clone());
        target.set_resolved(address);
        let mut attempted = false;
        for (index, profile) in self.plan.candidates.iter().enumerate() {
            match timeout(ATTEMPT_BUDGET, verify(profile.strategy, target.clone())).await {
                Ok(Ok(())) => {
                    let winner = Winner { address, index };
                    self.publish(checkpoint, selection, |selection, now| {
                        selection.record_success(winner, now)
                    })?;
                    return Ok(Choice::Verified(winner));
                }
                Ok(Err(error)) if skipped_before_dial(&error) => {}
                Ok(Err(error)) if !is_exhaustible(&error) => {
                    selection.defer_retry(Instant::now().into_std());
                    return Err(error);
                }
                Ok(Err(_)) | Err(_) => attempted = true,
            }
        }
        if !attempted {
            selection.defer_retry(Instant::now().into_std());
            return Err(no_winner());
        }
        self.publish(checkpoint, selection, |selection, now| {
            selection.record_exhaustion(address, now)
        })?;
        self.fallback(address)
    }

    fn publish(
        &self,
        checkpoint: NetworkCheckpoint,
        selection: &mut Selection<SocketAddr>,
        record: impl FnOnce(&mut Selection<SocketAddr>, std::time::Instant),
    ) -> io::Result<()> {
        self.resources
            .network_revision()
            .if_current(checkpoint, || {
                if checkpoint.cacheable() {
                    record(selection, Instant::now().into_std());
                } else {
                    selection.clear_retry();
                }
            })
    }

    fn fallback(&self, address: SocketAddr) -> io::Result<Choice> {
        self.plan
            .fallback
            .as_ref()
            .map(|_| Choice::Fallback(address))
            .ok_or_else(no_winner)
    }
}

#[derive(Debug)]
enum IncompatibleCandidate {
    BeforeDial,
    AfterDial(&'static str),
}

impl std::fmt::Display for IncompatibleCandidate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BeforeDial => {
                formatter.write_str("profile does not apply to the probe TLS ClientHello")
            }
            Self::AfterDial(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for IncompatibleCandidate {}

fn incompatible(message: &'static str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        IncompatibleCandidate::AfterDial(message),
    )
}

fn skipped_before_dial(error: &io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<IncompatibleCandidate>()),
        Some(IncompatibleCandidate::BeforeDial)
    )
}

fn is_exhaustible(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
    ) {
        return true;
    }
    error.get_ref().is_some_and(|cause| {
        cause.is::<IncompatibleCandidate>()
            || matches!(
                cause.downcast_ref::<quinn::ConnectionError>(),
                Some(quinn::ConnectionError::TimedOut | quinn::ConnectionError::Reset)
            )
    })
}

fn matches_host(expected: &str, actual: &str) -> bool {
    crate::rules::domain::normalize(actual).is_ok_and(|normalized| normalized == expected)
}

fn as_udp(strategy: &Strategy) -> UdpProfiles {
    let Strategy::Datagram(strategy) = *strategy else {
        unreachable!("configured QUIC profile")
    };
    UdpProfiles::Fixed(strategy)
}

fn wrong_transport() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "flow transport does not match the configured anti_dpi_auto transport",
    )
}

fn note(notes: Option<&ConnectionNotes>, message: std::fmt::Arguments<'_>) {
    if let Some(notes) = notes {
        notes.event(Phase::Dial, message);
    }
}

fn probes_busy() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "anti_dpi_auto probe capacity is busy",
    )
}

fn no_winner() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "anti_dpi_auto has no verified profile",
    )
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, future::ready};

    use blazecore_domain::anti_dpi::{StreamStrategy, TlsRecordVersion};

    use super::*;

    #[derive(Debug)]
    struct NoResolution;

    impl Resolver for NoResolution {
        fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
            panic!("a pinned auto-profile target must not need DNS")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn automatic_profile_cache_reprobes_at_success_and_exhaustion_deadlines() {
        let address: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let location = NetLocation::from_ip_addr(address.ip(), address.port());
        let target = ResolvedLocation::with_resolved(location.clone(), address);
        let primary = Strategy::Stream(StreamStrategy::TlsClientHelloRecordVersion(
            TlsRecordVersion::Tls12,
        ));
        let rescue = Strategy::Stream(StreamStrategy::TlsClientHelloRecordVersion(
            TlsRecordVersion::Tls10,
        ));
        let plan = Arc::new(ProbePlan::new(
            "https://127.0.0.1/probe".parse().unwrap(),
            location,
            crate::anti_dpi_probe::probe_tls_config(None).unwrap(),
            vec![NamedProfile {
                name: "primary".into(),
                strategy: primary,
            }],
            Some(NamedProfile {
                name: "rescue".into(),
                strategy: rescue,
            }),
            ProbeTransport::Https,
            QuicVersion::default(),
        ));
        let resources = crate::resources::test_support::new_scope(Default::default());
        resources.network_revision().monitor_started();
        let checkpoint = resources.network_revision().checkpoint();
        let profile = AutoProfile::new(plan, resources, EgressSockets::Standalone);
        let resolver: Arc<dyn Resolver> = Arc::new(NoResolution);
        let attempts = Cell::new(0);
        let verify = |strategy: Strategy, candidate: ResolvedLocation| {
            assert_eq!(strategy, primary);
            assert_eq!(candidate.resolved_addr(), Some(address));
            let number = attempts.get() + 1;
            attempts.set(number);
            ready(match number {
                1 | 3 => Ok(()),
                2 => Err(incompatible("probe did not receive a successful response")),
                _ => panic!("unexpected probe attempt {number}"),
            })
        };

        use AutoSelectionOutcome::{Fallback, Verified};
        let tick = Duration::from_millis(1);
        let steps = [
            (Duration::ZERO, "primary", primary, Verified, 1),
            (
                Duration::from_secs(300) - tick,
                "primary",
                primary,
                Verified,
                1,
            ),
            (tick, "rescue", rescue, Fallback, 2),
            (
                Duration::from_secs(10) - tick,
                "rescue",
                rescue,
                Fallback,
                2,
            ),
            (tick, "primary", primary, Verified, 3),
        ];
        for (elapsed, name, strategy, outcome, expected_attempts) in steps {
            tokio::time::advance(elapsed).await;
            let selected = profile
                .select(target.clone(), &resolver, None, None, verify)
                .await
                .unwrap();
            assert_eq!(selected.checkpoint, checkpoint);
            assert_eq!(selected.target.resolved_addr(), Some(address));
            assert_eq!(selected.selection.profile.as_ref(), name);
            assert!(
                matches!(
                    (selected.selection.outcome, outcome),
                    (Verified, Verified) | (Fallback, Fallback)
                ),
                "expected {outcome:?}, got {:?}",
                selected.selection.outcome
            );
            assert_eq!(*selected.strategy, strategy);
            assert_eq!(attempts.get(), expected_attempts);
        }
    }
}
