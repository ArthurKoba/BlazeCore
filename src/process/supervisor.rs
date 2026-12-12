//! Process startup and configuration reload orchestration.

use std::{
    future::Future,
    io,
    path::{Path, PathBuf},
};

use blazecore_application::desktop_initial;
use tokio::sync::mpsc;

use crate::thread_util::WorkerCount;
use crate::{
    clash_api::ApiService, config, control::runtime::ControlService, desktop::NetworkSession,
    tcp::tcp_server::TcpListeners,
};

use super::reload_requests::{Outcome as ApiReloadOutcome, Request as ApiReload};
use super::{
    ConfigWatches, PreparedServers, ReloadSignal, RunningServers, ShutdownSignals,
    prepare_tracking, remote_rule_change, wait_with_reconciliation,
};

pub(super) struct RunOptions {
    pub(super) paths: Vec<String>,
    pub(super) no_reload: bool,
    pub(super) workers: WorkerCount,
    pub(super) browser: super::Dialer,
    pub(super) inherited_tun_fds: super::InheritedTunFds,
}

pub(super) async fn run(
    options: RunOptions,
    control: &mut Option<ControlService>,
    api: &mut Option<ApiService>,
    network: &mut NetworkSession,
    shutdown: &mut ShutdownSignals,
    reload: &mut ReloadSignal,
) -> io::Result<()> {
    let RunOptions {
        paths,
        no_reload,
        workers,
        browser,
        inherited_tun_fds,
    } = options;
    let resources = crate::resources::ResourceScope::new(config::GlobalLimits::default())?;
    crate::resources::designate_snapshot(&resources);
    let (change_tx, changes) = mpsc::channel(1);
    let (api_reload, api_requests) = mpsc::channel(1);
    let watches = ConfigWatches::new(&paths, change_tx, no_reload)?;
    let mut supervisor = Supervisor {
        paths,
        watches,
        changes,
        control,
        api,
        network,
        shutdown,
        reload,
        api_reload,
        api_requests,
        recovery: Recovery::default(),
        resources,
        workers,
        browser,
        egress: super::EgressSockets::Standalone,
        security: crate::tcp::tcp_server_handler_factory::ServerSecurity::new(std::sync::Arc::new(
            crate::clock::RuntimeClock::default(),
        )),
    };
    let Some(mut prepared) = supervisor.prepare_initial().await? else {
        return Ok(());
    };
    #[cfg(not(unix))]
    let _ = inherited_tun_fds;
    let mut running = RunningServers::default();
    #[cfg(unix)]
    running.use_inherited_tun_fds(inherited_tun_fds);
    if !supervisor
        .start_initial(&mut running, &mut prepared)
        .await?
    {
        return Ok(());
    }
    supervisor.supervise(&mut running, &mut prepared).await
}

struct Supervisor<'a> {
    paths: Vec<String>,
    watches: ConfigWatches,
    changes: mpsc::Receiver<()>,
    control: &'a mut Option<ControlService>,
    api: &'a mut Option<ApiService>,
    network: &'a mut NetworkSession,
    shutdown: &'a mut ShutdownSignals,
    reload: &'a mut ReloadSignal,
    api_reload: mpsc::Sender<ApiReload>,
    api_requests: mpsc::Receiver<ApiReload>,
    recovery: Recovery,
    resources: std::sync::Arc<crate::resources::ResourceScope>,
    egress: super::EgressSockets,
    security: crate::tcp::tcp_server_handler_factory::ServerSecurity,
    workers: WorkerCount,
    browser: super::Dialer,
}

enum WaitOutcome<T> {
    Shutdown,
    TunFailure(io::Error),
    Ready(T),
}

enum ReloadTrigger {
    Signal,
    Watch,
    Api(ApiReload),
    NetworkRecovery(u64),
}

#[derive(Default)]
struct Recovery {
    completed: u64,
    retry_at: Option<tokio::time::Instant>,
}

impl Recovery {
    async fn pending(&self, events: Option<tokio::sync::watch::Receiver<(bool, u64)>>) -> u64 {
        let Some(mut events) = events else {
            return std::future::pending().await;
        };
        if let Some(retry_at) = self.retry_at {
            tokio::time::sleep_until(retry_at).await;
        }
        let epoch = events
            .wait_for(|&(online, epoch)| online && epoch != self.completed)
            .await
            .ok()
            .map(|current| current.1);
        match epoch {
            Some(epoch) => epoch,
            None => std::future::pending().await,
        }
    }

    fn attempting(&mut self, trigger: &ReloadTrigger) {
        if matches!(trigger, ReloadTrigger::NetworkRecovery(_)) {
            self.retry_at = Some(tokio::time::Instant::now() + std::time::Duration::from_secs(2));
        }
    }

    fn complete(&mut self, trigger: &ReloadTrigger) {
        if let ReloadTrigger::NetworkRecovery(epoch) = *trigger {
            self.completed = epoch;
            self.retry_at = None;
        }
    }
}

impl ReloadTrigger {
    fn recovery_epoch(&self) -> Option<u64> {
        match *self {
            Self::NetworkRecovery(epoch) => Some(epoch),
            _ => None,
        }
    }

    fn notify(self, outcome: ApiReloadOutcome) {
        if let Self::Api(request) = self {
            let _ = request.reply.send(outcome);
        }
    }

    fn should_apply(&self, generation: Option<u64>) -> bool {
        match self {
            Self::Api(request) => {
                !request.reply.is_closed() && Some(request.expected_generation) == generation
            }
            _ => true,
        }
    }
}

enum ReloadActivation {
    Applied,
    Restored,
    Shutdown,
}

impl blazecore_application::runtime::StartupMonitor for ShutdownSignals {
    async fn shutdown_requested(&mut self) -> bool {
        use futures::FutureExt;
        tokio::task::unconstrained(self.recv())
            .now_or_never()
            .is_some()
    }
}

impl desktop_initial::Effects for Supervisor<'_> {
    type Configs = Vec<config::Config>;
    type Candidate = PreparedServers;
    type Error = io::Error;

    async fn load_configs_unless_shutdown(&mut self) -> io::Result<Option<Self::Configs>> {
        tokio::select! {
            biased;
            _ = self.shutdown.recv() => Ok(None),
            _result = config::load_config_files(&self.paths) => _result.map(Some),
        }
    }

    async fn prepare_network_session(&mut self, configs: &Self::Configs) -> io::Result<()> {
        let initial_factory = crate::tcp::chain_builder::ClientTransportFactory::new(
            &self.resources,
            self.workers,
            self.security.clock(),
            &self.egress,
        );
        *self.network = NetworkSession::prepare(configs, &initial_factory).await?;
        self.egress = self.network.egress();
        Ok(())
    }

    async fn prepare_tracked_candidate_unless_shutdown(
        &mut self,
        configs: Self::Configs,
    ) -> io::Result<Option<PreparedServers>> {
        let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
            self.watches.discovered(paths, recovery, root)
        };
        tokio::select! {
            biased;
            _ = self.shutdown.recv() => Ok(None),
            _result = prepare_tracking(
                &self.paths,
                configs,
                None,
                None,
                &mut discovered,
                self.control,
                super::PreparationServices {
                    browser: &self.browser,
                    network: self.network,
                    resources: &self.resources,
                    workers: self.workers,
                    security: &self.security,
                    egress: &self.egress,
                },
            ) => _result.map(Some),
        }
    }

    async fn prepare_and_attach_network(
        &mut self,
        _prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        self.network
            .prepare_native_wireguard(_prepared.validated.linux_wireguard.clone())
            .await?;
        #[cfg(windows)]
        self.network
            .prepare_native_wireguard(_prepared.validated.windows_wireguard.clone())
            .await?;
        self.network.prepare_network().await?;
        #[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
        {
            _prepared.capture = self.network.capture_attachment();
        }
        Ok(())
    }

    fn reserve_listeners(&mut self, prepared: &mut PreparedServers) -> io::Result<()> {
        prepared.tcp = TcpListeners::prepare_with_egress(
            &prepared.validated.configs,
            &TcpListeners::default(),
            &[],
            &prepared.egress,
        )?;
        Ok(())
    }

    fn activate_reload_watches(&mut self, prepared: &PreparedServers) {
        self.watches.activated(&prepared.validated.reload_files);
    }
}

impl Supervisor<'_> {
    async fn prepare_initial(&mut self) -> io::Result<Option<PreparedServers>> {
        desktop_initial::prepare(self).await
    }

    async fn start_initial(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<bool> {
        blazecore_application::runtime::before_workers(
            blazecore_domain::runtime::Mode::Initial,
            &mut super::ActivationEffects {
                control: self.control.as_ref(),
                api: Some(self.api),
                api_reload: Some(&self.api_reload),
                network: Some(self.network),
            },
            prepared,
            running,
        )
        .await
        .map_err(|failure| failure.error)?;
        let started = tokio::select! {
            biased;
            _ = self.shutdown.recv() => {
                running.shutdown_network(&[prepared], self.network, self.control.as_ref()).await?;
                return Ok(false);
            }
            _result = running.start(prepared) => _result,
        };
        if let Err(error) = started {
            let _ = running
                .shutdown_network(&[prepared], self.network, self.control.as_ref())
                .await;
            return Err(error);
        }
        let activation = blazecore_application::runtime::finish_initial(
            &mut super::ActivationEffects {
                control: self.control.as_ref(),
                api: Some(self.api),
                api_reload: Some(&self.api_reload),
                network: Some(self.network),
            },
            prepared,
            running,
            self.shutdown,
        )
        .await;
        match activation {
            Ok(true) => {
                #[cfg(unix)]
                running.commit_tun_descriptors(prepared);
                report_ready(io::stdout().lock());
                Ok(true)
            }
            Ok(false) => {
                running
                    .shutdown_network(&[prepared], self.network, self.control.as_ref())
                    .await?;
                Ok(false)
            }
            Err(failure) => {
                let cleanup = running
                    .shutdown_network(&[prepared], self.network, self.control.as_ref())
                    .await;
                use blazecore_domain::runtime::Step;
                let context = match failure.step {
                    Step::ResumeControl | Step::CommitReadiness => "controller activation failed",
                    Step::CheckTunWorkers => "TUN failed during startup",
                    _ => "managed network activation failed",
                };
                Err(io::Error::other(format!(
                    "{context}: {}; shutdown: {cleanup:?}",
                    failure.error,
                )))
            }
        }
    }

    async fn supervise(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        while let Some(trigger) = self.wait_to_reload(running, prepared).await? {
            if !trigger.should_apply(prepared.generation.as_ref().map(|generation| generation.id)) {
                trigger.notify(ApiReloadOutcome::Stale);
                continue;
            }
            self.recovery.attempting(&trigger);
            if !matches!(trigger, ReloadTrigger::NetworkRecovery(_)) {
                self.watches.refresh_for_reload(&mut self.changes);
            }
            let Some(candidate) = self
                .prepare_reload_candidate(running, prepared, &trigger)
                .await?
            else {
                return Ok(());
            };
            let mut candidate = match candidate {
                Ok(candidate) => candidate,
                Err(error) => {
                    eprintln!("Reload rejected; current servers retained: {error}");
                    trigger.notify(ApiReloadOutcome::Rejected);
                    continue;
                }
            };
            if let Err(error) =
                reserve_reload(prepared, &mut candidate, self.control.as_ref()).await
            {
                eprintln!("Reload rejected; current servers retained: {error}");
                trigger.notify(ApiReloadOutcome::Rejected);
                continue;
            }
            // Keep replacement state out of the supervisor's native stack frame.
            match Box::pin(self.activate_reload(
                running,
                prepared,
                &mut candidate,
                trigger.recovery_epoch(),
            ))
            .await?
            {
                ReloadActivation::Shutdown => return Ok(()),
                ReloadActivation::Restored => {
                    trigger.notify(ApiReloadOutcome::Rejected);
                    continue;
                }
                ReloadActivation::Applied => {}
            }
            #[cfg(unix)]
            running.commit_tun_descriptors(&candidate);
            self.watches.activated(&candidate.validated.reload_files);
            self.recovery.complete(&trigger);
            let mut retired = std::mem::replace(prepared, candidate);
            retired.certificates.shutdown().await;
            report_ready(io::stdout().lock());
            if let Some(generation) = &prepared.generation {
                trigger.notify(ApiReloadOutcome::Applied(generation.id));
            }
        }
        Ok(())
    }

    async fn wait_to_reload(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<Option<ReloadTrigger>> {
        let Self {
            shutdown,
            reload,
            watches,
            changes,
            api_requests,
            control,
            network,
            recovery,
            ..
        } = self;
        let reconnect = network.reconnect_events();
        let change = wait_with_reconciliation(
            reload_work(
                async {
                    tokio::select! {
                        biased;
                        _ = reload.recv() => ReloadTrigger::Signal,
                        Some(_request) = api_requests.recv() => ReloadTrigger::Api(_request),
                        _ = remote_rule_change(prepared) => ReloadTrigger::Signal,
                        _ = watches.changed(changes) => ReloadTrigger::Watch,
                        _epoch = recovery.pending(reconnect) => ReloadTrigger::NetworkRecovery(_epoch),
                    }
                },
                shutdown.recv(),
                running.tun_failure(),
            ),
            network,
        )
        .await;
        let Some(trigger) =
            finish_reload_wait(change, running, prepared, network, control.as_ref()).await?
        else {
            return Ok(None);
        };
        if !matches!(trigger, ReloadTrigger::Watch) {
            return Ok(Some(trigger));
        }
        let debounce = wait_with_reconciliation(
            reload_work(
                async {
                    tokio::select! {
                        biased;
                        _ = reload.recv() => {}
                        _ = watches.debounce(changes) => {}
                    }
                },
                shutdown.recv(),
                running.tun_failure(),
            ),
            network,
        )
        .await;
        finish_reload_wait(debounce, running, prepared, network, control.as_ref())
            .await
            .map(|complete| complete.map(|()| trigger))
    }

    async fn prepare_reload_candidate(
        &mut self,
        running: &mut RunningServers,
        prepared: &PreparedServers,
        trigger: &ReloadTrigger,
    ) -> io::Result<Option<io::Result<PreparedServers>>> {
        let configs = if matches!(trigger, ReloadTrigger::NetworkRecovery(_)) {
            // Recovery restores the last accepted configuration, even if a pending edit is invalid.
            prepared.accepted_configs.clone()
        } else {
            let Some(input) = self.read_reload_configs(running, prepared).await? else {
                return Ok(None);
            };
            match input {
                Ok(configs) => configs,
                Err(error) => return Ok(Some(Err(error))),
            }
        };
        let candidate = reload_work(
            Box::pin(prepare_reload(
                &self.paths,
                configs,
                &mut self.watches,
                prepared,
                self.control,
                self.network,
            )),
            self.shutdown.recv(),
            running.tun_failure(),
        )
        .await;
        let candidate = finish_reload_wait(
            Ok(candidate),
            running,
            prepared,
            self.network,
            self.control.as_ref(),
        )
        .await?;
        #[cfg(target_os = "linux")]
        let candidate = candidate.map(|result| {
            result.and_then(|candidate| {
                self.network
                    .validate_native_wireguard(candidate.validated.linux_wireguard.as_ref())?;
                Ok(candidate)
            })
        });
        #[cfg(windows)]
        let candidate = candidate.map(|result| {
            result.and_then(|candidate| {
                self.network
                    .validate_native_wireguard(candidate.validated.windows_wireguard.as_ref())?;
                Ok(candidate)
            })
        });
        Ok(candidate)
    }

    async fn read_reload_configs(
        &mut self,
        running: &mut RunningServers,
        prepared: &PreparedServers,
    ) -> io::Result<Option<io::Result<Vec<config::Config>>>> {
        // Reading a FIFO can outlive network changes. Keep reconciling without losing the read.
        let read = wait_with_reconciliation(
            reload_work(
                config::load_config_files(&self.paths),
                self.shutdown.recv(),
                running.tun_failure(),
            ),
            self.network,
        )
        .await;
        finish_reload_wait(read, running, prepared, self.network, self.control.as_ref()).await
    }

    async fn activate_reload(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
        candidate: &mut PreparedServers,
        recovery_epoch: Option<u64>,
    ) -> io::Result<ReloadActivation> {
        let replacement = blazecore_application::runtime::replace(
            &mut super::CancellableReplacement {
                effects: super::ReloadEffects {
                    control: self.control.as_ref(),
                    recovery_epoch,
                    #[cfg(any(target_os = "linux", windows))]
                    network: Some(self.network),
                },
                shutdown: self.shutdown,
            },
            prepared,
            candidate,
            running,
        )
        .await;
        use blazecore_domain::runtime::Replacement;
        match replacement {
            Replacement::Applied => Ok(ReloadActivation::Applied),
            Replacement::Cancelled => {
                running
                    .shutdown_network(&[prepared, candidate], self.network, self.control.as_ref())
                    .await?;
                Ok(ReloadActivation::Shutdown)
            }
            Replacement::Restored(error) => {
                eprintln!("Reload rejected; previous servers restored: {error}");
                Ok(ReloadActivation::Restored)
            }
            Replacement::RetirementFailed(error) => {
                let _ = running
                    .shutdown_network(&[prepared, candidate], self.network, self.control.as_ref())
                    .await;
                Err(error)
            }
            Replacement::Failed {
                activation,
                restoration,
            } => {
                let cleanup = running
                    .shutdown_network(&[prepared, candidate], self.network, self.control.as_ref())
                    .await;
                Err(io::Error::other(format!(
                    "Reload activation failed: {activation}; rollback failed: {restoration}; shutdown: {cleanup:?}"
                )))
            }
        }
    }
}

async fn reload_work<T>(
    work: impl Future<Output = T>,
    shutdown: impl Future<Output = ()>,
    tun_failure: impl Future<Output = io::Error>,
) -> WaitOutcome<T> {
    tokio::select! {
        biased;
        _ = shutdown => WaitOutcome::Shutdown,
        _error = tun_failure => WaitOutcome::TunFailure(_error),
        _result = work => WaitOutcome::Ready(_result),
    }
}

async fn finish_reload_wait<T>(
    outcome: io::Result<WaitOutcome<T>>,
    running: &mut RunningServers,
    prepared: &PreparedServers,
    network: &mut NetworkSession,
    control: Option<&ControlService>,
) -> io::Result<Option<T>> {
    match outcome {
        Ok(WaitOutcome::Shutdown) => {
            running
                .shutdown_network(&[prepared], network, control)
                .await?;
            Ok(None)
        }
        Ok(WaitOutcome::TunFailure(error)) => {
            let _ = running
                .shutdown_network(&[prepared], network, control)
                .await;
            Err(error)
        }
        Ok(WaitOutcome::Ready(result)) => Ok(Some(result)),
        Err(error) => {
            let cleanup = running
                .shutdown_network(&[prepared], network, control)
                .await;
            Err(io::Error::other(format!(
                "managed network changed: {error}; shutdown: {cleanup:?}"
            )))
        }
    }
}

async fn prepare_reload(
    paths: &[String],
    configs: Vec<config::Config>,
    watches: &mut ConfigWatches,
    prepared: &PreparedServers,
    control: &mut Option<ControlService>,
    network: &NetworkSession,
) -> io::Result<PreparedServers> {
    let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
        watches.discovered(paths, recovery, root)
    };
    prepare_tracking(
        paths,
        configs,
        Some(&prepared.dns),
        Some(prepared),
        &mut discovered,
        control,
        super::PreparationServices {
            browser: &prepared.browser,
            network,
            resources: &prepared.resources,
            workers: prepared.workers,
            security: &prepared.security,
            egress: &prepared.egress,
        },
    )
    .await
}

async fn reserve_reload(
    prepared: &mut PreparedServers,
    candidate: &mut PreparedServers,
    control: Option<&ControlService>,
) -> io::Result<()> {
    blazecore_application::runtime::reserve(
        &mut super::ReloadEffects {
            control,
            ..Default::default()
        },
        prepared,
        candidate,
        &mut RunningServers::default(),
    )
    .await
}

fn report_ready(mut output: impl io::Write) {
    if let Err(error) = output.write_all(b"Servers ready\n") {
        log::warn!("Could not report server readiness: {error}");
    }
}

#[cfg(test)]
mod output_tests {
    use super::*;

    struct ClosedPipe;

    impl io::Write for ClosedPipe {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_waits_for_a_live_underlay_and_retries_with_backoff() {
        use std::time::Duration;

        let mut recovery = Recovery::default();
        let (network, events) = tokio::sync::watch::channel((false, 1));
        let mut pending = Box::pin(recovery.pending(Some(events.clone())));
        assert!(futures::poll!(&mut pending).is_pending());
        network.send_replace((true, 2));
        assert_eq!(pending.await, 2);

        let trigger = ReloadTrigger::NetworkRecovery(2);
        recovery.attempting(&trigger);
        let mut retry = Box::pin(recovery.pending(Some(events.clone())));
        assert!(futures::poll!(&mut retry).is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(retry.await, 2);

        recovery.complete(&trigger);
        let mut pending = Box::pin(recovery.pending(Some(events)));
        assert!(futures::poll!(&mut pending).is_pending());
        network.send_replace((true, 3));
        assert_eq!(pending.await, 3);
    }

    #[test]
    fn ready_status_keeps_running_with_closed_stdout() {
        report_ready(ClosedPipe);

        let mut output = Vec::new();
        report_ready(&mut output);
        assert_eq!(output, b"Servers ready\n");
    }
}

#[cfg(all(unix, test))]
mod tests {
    use super::*;
    use futures::FutureExt;
    use std::{future, time::Duration};
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn reconciliation_keeps_pending_reload_input_open() {
        let (change, changes) = mpsc::channel(1);
        let (reconciled, mut acknowledgements) = mpsc::channel(1);
        let mut network = NetworkSession::with_test_events(changes, reconciled);
        let (started, mut start) = oneshot::channel();
        let (loaded, input) = oneshot::channel();
        let read = wait_with_reconciliation(
            reload_work(
                async {
                    started.send(()).unwrap();
                    input.await.unwrap()
                },
                future::pending(),
                future::pending(),
            ),
            &mut network,
        );
        tokio::pin!(read);
        assert!(read.as_mut().now_or_never().is_none());
        start.try_recv().unwrap();

        for _ in 0..2 {
            change.try_send(()).unwrap();
            assert!(read.as_mut().now_or_never().is_none());
            acknowledgements.try_recv().unwrap();
        }

        loaded.send("config").unwrap();
        assert!(matches!(read.await.unwrap(), WaitOutcome::Ready("config")));
    }

    #[tokio::test(start_paused = true)]
    async fn reconciliation_preserves_watch_debounce_deadline() {
        let (change, changes) = mpsc::channel(1);
        let (reconciled, mut acknowledgements) = mpsc::channel(1);
        let mut network = NetworkSession::with_test_events(changes, reconciled);
        let (watch, mut watches) = mpsc::channel(1);
        let mut config_watches = ConfigWatches::new(&[], watch, true).unwrap();
        let debounce = wait_with_reconciliation(
            reload_work(
                config_watches.debounce(&mut watches),
                future::pending(),
                future::pending(),
            ),
            &mut network,
        );
        tokio::pin!(debounce);
        assert!(debounce.as_mut().now_or_never().is_none());

        let half_delay = super::super::RELOAD_DEBOUNCE / 2;
        tokio::time::advance(half_delay).await;
        change.try_send(()).unwrap();
        assert!(debounce.as_mut().now_or_never().is_none());
        acknowledgements.try_recv().unwrap();

        tokio::time::advance(half_delay + Duration::from_millis(1)).await;
        assert!(matches!(
            debounce.as_mut().now_or_never(),
            Some(Ok(WaitOutcome::Ready(())))
        ));
    }

    #[tokio::test]
    async fn reload_work_prefers_shutdown_and_tun_failure_over_ready_input() {
        let failure = || io::Error::other("TUN stopped");
        assert!(matches!(
            reload_work(
                future::ready(()),
                future::ready(()),
                future::ready(failure()),
            )
            .await,
            WaitOutcome::Shutdown
        ));
        assert!(matches!(
            reload_work(
                future::ready(()),
                future::pending(),
                future::ready(failure()),
            )
            .await,
            WaitOutcome::TunFailure(_)
        ));
    }
}
