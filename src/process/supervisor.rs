//! Process startup and configuration reload orchestration.

use std::{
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
    resources: std::sync::Arc<crate::resources::ResourceScope>,
    egress: super::EgressSockets,
    security: crate::tcp::tcp_server_handler_factory::ServerSecurity,
    workers: WorkerCount,
    browser: super::Dialer,
}

enum Change {
    Shutdown,
    TunFailure(io::Error),
    Reload(ReloadTrigger),
}

enum ReloadTrigger {
    Signal,
    Watch,
    Api(ApiReload),
}

impl ReloadTrigger {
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
        self.network.prepare_network().await?;
        #[cfg(any(target_os = "linux", windows))]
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
                println!("Servers ready");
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
            self.watches.refresh_for_reload(&mut self.changes);
            let candidate = tokio::select! {
                biased;
                _ = self.shutdown.recv() => return running.shutdown_network(&[prepared], self.network, self.control.as_ref()).await,
                _error = running.tun_failure() => {
                    let _ = running.shutdown_network(&[prepared], self.network, self.control.as_ref()).await;
                    return Err(_error);
                },
                _result = Box::pin(prepare_reload(&self.paths, &mut self.watches, prepared, self.control, self.network)) => _result,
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
            match Box::pin(self.activate_reload(running, prepared, &mut candidate)).await? {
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
            let mut retired = std::mem::replace(prepared, candidate);
            retired.certificates.shutdown().await;
            println!("Servers ready");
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
            ..
        } = self;
        let change = wait_with_reconciliation(
            async {
                tokio::select! {
                    biased;
                    _ = shutdown.recv() => Change::Shutdown,
                    _error = running.tun_failure() => Change::TunFailure(_error),
                    _ = reload.recv() => Change::Reload(ReloadTrigger::Signal),
                    Some(_request) = api_requests.recv() => Change::Reload(ReloadTrigger::Api(_request)),
                    _ = remote_rule_change(prepared) => Change::Reload(ReloadTrigger::Signal),
                    _ = watches.changed(changes) => Change::Reload(ReloadTrigger::Watch),
                }
            },
            network,
        )
        .await;
        let trigger = match change {
            Ok(Change::Shutdown) => {
                running
                    .shutdown_network(&[prepared], network, control.as_ref())
                    .await?;
                return Ok(None);
            }
            Ok(Change::TunFailure(error)) => {
                let _ = running
                    .shutdown_network(&[prepared], network, control.as_ref())
                    .await;
                return Err(error);
            }
            Ok(Change::Reload(trigger)) => trigger,
            Err(error) => {
                let cleanup = running
                    .shutdown_network(&[prepared], network, control.as_ref())
                    .await;
                return Err(io::Error::other(format!(
                    "managed network changed: {error}; shutdown: {cleanup:?}"
                )));
            }
        };
        if matches!(trigger, ReloadTrigger::Watch) {
            tokio::select! {
                biased;
                _ = shutdown.recv() => {
                    running.shutdown_network(&[prepared], network, control.as_ref()).await?;
                    return Ok(None);
                },
                _error = running.tun_failure() => {
                    let _ = running.shutdown_network(&[prepared], network, control.as_ref()).await;
                    return Err(_error);
                },
                _ = reload.recv() => {}
                _ = watches.debounce(changes) => {}
            }
        }
        Ok(Some(trigger))
    }

    async fn activate_reload(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
        candidate: &mut PreparedServers,
    ) -> io::Result<ReloadActivation> {
        let replacement = blazecore_application::runtime::replace(
            &mut super::CancellableReplacement {
                effects: super::ReloadEffects {
                    control: self.control.as_ref(),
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

async fn prepare_reload(
    paths: &[String],
    watches: &mut ConfigWatches,
    prepared: &PreparedServers,
    control: &mut Option<ControlService>,
    network: &NetworkSession,
) -> io::Result<PreparedServers> {
    let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
        watches.discovered(paths, recovery, root)
    };
    let configs = config::load_config_files(paths).await?;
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
        &mut super::ReloadEffects { control },
        prepared,
        candidate,
        &mut RunningServers::default(),
    )
    .await
}
