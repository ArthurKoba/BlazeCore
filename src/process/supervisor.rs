//! Process startup and configuration reload orchestration.

use std::{
    io,
    path::{Path, PathBuf},
};

use tokio::sync::mpsc;

use crate::{
    clash_api::ApiService, config, control::runtime::ControlService, desktop::NetworkSession,
    tcp::tcp_server::TcpListeners,
};

use super::{
    ConfigWatches, PreparedServers, ReloadSignal, RunningServers, ShutdownSignals,
    prepare_tracking, remote_rule_change, wait_with_reconciliation,
};

pub(super) async fn run(
    paths: Vec<String>,
    no_reload: bool,
    control: &mut Option<ControlService>,
    api: &mut Option<ApiService>,
    network: &mut NetworkSession,
    shutdown: &mut ShutdownSignals,
    reload: &mut ReloadSignal,
) -> io::Result<()> {
    let (change_tx, changes) = mpsc::channel(1);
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
    };
    let Some(mut prepared) = supervisor.prepare_initial().await? else {
        return Ok(());
    };
    let mut running = RunningServers::default();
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
}

enum Change {
    Shutdown,
    TunFailure(io::Error),
    Reload { debounce: bool },
}

enum ReloadActivation {
    Applied,
    Restored,
    Shutdown,
}

impl Supervisor<'_> {
    async fn prepare_initial(&mut self) -> io::Result<Option<PreparedServers>> {
        let configs = tokio::select! {
            biased;
            _ = self.shutdown.recv() => return Ok(None),
            result = config::load_config_files(&self.paths) => result?,
        };
        *self.network = NetworkSession::prepare(&configs).await?;
        let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
            self.watches.discovered(paths, recovery, root)
        };
        let mut prepared = tokio::select! {
            biased;
            _ = self.shutdown.recv() => return Ok(None),
            result = prepare_tracking(&self.paths, configs, None, None, &mut discovered, self.control, self.network) => result?,
        };
        self.network.prepare_network().await?;
        #[cfg(target_os = "linux")]
        {
            prepared.managed = self.network.ingress();
        }
        #[cfg(windows)]
        {
            prepared.managed = self.network.windows_device();
        }
        prepared.tcp =
            TcpListeners::prepare(&prepared.validated.configs, &TcpListeners::default(), &[])?;
        self.watches.activated(&prepared.validated.reload_files);
        Ok(Some(prepared))
    }

    async fn start_initial(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<bool> {
        self.publish_initial_generation(prepared).await?;
        let started = tokio::select! {
            biased;
            _ = self.shutdown.recv() => {
                running.shutdown_network(&[prepared], self.network).await?;
                return Ok(false);
            }
            result = running.start(prepared) => result,
        };
        if let Err(error) = started {
            let _ = running.shutdown_network(&[prepared], self.network).await;
            return Err(error);
        }
        if let Some(control) = self.control.as_ref()
            && let Err(error) = control.runtime.resume().await
        {
            let cleanup = running.shutdown_network(&[prepared], self.network).await;
            return Err(io::Error::other(format!(
                "controller activation failed: {error}; shutdown: {cleanup:?}"
            )));
        }
        prepared.certificates.start().await;
        prepared.tcp.activate();
        if let Err(error) = self.network.activate().await {
            let cleanup = running.shutdown_network(&[prepared], self.network).await;
            return Err(io::Error::other(format!(
                "managed network activation failed: {error}; shutdown: {cleanup:?}"
            )));
        }
        println!("Servers ready");
        Ok(true)
    }

    async fn publish_initial_generation(&mut self, prepared: &PreparedServers) -> io::Result<()> {
        let (Some(control), Some(generation)) =
            (self.control.as_ref(), prepared.generation.as_ref())
        else {
            return Ok(());
        };
        control.runtime.begin_activation(generation).await?;
        control.runtime.publish(generation.clone()).await?;
        if !control.runtime.config.listeners.is_empty() {
            *self.api = Some(ApiService::start(control.runtime.clone()).await?);
        }
        Ok(())
    }

    async fn supervise(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        while self.wait_to_reload(running, prepared).await? {
            self.watches.refresh_for_reload(&mut self.changes);
            let candidate = tokio::select! {
                biased;
                _ = self.shutdown.recv() => return running.shutdown_network(&[prepared], self.network).await,
                error = running.tun_failure() => {
                    let _ = running.shutdown_network(&[prepared], self.network).await;
                    return Err(error);
                },
                result = prepare_reload(&self.paths, &mut self.watches, prepared, self.control, self.network) => result,
            };
            let mut candidate = match candidate {
                Ok(candidate) => candidate,
                Err(error) => {
                    eprintln!("Reload rejected; current servers retained: {error}");
                    continue;
                }
            };
            if let Err(error) =
                reserve_reload(prepared, &mut candidate, self.control.as_ref()).await
            {
                eprintln!("Reload rejected; current servers retained: {error}");
                continue;
            }
            match self
                .activate_reload(running, prepared, &mut candidate)
                .await?
            {
                ReloadActivation::Shutdown => return Ok(()),
                ReloadActivation::Restored => continue,
                ReloadActivation::Applied => {}
            }
            self.watches.activated(&candidate.validated.reload_files);
            let mut retired = std::mem::replace(prepared, candidate);
            retired.certificates.shutdown().await;
            println!("Servers ready");
        }
        Ok(())
    }

    async fn wait_to_reload(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<bool> {
        let Self {
            shutdown,
            reload,
            watches,
            changes,
            network,
            ..
        } = self;
        let change = wait_with_reconciliation(
            async {
                tokio::select! {
                    biased;
                    _ = shutdown.recv() => Change::Shutdown,
                    error = running.tun_failure() => Change::TunFailure(error),
                    _ = reload.recv() => Change::Reload { debounce: false },
                    _ = remote_rule_change(prepared) => Change::Reload { debounce: false },
                    _ = watches.changed(changes) => Change::Reload { debounce: true },
                }
            },
            network,
        )
        .await;
        let debounce = match change {
            Ok(Change::Shutdown) => {
                running.shutdown_network(&[prepared], network).await?;
                return Ok(false);
            }
            Ok(Change::TunFailure(error)) => {
                let _ = running.shutdown_network(&[prepared], network).await;
                return Err(error);
            }
            Ok(Change::Reload { debounce }) => debounce,
            Err(error) => {
                let cleanup = running.shutdown_network(&[prepared], network).await;
                return Err(io::Error::other(format!(
                    "managed network changed: {error}; shutdown: {cleanup:?}"
                )));
            }
        };
        if debounce {
            tokio::select! {
                biased;
                _ = shutdown.recv() => {
                    running.shutdown_network(&[prepared], network).await?;
                    return Ok(false);
                },
                error = running.tun_failure() => {
                    let _ = running.shutdown_network(&[prepared], network).await;
                    return Err(error);
                },
                _ = reload.recv() => {}
                _ = watches.debounce(changes) => {}
            }
        }
        Ok(true)
    }

    async fn activate_reload(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
        candidate: &mut PreparedServers,
    ) -> io::Result<ReloadActivation> {
        let retirement = retire_previous(running, prepared, candidate);
        let retired = tokio::select! {
            biased;
            _ = self.shutdown.recv() => {
                running.shutdown_network(&[prepared, candidate], self.network).await?;
                return Ok(ReloadActivation::Shutdown);
            }
            result = retirement => result,
        };
        if let Err(error) = retired {
            let _ = running
                .shutdown_network(&[prepared, candidate], self.network)
                .await;
            return Err(error);
        }
        let activated = tokio::select! {
            biased;
            _ = self.shutdown.recv() => {
                running.shutdown_network(&[prepared, candidate], self.network).await?;
                return Ok(ReloadActivation::Shutdown);
            }
            result = running.activate(candidate, self.control.as_ref()) => result,
        };
        let Err(error) = activated else {
            return Ok(ReloadActivation::Applied);
        };
        let rollback = tokio::select! {
            biased;
            _ = self.shutdown.recv() => {
                running.shutdown_network(&[prepared, candidate], self.network).await?;
                return Ok(ReloadActivation::Shutdown);
            }
            result = running.rollback(prepared, candidate, self.control.as_ref()) => result,
        };
        if let Err(rollback) = rollback {
            let cleanup = running
                .shutdown_network(&[prepared, candidate], self.network)
                .await;
            return Err(io::Error::other(format!(
                "Reload activation failed: {error}; rollback failed: {rollback}; shutdown: {cleanup:?}"
            )));
        }
        eprintln!("Reload rejected; previous servers restored: {error}");
        Ok(ReloadActivation::Restored)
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
        network,
    )
    .await
}

async fn retire_previous(
    running: &mut RunningServers,
    prepared: &mut PreparedServers,
    candidate: &PreparedServers,
) -> io::Result<()> {
    running.stop().await;
    prepared.tcp.retain_shared(&candidate.tcp);
    prepared
        .certificates
        .retire_unused(&candidate.certificates)
        .await;
    if let Err(error) = prepared.dns.checkpoint().await {
        log::warn!("Reload Fake DNS checkpoint failed; continuing reload: {error}");
    }
    running.quic_retirements.wait().await
}

async fn reserve_reload(
    prepared: &PreparedServers,
    candidate: &mut PreparedServers,
    control: Option<&ControlService>,
) -> io::Result<()> {
    candidate.tcp = TcpListeners::prepare(
        &candidate.validated.configs,
        &prepared.tcp,
        &prepared.certificates.listener_addresses(),
    )?;
    if let (Some(control), Some(generation)) = (control, candidate.generation.as_ref()) {
        control.runtime.begin_activation(generation).await?;
    }
    Ok(())
}
