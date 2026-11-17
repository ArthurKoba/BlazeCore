#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(crate) use windows::{WindowsTunDevice, run_tun_service};

#[cfg(target_os = "linux")]
pub(crate) const MANAGED_STATE_DIRECTORY: &str = "/run/blazecore";

use std::io;

#[derive(Default)]
pub(crate) struct NetworkSession {
    #[cfg(target_os = "linux")]
    session: Option<linux::Session>,
    #[cfg(windows)]
    session: Option<windows::Session>,
    #[cfg(test)]
    test_events: Option<(
        tokio::sync::mpsc::Receiver<()>,
        tokio::sync::mpsc::Sender<()>,
    )>,
}

impl NetworkSession {
    pub(crate) async fn prepare(configs: &[crate::config::Config]) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            if let Some(spec) = linux::Spec::from_configs(configs)? {
                return Ok(Self {
                    session: Some(linux::Session::prepare(spec).await?),
                    #[cfg(test)]
                    test_events: None,
                });
            }
        }
        #[cfg(windows)]
        if let Some(session) = windows::Session::prepare(configs).await? {
            return Ok(Self {
                session: Some(session),
                #[cfg(test)]
                test_events: None,
            });
        }
        let _ = configs;
        Ok(Self::default())
    }

    pub(crate) fn validate(&self, configs: &[crate::config::ResolvedConfig]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        match &self.session {
            Some(session) => return session.validate(configs),
            None if linux::Spec::from_resolved_configs(configs)?.is_some() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "enabling managed TUN requires a restart",
                ));
            }
            _ => {}
        }
        #[cfg(windows)]
        match &self.session {
            Some(session) => return session.validate(configs),
            None if windows::Session::validate_config(configs)? => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "enabling managed TUN requires a restart",
                ));
            }
            _ => {}
        }
        let _ = configs;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn ingress(&self) -> Option<std::sync::Arc<linux::Ingress>> {
        self.session.as_ref().and_then(linux::Session::ingress)
    }

    #[cfg(windows)]
    pub(crate) fn windows_device(&self) -> Option<WindowsTunDevice> {
        self.session.as_ref().and_then(windows::Session::device)
    }

    pub(crate) async fn prepare_network(&mut self) -> io::Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            session.prepare_network().await?;
        }
        Ok(())
    }

    pub(crate) async fn activate(&mut self) -> io::Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            session.activate().await?;
        }
        Ok(())
    }

    pub(crate) async fn changed(&mut self) {
        #[cfg(test)]
        if let Some((changes, _)) = &mut self.test_events {
            changes.recv().await.unwrap();
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            return session.changed().await;
        }
        std::future::pending().await
    }

    pub(crate) async fn reconcile(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if let Some((_, reconciled)) = &self.test_events {
            reconciled.send(()).await.unwrap();
            return Ok(());
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            session.reconcile().await?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn with_test_events(
        changes: tokio::sync::mpsc::Receiver<()>,
        reconciled: tokio::sync::mpsc::Sender<()>,
    ) -> Self {
        Self {
            test_events: Some((changes, reconciled)),
            ..Self::default()
        }
    }

    pub(crate) async fn deactivate(&mut self) -> io::Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            session.deactivate().await?;
        }
        Ok(())
    }

    pub(crate) async fn close(&mut self) -> io::Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            session.close().await?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{Ingress, cleanup};

pub(crate) fn validate_config(configs: &[crate::config::ResolvedConfig]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::Spec::from_resolved_configs(configs)?;
    }
    #[cfg(windows)]
    windows::Session::validate_config(configs)?;
    #[cfg(not(any(target_os = "linux", windows)))]
    for config in configs {
        let crate::config::ResolvedConfig::TunServer(tun) = config else {
            continue;
        };
        if tun.has_managed_options() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "managed TUN is currently supported on Linux and Windows",
            ));
        }
    }
    Ok(())
}
