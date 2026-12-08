//! Unprivileged proxy-side lease. Only the dedicated SCM process owns SDK/WFP calls.
use super::{
    super::NetworkEvents,
    pipe,
    protocol::{self, Reply, Request},
    service,
};
use crate::config::windows_wireguard::WindowsWireguardPlan;
use std::{io, time::Duration};
use tokio::{net::windows::named_pipe::NamedPipeClient, sync::Mutex};
pub(crate) struct Session {
    plan: WindowsWireguardPlan,
    pipe: Mutex<NamedPipeClient>,
    recheck: tokio::time::Interval,
}
impl Session {
    pub(crate) async fn prepare(plan: WindowsWireguardPlan) -> io::Result<Self> {
        let pid = service::running_pid()?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "BlazeCoreNativeGuard service must be installed and running",
            )
        })?;
        let pipe = pipe::open_when_idle(pipe::NAME).await?;
        service::verify_peer(&pipe, pid)?;
        let cadence = Duration::from_secs(3);
        let mut recheck = tokio::time::interval_at(tokio::time::Instant::now() + cadence, cadence);
        recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let session = Self {
            plan: plan.clone(),
            pipe: Mutex::new(pipe),
            recheck,
        };
        session.request(Request::Prepare(plan)).await?;
        Ok(session)
    }
    async fn request(&self, request: Request) -> io::Result<()> {
        let mut pipe = self.pipe.lock().await;
        protocol::timeout(protocol::CONTROL_TIMEOUT, async {
            protocol::write(&mut *pipe, &request).await?;
            let reply: Reply = protocol::read(&mut *pipe).await?;
            if let Some(error) = reply.error {
                return Err(io::Error::other(error));
            }
            Ok(())
        })
        .await
    }
    pub(crate) fn same_settings(&self, plan: &WindowsWireguardPlan) -> bool {
        &self.plan == plan
    }
    pub(crate) async fn activate(&mut self) -> io::Result<()> {
        self.request(Request::Activate).await
    }
    pub(crate) async fn verify_active(&self) -> io::Result<()> {
        self.request(Request::Verify).await
    }
    pub(crate) async fn reconcile(&mut self) -> io::Result<()> {
        self.verify_active().await
    }
    pub(crate) async fn deactivate(&mut self) -> io::Result<()> {
        self.request(Request::Deactivate).await
    }
    pub(crate) async fn close(&mut self) -> io::Result<()> {
        self.request(Request::Release).await
    }
    pub(crate) async fn changed(&mut self, events: &NetworkEvents) {
        tokio::select! {_=events.changed()=>{},_=self.recheck.tick()=>{}}
    }
}
