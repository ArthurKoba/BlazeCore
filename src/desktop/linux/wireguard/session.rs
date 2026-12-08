//! Atomic acquisition of a bounded set of native interfaces.
use super::super::NetworkEvents;
use super::{filter::Filter, journal::Journal, lease::Lease};
use crate::config::linux_wireguard::LinuxWireguardPlan;
use aws_lc_rs::digest::{Context, SHA256};
use std::{io, time::Duration};

pub(crate) struct Session {
    plan: LinuxWireguardPlan,
    handle: rtnetlink::Handle,
    indices: std::collections::BTreeMap<String, u32>,
    leases: Vec<Lease>,
    filter: Filter,
    recheck: tokio::time::Interval,
}
impl Session {
    pub(crate) async fn prepare(
        plan: LinuxWireguardPlan,
        events: &NetworkEvents,
    ) -> io::Result<Self> {
        let mut hash = Context::new(&SHA256);
        for interface in &plan.interfaces {
            hash.update(&super::lease::generation_fingerprint(interface)?);
        }
        let fingerprint = hash.finish().as_ref().try_into().unwrap();
        let journal = Journal::lock(fingerprint)?;
        let mut errors = Vec::new();
        let previous = journal
            .filter_indices()
            .map(|indices| Filter::new(journal.clone(), &plan, fingerprint, indices))
            .transpose()?;
        if let Some(filter) = &previous
            && let Err(error) = filter.quiesce().await
        {
            errors.push(error.to_string());
        }
        let mut leases = Vec::new();
        for interface in &plan.interfaces {
            match Lease::prepare(
                interface.clone(),
                events,
                journal.interface(&interface.scope.device_name),
            )
            .await
            {
                Ok(lease) => leases.push(lease),
                Err(error) => errors.push(error.to_string()),
            }
        }
        if !errors.is_empty() {
            return Err(io::Error::other(errors.join("; ")));
        }
        if let Some(filter) = previous {
            filter.recover().await?;
        }
        let indices = super::scope::route_devices(events.handle(), &plan, false).await?;
        let filter = Filter::new(journal.clone(), &plan, fingerprint, indices.clone())?;
        let cadence = Duration::from_secs(3);
        let mut recheck = tokio::time::interval_at(tokio::time::Instant::now() + cadence, cadence);
        recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Ok(Self {
            plan,
            handle: events.handle().clone(),
            indices,
            leases,
            filter,
            recheck,
        })
    }
    pub(crate) fn same_settings(&self, proposed: &LinuxWireguardPlan) -> bool {
        self.plan.same_settings(proposed)
    }
    pub(crate) async fn activate(&mut self) -> io::Result<()> {
        if let Err(error) = self.filter.install().await {
            return self.fail(error).await;
        }
        for index in 0..self.leases.len() {
            if let Err(error) = self.leases[index].activate().await {
                return self.fail(error).await;
            }
        }
        if let Err(error) = self.verify_active().await {
            return self.fail(error).await;
        }
        Ok(())
    }
    pub(crate) async fn verify_active(&self) -> io::Result<()> {
        if super::scope::route_devices(&self.handle, &self.plan, true).await? != self.indices {
            return Err(io::Error::other("native route interface identity changed"));
        }
        self.filter.verify().await?;
        for lease in &self.leases {
            lease.verify_active().await?;
        }
        Ok(())
    }
    pub(crate) async fn reconcile(&mut self) -> io::Result<()> {
        if let Err(error) = self.verify_active().await {
            return self.fail(error).await;
        }
        Ok(())
    }
    pub(crate) async fn changed(&mut self, events: &mut NetworkEvents) {
        tokio::select! { _ = events.changed() => {}, _ = self.recheck.tick() => {} }
    }
    pub(crate) async fn deactivate(&mut self) -> io::Result<()> {
        let mut errors = Vec::new();
        if let Err(error) = self.filter.quiesce().await {
            errors.push(error.to_string());
        }
        for lease in self.leases.iter_mut().rev() {
            if let Err(error) = lease.deactivate().await {
                errors.push(error.to_string());
            }
        }
        if errors.is_empty() {
            self.filter.recover().await?;
            Ok(())
        } else {
            Err(io::Error::other(errors.join("; ")))
        }
    }
    async fn fail(&mut self, error: io::Error) -> io::Result<()> {
        match self.deactivate().await {
            Ok(()) => Err(error),
            Err(cleanup) => Err(io::Error::other(format!(
                "{error}; native rollback failed: {cleanup}"
            ))),
        }
    }
}
