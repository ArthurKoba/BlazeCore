mod command;
mod events;
#[cfg(feature = "flow-stack")]
mod ingress;
mod journal;
mod nft;
mod resolved;
mod routes;
pub(crate) mod spec;
#[cfg(all(test, feature = "flow-stack"))]
mod tests;
#[cfg(feature = "flow-stack")]
mod underlay;
pub(super) mod wireguard;

use std::io;
use std::os::fd::BorrowedFd;
#[cfg(feature = "flow-stack")]
use std::{sync::Arc, time::Duration};

#[cfg(feature = "flow-stack")]
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rtnetlink::Handle;
#[cfg(feature = "flow-stack")]
use rtnetlink::LinkUnspec;
use tokio_util::task::AbortOnDropHandle;

pub(crate) use events::NetworkEvents;
#[cfg(feature = "flow-stack")]
pub(crate) use ingress::Ingress;
use journal::{Journal, Record};
#[cfg(feature = "flow-stack")]
pub(crate) use spec::Spec;

#[cfg(feature = "flow-stack")]
pub(crate) struct Session {
    journal: Journal,
    record: Record,
    handle: Handle,
    nft: String,
    resolved: Option<resolved::Resolved>,
    ingress: Option<Arc<Ingress>>,
    redirect_ports: [Option<u16>; 2],
    on_link: Vec<ipnetwork::IpNetwork>,
    active: bool,
    started: bool,
    egress: crate::socket_util::EgressSockets,
    _bootstrap: Arc<dyn crate::resolver::Resolver>,
    events: NetworkEvents,
    underlay: Arc<underlay::Monitor>,
    reconnect: tokio::sync::watch::Sender<(bool, u64)>,
    reconcile_after: tokio::time::Instant,
}

#[cfg(feature = "flow-stack")]
impl Session {
    #[cfg(test)]
    pub(crate) async fn prepare(
        spec: Spec,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> io::Result<Self> {
        let clock = Arc::default();
        let factory = crate::tcp::chain_builder::ClientTransportFactory::new(
            resources,
            crate::thread_util::WorkerCount::STANDALONE,
            &clock,
            &crate::socket_util::EgressSockets::Standalone,
        );
        Self::prepare_scoped(spec, &factory).await
    }

    pub(crate) async fn prepare_scoped(
        spec: Spec,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> io::Result<Self> {
        let journal = Journal::lock()?;
        let nft = command::executable("nft")?;
        let underlay = Arc::new(underlay::Monitor::default());
        let monitor = underlay.clone();
        let events = NetworkEvents::with_listener(
            factory.resources().network_revision().clone(),
            move |event| {
                monitor.event(event);
            },
        )?;
        let handle = events.handle().clone();
        if let Some(record) = journal.load()? {
            recover(&handle, &nft, &journal, &record).await?;
        }
        routes::preflight(&handle, &spec).await?;
        let resolved = if spec.auto_dns {
            match resolved::Resolved::preflight(journal.lease()).await {
                Ok(resolved) => Some(resolved),
                Err(error) => {
                    log::warn!(
                        "Automatic DNS unavailable; leaving DNS externally managed: {error}"
                    );
                    None
                }
            }
        } else {
            None
        };
        let policy = crate::socket_policy::LinuxSocketPolicy::new(
            spec.name.clone(),
            spec.linux.bypass_mark,
            spec.linux.mark_mask,
            spec.addresses.clone(),
            spec.bootstrap_dns.clone(),
        )?;
        let egress = crate::socket_util::EgressSockets::ManagedLinux(policy.clone());
        let managed = crate::tcp::chain_builder::ClientTransportFactory::new(
            factory.resources(),
            factory.workers(),
            factory.clock(),
            &egress,
        );
        let bootstrap = crate::dns::controlled_bootstrap_for(&spec.bootstrap_dns, &managed)?;
        policy.set_bootstrap(&bootstrap)?;
        let mut token = [0u8; 16];
        SystemRandom::new()
            .fill(&mut token)
            .map_err(|_| io::Error::other("failed to generate network ownership token"))?;
        let token = token.iter().map(|byte| format!("{byte:02x}")).collect();
        let record = Record {
            version: 1,
            namespace: journal.namespace.clone(),
            token,
            spec,
            ifindex: None,
            dns_pending: false,
            firewall_pending: false,
        };
        Ok(Self {
            journal,
            record,
            handle,
            nft,
            resolved,
            ingress: None,
            redirect_ports: [None, None],
            on_link: Vec::new(),
            active: false,
            started: false,
            egress,
            _bootstrap: bootstrap,
            events,
            underlay,
            reconnect: tokio::sync::watch::Sender::new((false, 0)),
            reconcile_after: tokio::time::Instant::now(),
        })
    }

    pub(crate) async fn prepare_network(&mut self) -> io::Result<()> {
        self.journal.save(&self.record)?;
        self.started = true;
        let spec = &self.record.spec;
        let device = crate::tun::RetainedDevice::create(&spec.name, spec.offload)?;
        let index = routes::link(&self.handle, &spec.name)
            .await?
            .ok_or_else(|| io::Error::other("new TUN not found"))?
            .header
            .index;
        routes::request(
            self.handle
                .link()
                .set(
                    LinkUnspec::new_with_index(index)
                        .alias(self.record.alias())
                        .build(),
                )
                .execute(),
        )
        .await?;
        self.record.ifindex = Some(index);
        self.journal.save(&self.record)?;
        let ingress = Ingress::new(&self.record.spec, device, &self.handle, &self.egress).await?;
        let ingress = self.ingress.insert(Arc::new(ingress));
        self.redirect_ports = ingress.ports()?;
        self.on_link = routes::on_link(&self.handle, index).await?;
        let bytes = command::encode_nft(self.firewall_policy(false))?;
        command::run(
            self.journal.lease(),
            &self.nft,
            &["--check", "-j", "-f", "-"],
            &bytes,
        )
        .await
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "managed TUN could not validate its nftables policy (requires inet FIB and conntrack): {error}"
                ),
            )
        })?;
        self.record.firewall_pending = true;
        self.journal.save(&self.record)?;
        command::run(self.journal.lease(), &self.nft, &["-j", "-f", "-"], &bytes).await?;
        check_firewall(self.journal.lease(), &self.nft, &self.record).await?;
        routes::configure(&self.handle, &self.record.spec, index, &self.record.alias()).await?;
        Ok(())
    }

    fn retire_policy(&self) {
        if let crate::socket_util::EgressSockets::ManagedLinux(policy) = &self.egress {
            policy.retire();
        }
    }

    pub(crate) fn egress(&self) -> &crate::socket_util::EgressSockets {
        &self.egress
    }

    pub(crate) fn ingress(&self) -> Option<Arc<Ingress>> {
        self.ingress.clone()
    }

    fn firewall_policy(&self, active: bool) -> serde_json::Value {
        nft::install(
            &self.record.spec,
            &self.record.table(),
            &self.record.token,
            &self.on_link,
            self.redirect_ports,
            active,
        )
    }

    pub(crate) fn validate(&self, configs: &[crate::config::ResolvedConfig]) -> io::Result<()> {
        let proposed = Spec::from_resolved_configs(configs)?;
        super::validate_topology(Some(&self.record.spec), proposed.as_ref())
    }

    pub(crate) async fn activate(&mut self) -> io::Result<()> {
        routes::check(
            &self.handle,
            &self.record.spec,
            self.record.ifindex.unwrap(),
            &self.record.alias(),
        )
        .await?;
        self.ingress
            .as_ref()
            .unwrap()
            .check_redirects(&self.handle)
            .await?;
        check_firewall(self.journal.lease(), &self.nft, &self.record).await?;
        command::nft(
            self.journal.lease(),
            &self.nft,
            nft::replace(&self.record.table(), self.firewall_policy(true)),
        )
        .await?;
        check_firewall(self.journal.lease(), &self.nft, &self.record).await?;
        if let Some(resolved) = &self.resolved {
            self.record.dns_pending = true;
            self.journal.save(&self.record)?;
            if let Err(error) = resolved.activate(&self.handle, &self.record).await {
                log::warn!(
                    "Automatic DNS setup failed; continuing without guaranteed system DNS routing: {error}"
                );
            }
        }
        self.underlay.initialize(self.underlay_snapshot().await?);
        self.reconnect.send_replace((self.underlay.available(), 0));
        self.active = true;
        Ok(())
    }

    pub(super) fn reconnect_events(&self) -> tokio::sync::watch::Receiver<(bool, u64)> {
        self.reconnect.subscribe()
    }

    async fn underlay_snapshot(&self) -> io::Result<underlay::Snapshot> {
        underlay::snapshot(
            &self.handle,
            self.record.ifindex.expect("prepared managed interface"),
            self.record.spec.linux.bypass_mark,
        )
        .await
    }

    pub(crate) async fn changed(&mut self) {
        tokio::time::sleep_until(self.reconcile_after).await;
        tokio::select! {
            _ = self.events.changed() => {},
            _ = tokio::time::sleep(Duration::from_secs(10)) => {},
        }
    }

    pub(crate) async fn reconcile(&mut self) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        self.events.drain();
        let index = self.record.ifindex.unwrap();
        for endpoint in &self.record.spec.bootstrap_dns {
            self.egress.check_dns_endpoint(endpoint.ip())?;
        }
        routes::check(&self.handle, &self.record.spec, index, &self.record.alias()).await?;
        self.ingress
            .as_ref()
            .unwrap()
            .check_redirects(&self.handle)
            .await?;
        check_firewall(self.journal.lease(), &self.nft, &self.record).await?;
        let networks = routes::on_link(&self.handle, index).await?;
        if networks != self.on_link {
            command::nft(
                self.journal.lease(),
                &self.nft,
                nft::update_onlink(&self.record.table(), &networks),
            )
            .await?;
            self.on_link = networks;
        }
        if self.underlay.update(self.underlay_snapshot().await?) {
            self.reconnect.send_modify(|(online, epoch)| {
                *online = self.underlay.available();
                *epoch = epoch.wrapping_add(1);
            });
        }
        self.reconcile_after = tokio::time::Instant::now() + Duration::from_secs(1);
        Ok(())
    }

    pub(crate) async fn deactivate(&mut self) -> io::Result<()> {
        if !self.started {
            return Ok(());
        }
        let mut errors = Vec::new();
        if self.record.firewall_pending
            && let Err(error) = quiesce_firewall(
                self.journal.lease(),
                &self.nft,
                &self.record,
                self.redirect_ports,
            )
            .await
        {
            errors.push(error.to_string());
        }
        if self.record.dns_pending
            && let Some(resolved) = &self.resolved
        {
            match resolved.revert(&self.handle, &self.record).await {
                Ok(()) => self.record.dns_pending = false,
                Err(error) => log::warn!("Automatic DNS cleanup failed: {error}"),
            }
        }
        self.active = false;
        self.journal.save(&self.record)?;
        failures(errors)
    }

    pub(crate) async fn close(&mut self) -> io::Result<()> {
        self.retire_policy();
        if !self.started {
            return Ok(());
        }
        let mut errors = Vec::new();
        if let Err(error) = self.deactivate().await {
            errors.push(error.to_string());
        }
        remove_routing(&self.handle, &self.record, &mut errors).await;
        self.ingress = None;
        if self.record.firewall_pending {
            match remove_detached_firewall(
                &self.handle,
                self.journal.lease(),
                &self.nft,
                &self.record,
            )
            .await
            {
                Ok(()) => self.record.firewall_pending = false,
                Err(error) => errors.push(error.to_string()),
            }
        }
        if errors.is_empty() {
            self.journal.clear()?;
            self.started = false;
        }
        failures(errors)
    }
}

#[cfg(feature = "flow-stack")]
impl Drop for Session {
    fn drop(&mut self) {
        self.retire_policy();
    }
}

fn failures(errors: Vec<String>) -> io::Result<()> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(errors.join("; ")))
    }
}

async fn firewall_exists(
    lease: BorrowedFd<'_>,
    executable: &str,
    record: &Record,
) -> io::Result<bool> {
    let tables = command::run(lease, executable, &["-j", "list", "tables"], &[]).await?;
    let tables: serde_json::Value = serde_json::from_slice(&tables).map_err(io::Error::other)?;
    let entries = tables
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| io::Error::other("invalid nft table listing"))?;
    let name = record.table();
    Ok(entries.iter().any(|entry| {
        entry
            .get("table")
            .is_some_and(|table| table["family"] == "inet" && table["name"] == name)
    }))
}

#[cfg(feature = "flow-stack")]
async fn check_firewall(
    lease: BorrowedFd<'_>,
    executable: &str,
    record: &Record,
) -> io::Result<()> {
    if firewall_exists(lease, executable, record).await? {
        Ok(())
    } else {
        Err(io::Error::other("managed nft table disappeared"))
    }
}

async fn remove_firewall(
    lease: BorrowedFd<'_>,
    executable: &str,
    record: &Record,
) -> io::Result<()> {
    if firewall_exists(lease, executable, record).await? {
        command::nft(lease, executable, nft::remove(&record.table())).await?;
    }
    Ok(())
}

async fn quiesce_firewall(
    lease: BorrowedFd<'_>,
    executable: &str,
    record: &Record,
    redirect_ports: [Option<u16>; 2],
) -> io::Result<()> {
    let mut policy = nft::install(
        &record.spec,
        &record.table(),
        &record.token,
        &[],
        redirect_ports,
        false,
    );
    if firewall_exists(lease, executable, record).await? {
        policy = nft::replace(&record.table(), policy);
    }
    command::nft(lease, executable, policy).await
}

async fn remove_detached_firewall(
    handle: &Handle,
    lease: BorrowedFd<'_>,
    executable: &str,
    record: &Record,
) -> io::Result<()> {
    // An alias change does not prove the original interface stopped receiving traffic.
    if routes::link(handle, &record.spec.name)
        .await?
        .is_some_and(|link| record.ifindex == Some(link.header.index))
    {
        return Err(io::Error::other(
            "managed TUN still exists; retaining its egress guard",
        ));
    }
    remove_firewall(lease, executable, record).await
}

async fn remove_link(handle: &Handle, record: &Record) -> io::Result<()> {
    let Some(link) = routes::link(handle, &record.spec.name).await? else {
        return Ok(());
    };
    if !record
        .ifindex
        .is_some_and(|index| routes::owned_link(&link, index, &record.spec.name, &record.alias()))
    {
        return Err(io::Error::other(
            "refusing to remove a replacement TUN interface",
        ));
    }
    routes::request(handle.link().del(link.header.index).execute()).await
}

async fn remove_routing(handle: &Handle, record: &Record, errors: &mut Vec<String>) {
    if let Err(error) = routes::check_cleanup_routes(handle, &record.spec, record.ifindex).await {
        errors.push(error.to_string());
    }
    if let Err(error) = routes::remove_rules(handle, &record.spec).await {
        errors.push(error.to_string());
    }
    if let Err(error) = remove_link(handle, record).await {
        errors.push(error.to_string());
    }
}

async fn recover(handle: &Handle, nft: &str, journal: &Journal, record: &Record) -> io::Result<()> {
    let mut errors = Vec::new();
    if record.firewall_pending
        && let Err(error) = quiesce_firewall(journal.lease(), nft, record, [None, None]).await
    {
        errors.push(error.to_string());
    }
    if record.dns_pending {
        match resolved::Resolved::preflight(journal.lease()).await {
            Ok(resolved) => {
                if let Err(error) = resolved.revert(handle, record).await {
                    log::warn!("Automatic DNS recovery failed: {error}");
                }
            }
            Err(error) => log::warn!("Automatic DNS recovery unavailable: {error}"),
        }
    }
    remove_routing(handle, record, &mut errors).await;
    if record.firewall_pending
        && let Err(error) = remove_detached_firewall(handle, journal.lease(), nft, record).await
    {
        errors.push(error.to_string());
    }
    failures(errors)?;
    journal.clear()
}

pub(crate) async fn cleanup() -> io::Result<()> {
    let journal = Journal::lock()?;
    let Some(record) = journal.load()? else {
        return Ok(());
    };
    let (connection, handle, _) = rtnetlink::new_connection().map_err(io::Error::other)?;
    let _connection = AbortOnDropHandle::new(tokio::spawn(connection));
    recover(&handle, &command::executable("nft")?, &journal, &record).await
}
