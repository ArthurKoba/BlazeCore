//! Atomic activation of operator-provisioned WGNT adapters.
use super::lease::Lease;
use crate::config::windows_wireguard::WindowsWireguardPlan;
use std::io;
pub(super) struct Engine {
    plan: WindowsWireguardPlan,
    leases: Vec<Lease>,
    active: bool,
    guard: super::wfp::Guard,
    journal: super::state::Journal,
    record: super::state::Record,
    released: bool,
}
impl Engine {
    pub(crate) async fn prepare(plan: WindowsWireguardPlan) -> io::Result<Self> {
        if let Some(engine) = Self::restore(plan.clone()).await? {
            return Ok(engine);
        }
        Self::restore(plan)
            .await?
            .ok_or_else(|| io::Error::other("native guard release recovery did not stabilize"))
    }
    pub(super) async fn restore(plan: WindowsWireguardPlan) -> io::Result<Option<Self>> {
        let generation = fingerprint(&plan)?;
        let identity = super::identity::Identity::current()?;
        let journal = super::state::Journal::open(&super::loader::system_directory()?)?;
        let stored = journal.load()?;
        let saved = stored.is_some();
        let mut record = record_for(&plan, generation, &identity, stored)?;
        let guard =
            super::wfp::Guard::open(record.objects.clone(), record.policy.clone(), identity)?;
        if !saved && guard.present()? {
            return Err(io::Error::other(
                "native WFP objects exist without a matching journal",
            ));
        }
        let action = super::state::reconcile(record.phase, guard.presence()?)?;
        // Use the journal's exact owned filter identity to close a prior live generation
        // BEFORE consulting current routes or SDK profile ownership, either of which may drift.
        super::state::protect(
            action,
            &mut Transition {
                guard: &guard,
                journal: &journal,
                record: &mut record,
                leases: &mut [],
            },
        )?;
        if saved && super::policy::Policy::compile(&plan)? != record.policy {
            return Err(io::Error::other(
                "native route/interface policy drift; owned guard remains quiesced",
            ));
        }
        let mut leases = prepare_leases(&plan, generation).await?;
        if !super::state::complete(
            action,
            &mut Transition {
                guard: &guard,
                journal: &journal,
                record: &mut record,
                leases: &mut leases,
            },
        )? {
            return Ok(None);
        }
        super::ports::verify_unbound(&record.policy.ports)?;
        Ok(Some(Self {
            plan,
            leases,
            active: false,
            guard,
            journal,
            record,
            released: false,
        }))
    }
    pub(crate) fn activate(&mut self) -> io::Result<()> {
        if self.record.phase == super::state::Phase::Releasing {
            return self.fail(io::Error::other(
                "native release is pending; explicit Release must finish before activation",
            ));
        }
        if self.active {
            return match self.verify_active() {
                Ok(()) => Ok(()),
                Err(error) => self.fail(error),
            };
        }
        match self.activate_guarded() {
            Ok(()) => {
                self.active = true;
                Ok(())
            }
            Err(error) => self.fail(error),
        }
    }
    fn activate_guarded(&mut self) -> io::Result<()> {
        if self.guard.presence()? != super::state::Presence::Quiesced {
            return Err(io::Error::other(
                "native activation requires an exact quiesced generation",
            ));
        }
        super::ports::verify_unbound(&self.record.policy.ports)?;
        // UP cannot open payload until every adapter has passed its full profile checks.
        for lease in &mut self.leases {
            lease.activate()?;
        }
        self.verify_forwarding_scope()?;
        self.guard.resume()?;
        super::state::Committer::save(
            &mut Transition {
                guard: &self.guard,
                journal: &self.journal,
                record: &mut self.record,
                leases: &mut self.leases,
            },
            super::state::Phase::Guarded,
        )
    }
    pub(crate) fn verify_active(&self) -> io::Result<()> {
        if !self.active {
            return Err(io::Error::other("WGNT generation is not active"));
        }
        self.guard.verify()?;
        for lease in &self.leases {
            lease.verify_active()?;
        }
        self.verify_forwarding_scope()
    }
    fn verify_forwarding_scope(&self) -> io::Result<()> {
        if !self.plan.forwarding.is_empty()
            && super::policy::Policy::compile(&self.plan)? != self.record.policy
        {
            return Err(io::Error::other("native route/interface policy drift"));
        }
        Ok(())
    }
    pub(crate) fn reconcile(&mut self) -> io::Result<()> {
        match self.verify_active() {
            Ok(()) => Ok(()),
            Err(error) => self.fail(error),
        }
    }
    pub(crate) fn deactivate(&mut self) -> io::Result<()> {
        self.active = false;
        if self.record.phase == super::state::Phase::Releasing {
            let presence = self.guard.presence()?;
            return super::state::stop_releasing(
                presence,
                &mut Transition {
                    guard: &self.guard,
                    journal: &self.journal,
                    record: &mut self.record,
                    leases: &mut self.leases,
                },
            );
        }
        super::state::stop(&mut Transition {
            guard: &self.guard,
            journal: &self.journal,
            record: &mut self.record,
            leases: &mut self.leases,
        })
    }
    pub(super) fn same_settings(&self, plan: &WindowsWireguardPlan) -> bool {
        &self.plan == plan
    }
    pub(super) fn release(&mut self) -> io::Result<()> {
        if self.released {
            return Ok(());
        }
        if self.record.phase == super::state::Phase::Releasing {
            let action = super::state::reconcile(self.record.phase, self.guard.presence()?)?;
            super::state::protect(
                action,
                &mut Transition {
                    guard: &self.guard,
                    journal: &self.journal,
                    record: &mut self.record,
                    leases: &mut self.leases,
                },
            )?;
            down_leases(&mut self.leases)?;
            super::state::complete(
                action,
                &mut Transition {
                    guard: &self.guard,
                    journal: &self.journal,
                    record: &mut self.record,
                    leases: &mut self.leases,
                },
            )?;
        } else {
            self.deactivate()?;
            super::state::release(&mut Transition {
                guard: &self.guard,
                journal: &self.journal,
                record: &mut self.record,
                leases: &mut self.leases,
            })?;
        }
        self.released = true;
        Ok(())
    }
    fn fail(&mut self, error: io::Error) -> io::Result<()> {
        match self.deactivate() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(io::Error::other(format!(
                "{error}; WGNT rollback failed: {cleanup}"
            ))),
        }
    }
}

fn fingerprint(plan: &WindowsWireguardPlan) -> io::Result<[u8; 32]> {
    let data = serde_json::to_vec(plan).map_err(io::Error::other)?;
    Ok(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &data)
        .as_ref()
        .try_into()
        .unwrap())
}

impl Drop for Engine {
    fn drop(&mut self) {
        if !self.released
            && let Err(error) = self.deactivate()
        {
            log::error!(
                "native guard drop could not finish quiesce/DOWN; durable state retained: {error}"
            );
        }
    }
}

fn record_for(
    plan: &WindowsWireguardPlan,
    generation: [u8; 32],
    identity: &super::identity::Identity,
    stored: Option<super::state::Record>,
) -> io::Result<super::state::Record> {
    if let Some(record) = stored {
        let expected = super::wfp::Objects::for_generation(
            generation,
            record.policy.rules.len(),
            record.policy.quiesce.len(),
        );
        if record.generation != generation
            || &record.plan != plan
            || record.identity != identity.stamp()?
            || record.objects != expected
        {
            return Err(io::Error::other(
                "native guard generation or identity differs; foreign state retained",
            ));
        }
        return Ok(record);
    }
    let policy = super::policy::Policy::compile(plan)?;
    let objects =
        super::wfp::Objects::for_generation(generation, policy.rules.len(), policy.quiesce.len());
    Ok(super::state::Record {
        phase: super::state::Phase::Prepared,
        plan: plan.clone(),
        policy,
        objects,
        identity: identity.stamp()?,
        generation,
    })
}
async fn prepare_leases(
    plan: &WindowsWireguardPlan,
    generation: [u8; 32],
) -> io::Result<Vec<Lease>> {
    let mut leases = Vec::new();
    let mut errors = Vec::new();
    for interface in &plan.interfaces {
        match Lease::prepare(interface.clone(), generation).await {
            Ok(lease) => leases.push(lease),
            Err(error) => errors.push(error.to_string()),
        }
    }
    if errors.is_empty() {
        Ok(leases)
    } else {
        Err(io::Error::other(errors.join("; ")))
    }
}
struct Transition<'a> {
    guard: &'a super::wfp::Guard,
    journal: &'a super::state::Journal,
    record: &'a mut super::state::Record,
    leases: &'a mut [Lease],
}
impl super::state::Committer for Transition<'_> {
    fn save(&mut self, phase: super::state::Phase) -> io::Result<()> {
        let mut candidate = self.record.clone();
        candidate.phase = phase;
        super::state::persist_phase(&mut self.record.phase, phase, || {
            self.journal.save(&candidate)
        })
    }
    fn install(&mut self) -> io::Result<()> {
        let Err(error) = self.guard.install() else {
            return Ok(());
        };
        // A failed transaction with every declared WFP object absent has no
        // installed generation to recover. The adapters were verified DOWN.
        if matches!(self.guard.presence(), Ok(super::state::Presence::Absent)) {
            self.journal.clear().map_err(|cleanup| {
                io::Error::other(format!(
                    "{error}; clearing the uninstalled generation failed: {cleanup}"
                ))
            })?;
        }
        Err(error)
    }
    fn quiesce(&mut self) -> io::Result<()> {
        self.guard.quiesce()
    }
    fn down(&mut self) -> io::Result<()> {
        down_leases(self.leases)
    }
    fn remove(&mut self) -> io::Result<()> {
        self.guard.remove()
    }
    fn clear(&mut self) -> io::Result<()> {
        self.journal.clear()
    }
}

fn down_leases(leases: &mut [Lease]) -> io::Result<()> {
    let mut errors = Vec::new();
    for lease in leases.iter_mut().rev() {
        if let Err(error) = lease.deactivate() {
            errors.push(error.to_string());
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(errors.join("; ")))
    }
}
