//! Runtime lifecycle vocabulary. Running does not imply a connected VPN data path.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Initial,
    Reload,
    Mobile,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Retired,
    Activating,
    Restoring,
}

/// One independently owned runtime effect, never an entire lifecycle workflow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    ConfigureLimits,
    StartClock,
    BindCertificates,
    StartReporting,
    StartWireguard,
    StartListeners,
    BeginActivation,
    Publish,
    StartApi,
    ResumeControl,
    StartCertificates,
    AdmitConnections,
    ActivateNetwork,
    CheckNativeNetwork,
    CheckTunWorkers,
    CommitReadiness,
    WithdrawReadiness,
    StopClock,
    DeactivateNetwork,
    StopListeners,
    StopCertificates,
    StopWireguard,
    DropReporting,
    DropClock,
    Checkpoint,
    CheckpointWarning,
    WaitQuic,
    DeferAdmission,
    ShutdownCertificates,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairStep {
    ReserveListeners,
    RetainSharedListeners,
    RetireUnusedCertificates,
    ReleaseCandidateListeners,
    PreserveDescriptors,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Failure<E> {
    pub step: Step,
    pub error: E,
    pub cleanup: Vec<(Step, E)>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Replacement<E> {
    Applied,
    RetirementFailed(E),
    Cancelled,
    Restored(E),
    Failed { activation: E, restoration: E },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedTopologyChange {
    Enable,
    Change,
}

/// A running process can only retain its existing managed network topology.
pub fn check_managed_topology<T: Eq + ?Sized>(
    current: Option<&T>,
    proposed: Option<&T>,
) -> Result<(), ManagedTopologyChange> {
    match (current, proposed) {
        (None, Some(_)) => Err(ManagedTopologyChange::Enable),
        (current, proposed) if current != proposed => Err(ManagedTopologyChange::Change),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
