use std::io;

use blazecore_domain::data_plane::{
    self, Candidate, Candidates, Capabilities, Carrier, Plane, Policy, Requirements, Role, Traffic,
    TunnelProtocol, Unavailable,
};
use parking_lot::Mutex;

use crate::config::{
    windows_wireguard::WindowsWireguardInterfacePlan, wireguard::WireguardBackendPolicy,
};

use super::super::token;
use super::{
    abi::Snapshot,
    journal::{Journal, Record},
    loader::{self, Adapter, Api},
    scope,
};

pub(super) struct Lease {
    plan: WindowsWireguardInterfacePlan,
    generation: [u8; 32],
    // Reload preparation shares the session's plan, while SDK access requires
    // exclusive access to the adapter handle.
    adapter: Mutex<Adapter>,
    luid: u64,
    journal: Journal,
    armed: Option<Record>,
}

impl Lease {
    pub(crate) async fn prepare(
        plan: WindowsWireguardInterfacePlan,
        generation: [u8; 32],
    ) -> io::Result<Self> {
        tokio::task::spawn_blocking(move || Self::prepare_sync(plan, generation))
            .await
            .map_err(io::Error::other)?
    }

    fn prepare_sync(plan: WindowsWireguardInterfacePlan, generation: [u8; 32]) -> io::Result<Self> {
        let policy = plan.backend;
        if !token::is_elevated()? {
            resolve(policy, Err(Unavailable::PermissionDenied))?;
        }
        let directory = loader::system_directory()?;
        let api = Api::load(&directory).map_err(|error| capability_error(policy, error))?;
        api.verify_driver()
            .map_err(|error| capability_error(policy, error))?;
        let luid =
            scope::adapter_identity(&plan).map_err(|error| capability_error(policy, error))?;
        let journal = Journal::lock(&directory, plan.adapter_guid)?;
        let recovered = journal.load()?;
        // The journal and its marker must match before opening an SDK lease.
        if recovered.as_ref().is_some_and(|record| {
            record.adapter_guid != *plan.adapter_guid.as_bytes()
                || record.luid != luid
                || record.generation != generation
        }) {
            return Err(invalid(
                "WireGuardNT lease journal identity differs from this adapter",
            ));
        }
        if recovered.is_none() {
            scope::verify(&plan, luid)?;
        }
        let mut adapter = api
            .open(&plan.adapter_name)
            .map_err(|error| capability_error(policy, error))?;
        if adapter.luid() != luid {
            return Err(invalid(
                "WireGuardNT SDK adapter identity does not match the operator preset",
            ));
        }
        if let Some(record) = recovered
            && let Err(error) = recover(&adapter, &journal, &record)
        {
            adapter.defer_close();
            return Err(error);
        }
        verify_down(&adapter)?;
        verify_profile(&plan, &adapter.read()?)?;
        scope::verify(&plan, luid)?;
        resolve(policy, Ok(()))?;
        Ok(Self {
            plan,
            generation,
            adapter: Mutex::new(adapter),
            luid,
            journal,
            armed: None,
        })
    }

    pub(crate) fn activate(&mut self) -> io::Result<()> {
        let adapter = self.adapter.get_mut();
        verify_down(adapter)?;
        scope::verify(&self.plan, self.luid)?;
        let configuration = adapter.read()?;
        verify_profile(&self.plan, &configuration)?;
        let record = self.journal.arm(
            *self.plan.adapter_guid.as_bytes(),
            self.luid,
            configuration.fingerprint(),
            self.generation,
        )?;
        self.armed = Some(record);
        if let Err(error) = adapter.set_up(true).and_then(|_| self.verify_active()) {
            return self.fail_active(error);
        }
        log::info!(
            "WireGuardNT selected, state=up, policy={:?}, portable_equivalent=false (operator-owned IP interface)",
            self.plan.backend,
        );
        Ok(())
    }

    pub(crate) fn verify_active(&self) -> io::Result<()> {
        if self.armed.is_none() {
            return Err(invalid("operator WireGuardNT lease is not active"));
        }
        let adapter = self.adapter.lock();
        if adapter.luid() != self.luid || !adapter.is_up()? {
            return Err(invalid(
                "WireGuardNT adapter no longer has the selected state",
            ));
        }
        scope::verify(&self.plan, self.luid)?;
        verify_profile(&self.plan, &adapter.read()?)
    }

    pub(crate) fn deactivate(&mut self) -> io::Result<()> {
        let adapter = self.adapter.get_mut();
        if scope::adapter_identity(&self.plan)? != self.luid || adapter.luid() != self.luid {
            return Err(invalid(
                "WireGuardNT adapter identity changed during the lease",
            ));
        }
        if let Some(record) = &self.armed {
            recover(adapter, &self.journal, record)?;
            self.armed = None;
        } else {
            // A prior successful DOWN is not proof of the current state on a release retry.
            verify_profile(&self.plan, &adapter.read()?)?;
            verify_down(adapter)?;
        }
        Ok(())
    }

    fn fail_active(&mut self, error: io::Error) -> io::Result<()> {
        match self.deactivate() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(io::Error::other(format!(
                "{error}. WireGuardNT cleanup failed ({cleanup})"
            ))),
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Err(error) = self.deactivate() {
            // Leave the durable record and let the process release its handle on exit.
            self.adapter.get_mut().defer_close();
            log::error!("WireGuardNT lease remains armed after cleanup failure: {error}");
        }
    }
}

fn recover(adapter: &Adapter, journal: &Journal, record: &Record) -> io::Result<()> {
    if adapter.read()?.fingerprint() != record.fingerprint {
        return Err(invalid(
            "WireGuardNT adapter profile no longer matches journal ownership",
        ));
    }
    return_down(adapter)?;
    journal.clear(record)
}

fn return_down(adapter: &Adapter) -> io::Result<()> {
    if adapter.is_up()? {
        adapter.set_up(false)?;
    }
    verify_down(adapter)
}

fn verify_down(adapter: &Adapter) -> io::Result<()> {
    if adapter.is_up()? {
        return Err(invalid("operator WireGuardNT adapter must be down"));
    }
    Ok(())
}

fn verify_profile(plan: &WindowsWireguardInterfacePlan, actual: &Snapshot) -> io::Result<()> {
    if actual.public_key != plan.public_key
        || actual.listen_port != plan.listen_port
        || actual.peers.len() != plan.peers.len()
        || actual.peers.iter().zip(&plan.peers).any(|(a, p)| {
            a.public_key != p.public_key
                || a.endpoint != p.endpoint
                || a.keepalive != p.keepalive
                || a.allowed_ips != p.allowed_ips
        })
    {
        return Err(invalid(
            "WireGuardNT adapter configuration differs from the canonical peer set",
        ));
    }

    Ok(())
}

fn capability_error(policy: WireguardBackendPolicy, error: io::Error) -> io::Error {
    let reason = match error.kind() {
        io::ErrorKind::NotFound => Unavailable::Missing,
        io::ErrorKind::PermissionDenied => Unavailable::PermissionDenied,
        io::ErrorKind::Unsupported => Unavailable::Unsupported,
        _ => return error,
    };
    match resolve(policy, Err(reason)) {
        Ok(()) => error,
        Err(unavailable) => io::Error::new(unavailable.kind(), format!("{unavailable}: {error}")),
    }
}

fn resolve(policy: WireguardBackendPolicy, status: Result<(), Unavailable>) -> io::Result<()> {
    let protocol = TunnelProtocol::WireGuard;
    let policy = if policy == WireguardBackendPolicy::RequireNative {
        Policy::Require(Plane::Native)
    } else {
        Policy::Prefer(Plane::Native)
    };
    data_plane::resolve(
        Requirements {
            protocol,
            role: Role::Client,
            traffic: Traffic::RawIp,
            carrier: Carrier::Direct,
            packet_io: false,
        },
        policy,
        Candidates {
            native: Candidate {
                protocol,
                availability: status.map(|_| Capabilities {
                    client: true,
                    server: true,
                    tcp_udp: false,
                    raw_ip: true,
                    packet_io: false,
                    proxy_carrier: false,
                }),
            },
            userspace: Candidate {
                protocol,
                availability: Err(Unavailable::Unsupported),
            },
        },
    )
    .map(|_| ())
    .map_err(|failure| {
        let reason = failure.first.reason;
        let kind = if reason == Unavailable::PermissionDenied {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::Unsupported
        };
        let description = crate::config::wireguard::backend_rejection_reason(reason);
        let fallback = if failure.second.is_some() {
            "; no equivalent portable operator-owned IP interface"
        } else {
            ""
        };
        io::Error::new(
            kind,
            format!("native WireGuardNT is unavailable ({description}){fallback}"),
        )
    })
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
