//! Exclusive lifecycle for an existing, operator-owned Linux WireGuard link.

use std::io;

use aws_lc_rs::digest::{Context, SHA256, digest};
use blazecore_domain::data_plane::{
    self, Candidate, Candidates, Capabilities, Carrier, Plane, Policy, Requirements, Role, Traffic,
    Unavailable,
};
use rtnetlink::Handle;
use serde::{Deserialize, Serialize};

use crate::config::{
    linux_wireguard::{
        LinuxWireguardInitialState as InitialState, LinuxWireguardInterfacePlan, Protocol,
    },
    wireguard::WireguardBackendPolicy,
};

use super::super::{NetworkEvents, spec::invalid};
use super::journal::Journal;
use super::{
    netlink::{
        DeviceChanges, DeviceExpectation, DeviceSnapshot, GenericNetlink, PeerConfig,
        WireguardFamily,
    },
    scope::{self, Identity, Interface},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    boot: String,
    namespace: String,
    interface: Identity,
    local_fingerprint: [u8; 32],
    peer_fingerprint: [u8; 32],
    listen_port: u16,
    mark: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    up_preset_fingerprint: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    socket_probe: Option<super::probe::PortProbe>,
}

pub(super) struct Lease {
    plan: LinuxWireguardInterfacePlan,
    handle: Handle,
    journal: Journal,
    boot: String,
    identity: Identity,
    active: bool,
}

impl Lease {
    pub(crate) async fn prepare(
        plan: LinuxWireguardInterfacePlan,
        events: &NetworkEvents,
        journal: Journal,
    ) -> io::Result<Self> {
        let handle = events.handle().clone();
        let boot = boot_id()?;
        if let Some(record) = journal.load_record::<Record>()? {
            recover(&handle, &journal, &boot, &record, &plan).await?;
        }
        let mut netlink = GenericNetlink::open()?;
        let family = family(&mut netlink, plan.scope.protocol, plan.scope.backend).await?;
        let interface = scope::interface(
            &handle,
            &plan.scope.device_name,
            &plan.scope.device_alias,
            plan.scope.protocol,
        )
        .await?;
        scope::validate(&handle, &plan, &interface).await?;
        let state = readback(
            &mut netlink,
            family,
            &interface.identity,
            expectation(&plan),
        )
        .await
        .map_err(|error| map_probe_error(plan.scope.protocol, plan.scope.backend, error))?;
        if !matches_initial_state(&plan, interface.up, &state) {
            let message = match plan.scope.initial_state {
                InitialState::DownEmpty => {
                    "operator WireGuard interface must start down with an empty configuration"
                }
                InitialState::UpKeyless => {
                    "operator WireGuard interface must start up with its configured port and mark, without a key or peers"
                }
            };
            return Err(invalid(message));
        }
        let lease = Self {
            plan,
            handle,
            journal,
            boot,
            identity: interface.identity,
            active: false,
        };
        lease.prove_namespace().await?;
        resolve_native_for_role(
            lease.plan.scope.protocol,
            lease.plan.scope.backend,
            match lease.plan.scope.role {
                crate::config::linux_wireguard::LinuxWireguardRole::Client => Role::Client,
                crate::config::linux_wireguard::LinuxWireguardRole::Server => Role::Server,
            },
            Ok(()),
        )?;
        Ok(lease)
    }
    async fn prove_namespace(&self) -> io::Result<()> {
        let probe = super::probe::choose(&self.plan)?;
        let mut record = self.record()?;
        record.version = 3;
        record.socket_probe = Some(probe);
        self.journal.save_record(&record)?;
        let probe = record.socket_probe.as_ref().unwrap();
        let result = super::probe::prove(&self.handle, &self.plan, &self.identity, probe).await;
        let cleanup = super::probe::restore(&self.handle, &self.plan, &self.identity, probe)
            .await
            .and_then(|_| self.journal.clear());
        match (result, cleanup) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) => Err(error),
            (_, Err(cleanup)) => Err(io::Error::other(format!(
                "native socket namespace probe could not restore its journaled preset: {cleanup}"
            ))),
        }
    }

    pub(crate) async fn activate(&mut self) -> io::Result<()> {
        let interface = observe_interface(&self.handle, &self.identity).await?;
        scope::validate(&self.handle, &self.plan, &interface).await?;
        let (mut socket, family, snapshot) =
            observe_device(&self.identity, expectation(&self.plan)).await?;
        if !matches_initial_state(&self.plan, interface.up, &snapshot) {
            return Err(invalid(
                "operator WireGuard interface changed before activation",
            ));
        }
        let record = self.record()?;
        // Retain cleanup authority across cancellation before issuing SET or changing IFF_UP.
        self.journal.save_record(&record)?;
        let result = self.apply(&mut socket, family, interface.up).await;
        drop(socket);
        match result {
            Ok(()) => {
                self.active = true;
                log::info!(
                    "Native Linux {} selected, state=up, policy={:?}, portable_equivalent=false (operator-owned IP interface)",
                    self.plan.scope.protocol.label(),
                    self.plan.scope.backend,
                );
                Ok(())
            }
            Err(error) => {
                match recover(&self.handle, &self.journal, &self.boot, &record, &self.plan).await {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(io::Error::other(format!(
                        "{error}. Native WireGuard cleanup failed ({cleanup})"
                    ))),
                }
            }
        }
    }

    fn record(&self) -> io::Result<Record> {
        let up_preset_fingerprint = (self.plan.scope.initial_state == InitialState::UpKeyless)
            .then(|| preset_fingerprint(&self.plan))
            .transpose()?;
        Ok(Record {
            version: if up_preset_fingerprint.is_some() {
                2
            } else {
                1
            },
            boot: self.boot.clone(),
            namespace: self.journal.namespace.clone(),
            interface: self.identity.clone(),
            local_fingerprint: fingerprint(&self.plan.public_key.0),
            peer_fingerprint: peer_set_fingerprint(&self.plan)?,
            listen_port: self.plan.scope.listen_port,
            mark: self.plan.scope.underlay_mark,
            up_preset_fingerprint,
            socket_probe: None,
        })
    }

    async fn apply(
        &self,
        socket: &mut GenericNetlink,
        family: WireguardFamily,
        already_up: bool,
    ) -> io::Result<()> {
        let configs: Vec<_> = self
            .plan
            .peers
            .iter()
            .map(|peer| PeerConfig {
                public_key: &peer.public_key.0,
                preshared_key: peer.preshared_key.as_ref().map(|key| &key.0),
                endpoint: peer.endpoint,
                keepalive: peer.keepalive,
                allowed_ips: &peer.allowed_ips,
            })
            .collect();
        let private_key = &self.plan.private_key.0;
        let changes = if already_up {
            DeviceChanges::ConfigureIdentity {
                private_key,
                peers: &configs,
            }
        } else {
            DeviceChanges::Configure {
                private_key,
                listen_port: self.plan.scope.listen_port,
                fwmark: self.plan.scope.underlay_mark,
                peers: &configs,
            }
        };
        socket
            .set_device(family, self.identity.index, changes)
            .await?;
        if !already_up {
            self.verify(false).await?;
            scope::set_link_up(&self.handle, self.identity.index, true).await?;
        }
        self.verify(true).await
    }

    pub(crate) async fn verify_active(&self) -> io::Result<()> {
        if !self.active {
            return Err(invalid("operator WireGuard lease is not active"));
        }
        self.verify(true).await
    }

    async fn verify(&self, up: bool) -> io::Result<()> {
        let interface = observe_interface(&self.handle, &self.identity).await?;
        if interface.up != up {
            return Err(invalid(
                "operator WireGuard administrative state does not match",
            ));
        }
        scope::validate(&self.handle, &self.plan, &interface).await?;
        scope::socket_namespace(self.plan.scope.listen_port, up)?;
        let (_, _, snapshot) = observe_device(&self.identity, expectation(&self.plan)).await?;
        verify_device(&self.plan, &snapshot, up)
    }

    pub(crate) async fn deactivate(&mut self) -> io::Result<()> {
        self.active = false;
        if let Some(record) = self.journal.load_record::<Record>()? {
            recover(&self.handle, &self.journal, &self.boot, &record, &self.plan).await?;
        } else {
            let interface = observe_interface(&self.handle, &self.identity).await?;
            let (_, _, snapshot) = observe_device(&self.identity, expectation(&self.plan)).await?;
            if !matches_initial_state(&self.plan, interface.up, &snapshot) {
                return Err(invalid(
                    "native cleanup without a journal refuses changed operator preset",
                ));
            }
            scope::validate(&self.handle, &self.plan, &interface).await?;
            if interface.up {
                scope::socket_pair(self.plan.scope.listen_port)?;
            }
        }
        Ok(())
    }
}

pub(super) async fn observe_interface(
    handle: &Handle,
    identity: &Identity,
) -> io::Result<Interface> {
    let interface =
        scope::interface(handle, &identity.name, &identity.alias, identity.protocol).await?;
    if &interface.identity != identity {
        return Err(invalid("operator WireGuard interface index changed"));
    }
    Ok(interface)
}

pub(super) fn expectation(plan: &LinuxWireguardInterfacePlan) -> DeviceExpectation<'_> {
    DeviceExpectation {
        psk: None,
        peers: &plan.peers,
        #[cfg(feature = "amneziawg")]
        amnezia: plan.amnezia.as_ref(),
    }
}

pub(super) async fn observe_device(
    identity: &Identity,
    expected: DeviceExpectation<'_>,
) -> io::Result<(GenericNetlink, WireguardFamily, DeviceSnapshot)> {
    let mut socket = GenericNetlink::open()?;
    let family = socket
        .tunnel_family(identity.protocol)
        .await?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "Linux {} family is not registered",
                    identity.protocol.label()
                ),
            )
        })?;
    let state = readback(&mut socket, family, identity, expected).await?;
    Ok((socket, family, state))
}

async fn readback(
    socket: &mut GenericNetlink,
    family: WireguardFamily,
    identity: &Identity,
    expected: DeviceExpectation<'_>,
) -> io::Result<DeviceSnapshot> {
    let snapshot = socket.read_device(family, identity.index, expected).await?;
    if snapshot.index != identity.index || snapshot.name != identity.name.as_bytes() {
        return Err(invalid(
            "WireGuard readback interface identity does not match",
        ));
    }
    Ok(snapshot)
}

fn matches_initial_state(
    plan: &LinuxWireguardInterfacePlan,
    up: bool,
    state: &DeviceSnapshot,
) -> bool {
    match plan.scope.initial_state {
        InitialState::DownEmpty => !up && clean(state),
        InitialState::UpKeyless => {
            up && keyless(state)
                && state.listen_port == plan.scope.listen_port
                && state.fwmark == plan.scope.underlay_mark
        }
    }
}

pub(super) fn keyless(state: &DeviceSnapshot) -> bool {
    !state.has_private_key && state.public_key.is_none() && state.peers.is_empty()
}

fn clean(state: &DeviceSnapshot) -> bool {
    keyless(state) && state.listen_port == 0 && state.fwmark == 0
}

fn verify_device(
    plan: &LinuxWireguardInterfacePlan,
    snapshot: &DeviceSnapshot,
    active: bool,
) -> io::Result<()> {
    if !snapshot.has_private_key
        || snapshot.public_key != Some(plan.public_key.0)
        || snapshot.listen_port != plan.scope.listen_port
        || snapshot.fwmark != plan.scope.underlay_mark
        || snapshot.peers.len() != plan.peers.len()
    {
        return Err(invalid(
            "native WireGuard device readback differs from requested configuration",
        ));
    }
    for peer in &snapshot.peers {
        verify_peer(plan, peer, active)?;
        log::debug!(
            "Native WireGuard readback handshake_seen={} rx_bytes={} tx_bytes={}",
            peer.last_handshake.is_some(),
            peer.rx_bytes,
            peer.tx_bytes
        );
    }
    Ok(())
}

fn verify_peer(
    plan: &LinuxWireguardInterfacePlan,
    actual: &super::netlink::PeerSnapshot,
    active: bool,
) -> io::Result<()> {
    let peer = plan
        .peers
        .iter()
        .find(|peer| peer.public_key.0 == actual.public_key)
        .ok_or_else(|| invalid("foreign peer on native WireGuard interface"))?;
    let mut ips = actual.allowed_ips.clone();
    ips.sort();
    let endpoint_ok = if active {
        actual.endpoint.map_or(peer.endpoint.is_none(), |e| {
            crate::config::linux_wireguard::valid_endpoint(e, &plan.scope.underlay_routes)
        })
    } else {
        actual.endpoint == peer.endpoint
    };
    if actual.has_preshared_key != peer.preshared_key.is_some()
        || !actual.preshared_key_matches
        || !endpoint_ok
        || actual.keepalive != peer.keepalive
        || ips != peer.allowed_ips
    {
        return Err(invalid(
            "native WireGuard peer readback differs from requested configuration",
        ));
    }
    Ok(())
}

fn peer_set_fingerprint(plan: &LinuxWireguardInterfacePlan) -> io::Result<[u8; 32]> {
    let mut hash = Context::new(&SHA256);
    for peer in &plan.peers {
        hash.update(&peer.public_key.0);
        hash.update(
            &peer
                .preshared_key
                .as_ref()
                .map(|key| fingerprint(&key.0))
                .unwrap_or([0; 32]),
        );
        hash.update(
            &serde_json::to_vec(&(peer.endpoint, peer.keepalive, &peer.allowed_ips))
                .map_err(io::Error::other)?,
        );
    }
    Ok(hash.finish().as_ref().try_into().unwrap())
}

async fn recover(
    handle: &Handle,
    journal: &Journal,
    boot: &str,
    record: &Record,
    plan: &LinuxWireguardInterfacePlan,
) -> io::Result<()> {
    if record.namespace != journal.namespace || record.boot != boot {
        return Err(invalid(
            "native WireGuard journal identity does not match this boot and network namespace",
        ));
    }
    if record.interface.name != plan.scope.device_name
        || record.interface.alias != plan.scope.device_alias
        || record.interface.protocol != plan.scope.protocol
        || record.listen_port != plan.scope.listen_port
        || record.mark != plan.scope.underlay_mark
        || record.local_fingerprint != fingerprint(&plan.public_key.0)
        || record.peer_fingerprint != peer_set_fingerprint(plan)?
    {
        return Err(invalid(
            "native interface journal differs from its canonical plan",
        ));
    }
    if let Some(probe) = &record.socket_probe {
        if record.version != 3
            || record.up_preset_fingerprint
                != (plan.scope.initial_state == InitialState::UpKeyless)
                    .then(|| preset_fingerprint(plan))
                    .transpose()?
        {
            return Err(invalid("invalid native socket probe journal"));
        }
        super::probe::restore(handle, plan, &record.interface, probe).await?;
        return journal.clear();
    }
    match (record.version, record.up_preset_fingerprint) {
        (1, None) => recover_down(handle, journal, record, plan).await,
        (2, Some(expected)) => recover_up(handle, journal, record, plan, expected).await,
        _ => Err(invalid("unsupported native WireGuard journal version")),
    }
}

async fn recover_down(
    handle: &Handle,
    journal: &Journal,
    record: &Record,
    plan: &LinuxWireguardInterfacePlan,
) -> io::Result<()> {
    let interface = observe_interface(handle, &record.interface).await?;
    let (mut socket, family, state) = observe_device(&record.interface, expectation(plan)).await?;
    if !recoverable(record, &state, plan) || (interface.up && clean(&state)) {
        return Err(invalid(
            "operator WireGuard state differs from the journal owner",
        ));
    }
    if interface.up {
        scope::set_link_up(handle, record.interface.index, false).await?;
    }
    if !clean(&state) {
        socket
            .set_device(family, record.interface.index, DeviceChanges::Clear)
            .await?;
    }
    let interface = observe_interface(handle, &record.interface).await?;
    let (_, _, state) = observe_device(&record.interface, expectation(plan)).await?;
    if interface.up || !clean(&state) {
        return Err(invalid(
            "native WireGuard cleanup could not verify an empty down interface",
        ));
    }
    scope::validate(handle, plan, &interface).await?;
    journal.clear()
}

fn recoverable(
    record: &Record,
    state: &DeviceSnapshot,
    plan: &LinuxWireguardInterfacePlan,
) -> bool {
    owned_identity(record, state, plan)
        && (state.listen_port == 0 || state.listen_port == record.listen_port)
        && (state.fwmark == 0 || state.fwmark == record.mark)
}

fn owned_identity(
    record: &Record,
    state: &DeviceSnapshot,
    plan: &LinuxWireguardInterfacePlan,
) -> bool {
    let local = state.public_key.as_ref().map(fingerprint);
    state.has_private_key == local.is_some()
        && local.is_none_or(|key| key == record.local_fingerprint)
        && peer_set_fingerprint(plan).is_ok_and(|hash| hash == record.peer_fingerprint)
        && state
            .peers
            .iter()
            .all(|peer| verify_peer(plan, peer, true).is_ok())
}

async fn recover_up(
    handle: &Handle,
    journal: &Journal,
    record: &Record,
    plan: &LinuxWireguardInterfacePlan,
    expected: [u8; 32],
) -> io::Result<()> {
    observe_interface(handle, &record.interface).await?;
    let (mut socket, family, state) = observe_device(&record.interface, expectation(plan)).await?;
    if !recoverable_up(record, &state, plan) {
        return Err(invalid(
            "operator WireGuard up preset or identity differs from the journal owner",
        ));
    }
    // Route or shaping drift must not keep an identity we still own live.
    // Verify the full operator preset before releasing the journal instead.
    if !keyless(&state) {
        let changes = DeviceChanges::ClearIdentity {
            private_key: state.has_private_key,
            peers: &state
                .peers
                .iter()
                .map(|peer| peer.public_key)
                .collect::<Vec<_>>(),
        };
        socket
            .set_device(family, record.interface.index, changes)
            .await?;
    }
    let interface = observe_interface(handle, &record.interface).await?;
    let preset = verify_recorded_preset(record, plan, expected);
    let readback_expectation = if preset.is_ok() {
        expectation(plan)
    } else {
        DeviceExpectation::default()
    };
    let state = readback(&mut socket, family, &record.interface, readback_expectation).await?;
    if !recoverable_up(record, &state, plan) || !keyless(&state) {
        return Err(invalid(
            "native WireGuard cleanup could not verify an unchanged socket and empty identity",
        ));
    }
    preset?;
    scope::validate(handle, plan, &interface).await?;
    if !interface.up {
        return Err(invalid(
            "native WireGuard cleanup could not verify the operator's keyless up preset",
        ));
    }
    journal.clear()
}

fn recoverable_up(
    record: &Record,
    state: &DeviceSnapshot,
    plan: &LinuxWireguardInterfacePlan,
) -> bool {
    owned_identity(record, state, plan)
        && state.listen_port == record.listen_port
        && state.fwmark == record.mark
}

fn verify_recorded_preset(
    record: &Record,
    plan: &LinuxWireguardInterfacePlan,
    expected: [u8; 32],
) -> io::Result<()> {
    let scope = &plan.scope;
    if scope.initial_state != InitialState::UpKeyless
        || record.interface.name != scope.device_name
        || record.interface.alias != scope.device_alias
        || record.interface.protocol != scope.protocol
        || record.listen_port != scope.listen_port
        || record.mark != scope.underlay_mark
        || preset_fingerprint(plan)? != expected
    {
        return Err(invalid(
            "native WireGuard up journal requires the original operator preset",
        ));
    }
    Ok(())
}

fn preset_fingerprint(plan: &LinuxWireguardInterfacePlan) -> io::Result<[u8; 32]> {
    let mut hash = Context::new(&SHA256);
    hash.update(&serde_json::to_vec(&plan.scope).map_err(io::Error::other)?);
    #[cfg(feature = "amneziawg")]
    if let Some(profile) = &plan.amnezia {
        let shape = &profile.settings;
        let shaping = (
            shape.junk,
            shape.padding,
            shape.headers,
            shape.ranges,
            shape.keepalive,
            shape.random_trailers,
            shape.disable_cookies,
            profile.protection.as_deref().map(fingerprint),
        );
        hash.update(&serde_json::to_vec(&shaping).map_err(io::Error::other)?);
    }
    Ok(hash.finish().as_ref().try_into().unwrap())
}

pub(super) fn generation_fingerprint(plan: &LinuxWireguardInterfacePlan) -> io::Result<[u8; 32]> {
    let mut hash = Context::new(&SHA256);
    hash.update(&preset_fingerprint(plan)?);
    hash.update(&plan.public_key.0);
    hash.update(&peer_set_fingerprint(plan)?);
    Ok(hash.finish().as_ref().try_into().unwrap())
}

fn fingerprint(key: &[u8; 32]) -> [u8; 32] {
    digest(&SHA256, key).as_ref().try_into().unwrap()
}

fn boot_id() -> io::Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

async fn family(
    socket: &mut GenericNetlink,
    protocol: Protocol,
    policy: WireguardBackendPolicy,
) -> io::Result<WireguardFamily> {
    match socket.tunnel_family(protocol).await? {
        Some(family) => Ok(family),
        None => Err(native_error(protocol, policy, Unavailable::Missing)),
    }
}

fn map_probe_error(
    protocol: Protocol,
    policy: WireguardBackendPolicy,
    error: io::Error,
) -> io::Error {
    if error.kind() == io::ErrorKind::PermissionDenied {
        native_error(protocol, policy, Unavailable::PermissionDenied)
    } else {
        error
    }
}

fn native_error(
    protocol: Protocol,
    policy: WireguardBackendPolicy,
    reason: Unavailable,
) -> io::Error {
    resolve_native(protocol, policy, Err(reason))
        .err()
        .unwrap_or_else(|| io::Error::other("native WireGuard unexpectedly resolved"))
}

fn resolve_native(
    backend_protocol: Protocol,
    policy: WireguardBackendPolicy,
    status: Result<(), Unavailable>,
) -> io::Result<()> {
    resolve_native_for_role(backend_protocol, policy, Role::Client, status)
}
fn resolve_native_for_role(
    backend_protocol: Protocol,
    policy: WireguardBackendPolicy,
    role: Role,
    status: Result<(), Unavailable>,
) -> io::Result<()> {
    let protocol = backend_protocol.tunnel_protocol();
    let policy = if policy == WireguardBackendPolicy::RequireNative {
        Policy::Require(Plane::Native)
    } else {
        Policy::Prefer(Plane::Native)
    };
    data_plane::resolve(
        Requirements {
            protocol,
            role,
            traffic: Traffic::RawIp,
            packet_io: false,
            carrier: Carrier::Direct,
        },
        policy,
        Candidates {
            userspace: Candidate {
                protocol,
                availability: Err(Unavailable::Unsupported),
            },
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
        },
    )
    .map(|_| ())
    .map_err(|error| {
        let reason = error.first.reason;
        let kind = if reason == Unavailable::PermissionDenied {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::Unsupported
        };
        let description = match reason {
            Unavailable::Missing => "kernel family is not registered",
            _ => crate::config::wireguard::backend_rejection_reason(reason),
        };
        let fallback = if error.second.is_some() {
            "; no equivalent portable operator-owned IP interface"
        } else {
            ""
        };
        io::Error::new(
            kind,
            format!(
                "native Linux {} is unavailable ({description}){fallback}",
                backend_protocol.label()
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;
    use std::num::NonZeroU32;

    fn plan() -> LinuxWireguardInterfacePlan {
        let source = json!({"protected_table":176,"interfaces":[{"role":"client","initial_state":"up_keyless","device_name":"test-wg","device_alias":"test-link","backend":"require_native","private_key":STANDARD.encode([1;32]),"listen_port":51820,"mtu":1408,"addresses":["10.77.0.2/32"],"routes":["198.51.100.0/24"],"underlay_device":"veth0","underlay_routes":[{"prefix":"192.0.2.0/24"}],"underlay_mark":16994,"underlay_table":177,"peers":[{"public_key":STANDARD.encode([2;32]),"endpoint":"192.0.2.2:51820","allowed_ips":["198.51.100.0/24"]}]}]});
        crate::config::linux_wireguard::compile(
            serde_json::from_value(source).unwrap(),
            Default::default(),
        )
        .unwrap()
        .interfaces
        .remove(0)
    }
    fn up_record(plan: &LinuxWireguardInterfacePlan) -> Record {
        Record {
            version: 2,
            boot: "test-boot".into(),
            namespace: "test-namespace".into(),
            interface: Identity {
                index: NonZeroU32::new(1).unwrap(),
                name: plan.scope.device_name.clone(),
                alias: plan.scope.device_alias.clone(),
                protocol: Protocol::Wireguard,
            },
            local_fingerprint: fingerprint(&plan.public_key.0),
            peer_fingerprint: peer_set_fingerprint(plan).unwrap(),
            listen_port: plan.scope.listen_port,
            mark: plan.scope.underlay_mark,
            up_preset_fingerprint: Some(preset_fingerprint(plan).unwrap()),
            socket_probe: None,
        }
    }
    #[test]
    fn up_recovery_requires_owned_identity_and_exact_port_and_mark() {
        let plan = plan();
        let record = up_record(&plan);
        let mut state = DeviceSnapshot {
            index: record.interface.index,
            name: record.interface.name.as_bytes().to_vec(),
            has_private_key: false,
            public_key: None,
            listen_port: record.listen_port,
            fwmark: record.mark,
            peers: Vec::new(),
        };
        assert!(recoverable_up(&record, &state, &plan));
        state.has_private_key = true;
        state.public_key = Some(plan.public_key.0);
        assert!(recoverable_up(&record, &state, &plan));
        state.public_key = Some([4; 32]);
        assert!(!recoverable_up(&record, &state, &plan));
        state.public_key = Some(plan.public_key.0);
        state.listen_port = 0;
        assert!(!recoverable_up(&record, &state, &plan));
        state.listen_port = record.listen_port;
        state.fwmark = 0;
        assert!(!recoverable_up(&record, &state, &plan));
    }
    #[test]
    fn down_journal_has_no_up_preset_or_socket_probe() {
        let mut record = up_record(&plan());
        record.version = 1;
        record.up_preset_fingerprint = None;
        let serialized = serde_json::to_value(record).unwrap();
        assert!(serialized.get("up_preset_fingerprint").is_none());
        assert!(serialized.get("socket_probe").is_none());
        let restored: Record = serde_json::from_value(serialized).unwrap();
        assert!(restored.up_preset_fingerprint.is_none());
        assert!(restored.socket_probe.is_none());
    }
    #[test]
    fn no_record_cleanup_rechecks_preset_after_profile_drift() {
        let mut plan = plan();
        let record = up_record(&plan);
        let mut state = DeviceSnapshot {
            index: record.interface.index,
            name: record.interface.name.as_bytes().to_vec(),
            has_private_key: false,
            public_key: None,
            listen_port: record.listen_port,
            fwmark: record.mark,
            peers: Vec::new(),
        };
        assert!(matches_initial_state(&plan, true, &state));
        state.has_private_key = true;
        state.public_key = Some([4; 32]);
        assert!(!matches_initial_state(&plan, true, &state));
        plan.scope.initial_state = InitialState::DownEmpty;
        state.has_private_key = false;
        state.public_key = None;
        state.listen_port = 0;
        state.fwmark = 0;
        assert!(matches_initial_state(&plan, false, &state));
        assert!(!matches_initial_state(&plan, true, &state));
    }
}
