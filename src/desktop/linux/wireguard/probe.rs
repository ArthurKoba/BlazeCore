//! Journaled keyless socket transitions establish a bounded namespace acquisition proof.
use super::{
    lease,
    netlink::{DeviceChanges, GenericNetlink, WireguardFamily},
    scope::{self, Identity, SocketPair},
};
use crate::config::linux_wireguard::{
    LinuxWireguardInitialState as InitialState, LinuxWireguardInterfacePlan,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rtnetlink::Handle;
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PortProbe {
    port: u16,
    original: Option<SocketPair>,
}
pub(super) fn choose(plan: &LinuxWireguardInterfacePlan) -> io::Result<PortProbe> {
    let original_port = plan.scope.listen_port;
    let original = if plan.scope.initial_state == InitialState::UpKeyless {
        Some(scope::socket_pair(original_port)?)
    } else {
        scope::socket_namespace(original_port, false)?;
        None
    };
    for _ in 0..8 {
        let mut bytes = [0; 2];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| invalid("could not generate native probe port"))?;
        let port = 49152 + (u16::from_ne_bytes(bytes) & 0x3fff);
        if port != original_port && scope::socket_evidence(port)?.is_empty() {
            return Ok(PortProbe { port, original });
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "no unused native socket probe port",
    ))
}
impl PortProbe {
    fn validate(&self, plan: &LinuxWireguardInterfacePlan) -> io::Result<()> {
        if self.port < 49152 || self.port == plan.scope.listen_port {
            return Err(invalid("invalid journaled native probe port"));
        }
        let expected_up = plan.scope.initial_state == InitialState::UpKeyless;
        if self.original.is_some() != expected_up {
            return Err(invalid("invalid journaled native probe preset"));
        }
        if let Some(pair) = &self.original {
            for (index, socket) in pair.iter().enumerate() {
                if socket.ipv6 != (index == 1)
                    || !scope::expected_socket(socket)
                    || !socket
                        .local
                        .ends_with(&format!(":{:04X}", plan.scope.listen_port))
                {
                    return Err(invalid("invalid journaled native socket evidence"));
                }
            }
        }
        Ok(())
    }
}
pub(super) async fn prove(
    handle: &Handle,
    plan: &LinuxWireguardInterfacePlan,
    identity: &Identity,
    probe: &PortProbe,
) -> io::Result<()> {
    probe.validate(plan)?;
    if let Some(original) = &probe.original {
        let (mut socket, family) = verified(
            handle,
            plan,
            identity,
            true,
            &[plan.scope.listen_port],
            plan.scope.underlay_mark,
        )
        .await?;
        if scope::socket_pair(plan.scope.listen_port)? != *original {
            return Err(invalid(
                "native UDP sockets changed before causal namespace probe",
            ));
        }
        scope::socket_namespace(probe.port, false)?;
        socket
            .set_device(
                family,
                identity.index,
                DeviceChanges::SocketPort {
                    listen_port: probe.port,
                },
            )
            .await?;
        verified(
            handle,
            plan,
            identity,
            true,
            &[probe.port],
            plan.scope.underlay_mark,
        )
        .await?;
        scope::socket_namespace(plan.scope.listen_port, false)?;
        if !rebound(original, &scope::socket_pair(probe.port)?) {
            return Err(invalid(
                "native UDP socket transition did not prove this network namespace",
            ));
        }
    } else {
        let (mut socket, family) = verified(handle, plan, identity, false, &[0], 0).await?;
        scope::socket_namespace(probe.port, false)?;
        socket
            .set_device(
                family,
                identity.index,
                DeviceChanges::SocketPreset {
                    listen_port: probe.port,
                    fwmark: plan.scope.underlay_mark,
                },
            )
            .await?;
        verified(
            handle,
            plan,
            identity,
            false,
            &[probe.port],
            plan.scope.underlay_mark,
        )
        .await?;
        scope::set_link_up(handle, identity.index, true).await?;
        verified(
            handle,
            plan,
            identity,
            true,
            &[probe.port],
            plan.scope.underlay_mark,
        )
        .await?;
        scope::socket_pair(probe.port)?;
    }
    Ok(())
}
pub(super) async fn restore(
    handle: &Handle,
    plan: &LinuxWireguardInterfacePlan,
    identity: &Identity,
    probe: &PortProbe,
) -> io::Result<()> {
    probe.validate(plan)?;
    if let Some(original) = &probe.original {
        let (mut socket, family) = verified(
            handle,
            plan,
            identity,
            true,
            &[plan.scope.listen_port, probe.port],
            plan.scope.underlay_mark,
        )
        .await?;
        socket
            .set_device(
                family,
                identity.index,
                DeviceChanges::SocketPort {
                    listen_port: plan.scope.listen_port,
                },
            )
            .await?;
        verified(
            handle,
            plan,
            identity,
            true,
            &[plan.scope.listen_port],
            plan.scope.underlay_mark,
        )
        .await?;
        scope::socket_namespace(probe.port, false)?;
        if !same_uids(original, &scope::socket_pair(plan.scope.listen_port)?) {
            return Err(invalid("restored native UDP socket ownership changed"));
        }
    } else {
        restore_down(handle, plan, identity, probe).await?;
    }
    let interface = lease::observe_interface(handle, identity).await?;
    scope::validate(handle, plan, &interface).await
}
async fn restore_down(
    handle: &Handle,
    plan: &LinuxWireguardInterfacePlan,
    identity: &Identity,
    probe: &PortProbe,
) -> io::Result<()> {
    let interface = lease::observe_interface(handle, identity).await?;
    let (_, _, snapshot) = lease::observe_device(identity, lease::expectation(plan)).await?;
    if !lease::keyless(&snapshot)
        || ![(0, 0), (probe.port, plan.scope.underlay_mark)]
            .contains(&(snapshot.listen_port, snapshot.fwmark))
    {
        return Err(invalid(
            "native down-preset probe refuses foreign socket state",
        ));
    }
    if interface.up {
        verified(
            handle,
            plan,
            identity,
            true,
            &[probe.port],
            plan.scope.underlay_mark,
        )
        .await?;
        scope::set_link_up(handle, identity.index, false).await?;
    }
    let (mut socket, family) = verified(
        handle,
        plan,
        identity,
        false,
        &[snapshot.listen_port],
        snapshot.fwmark,
    )
    .await?;
    socket
        .set_device(
            family,
            identity.index,
            DeviceChanges::SocketPreset {
                listen_port: 0,
                fwmark: 0,
            },
        )
        .await?;
    verified(handle, plan, identity, false, &[0], 0).await?;
    scope::socket_namespace(probe.port, false)?;
    scope::socket_namespace(plan.scope.listen_port, false)
}
async fn verified(
    handle: &Handle,
    plan: &LinuxWireguardInterfacePlan,
    identity: &Identity,
    up: bool,
    ports: &[u16],
    mark: u32,
) -> io::Result<(GenericNetlink, WireguardFamily)> {
    let interface = lease::observe_interface(handle, identity).await?;
    let (socket, family, snapshot) =
        lease::observe_device(identity, lease::expectation(plan)).await?;
    if interface.up != up
        || !lease::keyless(&snapshot)
        || snapshot.fwmark != mark
        || !ports.contains(&snapshot.listen_port)
    {
        return Err(invalid(
            "native socket probe refuses changed interface identity, key, peer, mark or port",
        ));
    }
    Ok((socket, family))
}
fn same_uids(a: &SocketPair, b: &SocketPair) -> bool {
    a.iter()
        .zip(b)
        .all(|(a, b)| a.ipv6 == b.ipv6 && a.uid == b.uid)
}
fn rebound(a: &SocketPair, b: &SocketPair) -> bool {
    same_uids(a, b) && a.iter().zip(b).all(|(a, b)| a.inode != b.inode)
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matching_socket_tuple_without_a_real_transition_is_not_proof() {
        let pair = [
            scope::SocketEvidence {
                ipv6: false,
                local: "00000000:CA6C".into(),
                remote: "00000000:0000".into(),
                state: "07".into(),
                uid: 0,
                inode: 1,
            },
            scope::SocketEvidence {
                ipv6: true,
                local: "00000000000000000000000000000000:CA6C".into(),
                remote: "00000000000000000000000000000000:0000".into(),
                state: "07".into(),
                uid: 0,
                inode: 2,
            },
        ];
        assert!(!rebound(&pair, &pair));
        let mut changed = pair.clone();
        changed[0].inode = 3;
        changed[1].inode = 4;
        assert!(rebound(&pair, &changed));
        changed[0].uid = 1000;
        assert!(!rebound(&pair, &changed));
    }
}
