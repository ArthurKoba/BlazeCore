//! Validate the standalone raw-IP TUN before preparing its resources.

use std::io;

use super::{TunConfig, tun::TunResourceLimits, wireguard::invalid};

#[cfg(all(target_os = "linux", any(feature = "wireguard", feature = "amneziawg")))]
mod plan;
#[cfg(all(target_os = "linux", any(feature = "wireguard", feature = "amneziawg")))]
pub(crate) use plan::{RawTunnelPlan, prepare};

pub(super) fn validate_source(config: &TunConfig, attached: bool) -> io::Result<()> {
    if !cfg!(target_os = "linux") || attached {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "stack: raw_ip requires a standalone Linux process with an inherited TUN descriptor",
        ));
    }
    if !cfg!(any(feature = "wireguard", feature = "amneziawg")) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "stack: raw_ip requires a WireGuard or AmneziaWG backend",
        ));
    }
    if !config.device_fd.is_some_and(|fd| fd >= 0)
        || config.device_name.is_some()
        || config.address.is_some()
        || config.netmask.is_some()
        || config.destination.is_some()
        || config.has_managed_options()
    {
        return Err(invalid(
            "stack: raw_ip requires device_fd without managed or device creation settings",
        ));
    }
    if config.sniff
        || config.dns.is_some()
        || config.dns_hijack == Some(true)
        || config.packet_information == Some(true)
        || config.segmentation_offload == Some(true)
    {
        return Err(invalid(
            "stack: raw_ip requires unframed packets without offload, sniffing or DNS handling",
        ));
    }
    if !config.tcp_enabled
        || !config.udp_enabled
        || !config.icmp_enabled
        || has_flow_limits(
            &config.resource_limits,
            TunResourceLimits::default().tcp_buffer_size,
        )
    {
        return Err(invalid("stack: raw_ip does not accept flow controls"));
    }
    Ok(())
}

fn has_flow_limits(limits: &TunResourceLimits, default_buffer: usize) -> bool {
    limits.tcp_buffer_size != default_buffer
        || [
            limits.tcp_memory_bytes,
            limits.max_tcp_connections,
            limits.max_udp_sessions,
            limits.max_udp_destinations,
            limits.max_udp_destinations_per_session,
            limits.max_udp_queued_bytes,
        ]
        .into_iter()
        .any(|value| value.is_some())
}
