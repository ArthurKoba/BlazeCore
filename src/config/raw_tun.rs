//! Validate the standalone raw-IP TUN before preparing its resources.

use std::io;

use super::{TunConfig, tun::TunResourceLimits, wireguard::invalid};

pub(super) fn validate_source(config: &TunConfig, _attached: bool) -> io::Result<()> {
    if !cfg!(any(unix, windows)) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "stack: raw_ip is unavailable on this platform",
        ));
    }
    if !cfg!(any(feature = "wireguard", feature = "amneziawg")) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "stack: raw_ip requires a WireGuard or AmneziaWG backend",
        ));
    }
    if config.auto_redirect
        || config.sniff
        || config.dns.is_some()
        || config.dns_hijack == Some(true)
        || config.segmentation_offload == Some(true)
        || config.auto_dns == Some(true)
    {
        return Err(invalid(
            "stack: raw_ip does not support offload, sniffing or DNS interception",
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

pub(crate) fn has_flow_limits(limits: &TunResourceLimits, default_buffer: usize) -> bool {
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
