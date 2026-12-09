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
    if config.stack == super::tun::TunStack::Hybrid {
        return validate_hybrid(config);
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

fn validate_hybrid(config: &TunConfig) -> io::Result<()> {
    if config.auto_redirect || config.segmentation_offload == Some(true) {
        return Err(invalid(
            "hybrid TUN requires IP capture without TCP redirection or offload",
        ));
    }
    if config.rules.is_unspecified() || config.packet_rules.is_unspecified() {
        return Err(invalid(
            "hybrid TUN requires explicit flow rules and packet_rules",
        ));
    }
    if config.raw_destinations.is_empty() || config.raw_destinations.len() > 1024 {
        return Err(invalid(
            "hybrid TUN requires a bounded nonempty set of raw_destinations",
        ));
    }
    if config.raw_destinations.iter().any(|prefix| {
        prefix.prefix() == 0
            || prefix.ip() != prefix.network()
            || !crate::address::is_unicast_ip(prefix.ip())
    }) {
        return Err(invalid(
            "hybrid TUN raw_destinations must be canonical unicast site prefixes",
        ));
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
