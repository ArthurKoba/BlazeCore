use std::{io, net::SocketAddr};

use ipnetwork::IpNetwork;

use crate::{
    config::{Config, ResolvedConfig, tun::TunRecord},
    tun::WindowsDeviceConfig,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Spec {
    pub(super) device: WindowsDeviceConfig,
    pub(super) routes: Vec<IpNetwork>,
    pub(super) bootstrap: Vec<SocketAddr>,
    pub(super) dns: Vec<std::net::IpAddr>,
}

impl Spec {
    pub(super) fn from_configs(configs: &[Config]) -> io::Result<Option<Self>> {
        Self::from_tuns(configs.iter().filter_map(|config| match config {
            Config::TunServer(tun) => Some(tun),
            _ => None,
        }))
    }

    pub(super) fn from_resolved(configs: &[ResolvedConfig]) -> io::Result<Option<Self>> {
        for config in configs {
            if let ResolvedConfig::TunServer(tun) = config
                && let Some(guid) = tun.windows_packet_bridge
            {
                WindowsDeviceConfig::for_packet_bridge(tun, guid)?;
            }
        }
        Self::from_tuns(configs.iter().filter_map(|config| match config {
            ResolvedConfig::TunServer(tun) if tun.windows_packet_bridge.is_none() => {
                Some(&tun.settings)
            }
            _ => None,
        }))
    }

    fn from_tuns<'a, R: 'a, D: 'a>(
        tuns: impl IntoIterator<Item = &'a TunRecord<R, D>>,
    ) -> io::Result<Option<Self>> {
        let mut selected = None;
        for tun in tuns {
            if tun.auto_route {
                if selected.is_some() {
                    return Err(invalid("only one auto_route TUN is supported per process"));
                }
                selected = Some(Self::new(tun)?);
            } else {
                if tun.has_network_automation_options() {
                    return Err(invalid("TUN network automation options require auto_route"));
                }
                WindowsDeviceConfig::new(tun)?;
            }
        }
        Ok(selected)
    }

    fn new<R, D>(tun: &TunRecord<R, D>) -> io::Result<Self> {
        if tun.auto_redirect || tun.linux.is_some() {
            return Err(invalid("auto_redirect and linux options require Linux"));
        }
        if !tun.tcp_enabled || !tun.udp_enabled {
            return Err(invalid("managed TUN requires TCP and UDP handling"));
        }
        let device = WindowsDeviceConfig::new(tun)?;
        let mut routes = capture_routes(
            &device.networks,
            &tun.route_address,
            &tun.route_exclude_address,
        )?;
        let bootstrap = tun.bootstrap_dns.clone();
        validate_bootstrap(&bootstrap, &device.networks)?;
        let dns = if tun.auto_dns_enabled() {
            if tun.dns_hijack == Some(false) {
                return Err(invalid("auto_dns requires dns_hijack"));
            }
            dns_addresses(&device.networks)?
        } else {
            Vec::new()
        };
        for peer in &dns {
            if tun
                .route_exclude_address
                .iter()
                .any(|network| network.contains(*peer))
            {
                return Err(invalid(
                    "route_exclude_address covers the Windows TUN DNS peer",
                ));
            }
            let host = IpNetwork::from(*peer);
            if !routes.contains(&host) {
                routes.push(host);
            }
        }
        Ok(Self {
            device,
            routes,
            bootstrap,
            dns,
        })
    }
}

fn validate_bootstrap(endpoints: &[SocketAddr], networks: &[IpNetwork]) -> io::Result<()> {
    if endpoints.is_empty() || endpoints.len() > 8 {
        return Err(invalid(
            "auto_route requires 1-8 literal bootstrap_dns socket addresses",
        ));
    }
    for endpoint in endpoints {
        let ip = endpoint.ip();
        if endpoint.port() == 0
            || ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip != ip.to_canonical()
            || matches!(endpoint, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0 || v6.ip().is_unicast_link_local())
            || networks.iter().any(|network| network.contains(ip))
        {
            return Err(invalid(
                "bootstrap_dns requires a nonlocal upstream outside the TUN subnets",
            ));
        }
    }
    Ok(())
}

fn dns_addresses(networks: &[IpNetwork]) -> io::Result<Vec<std::net::IpAddr>> {
    networks
        .iter()
        .map(|network| {
            let dns = crate::config::tun::next_ip_address(network.ip())
                .ok_or_else(|| invalid("TUN address has no adjacent DNS address"))?;
            if !network.contains(dns)
                || matches!(network, IpNetwork::V4(v4) if std::net::IpAddr::V4(v4.broadcast()) == dns)
            {
                return Err(invalid("auto_dns requires space after each TUN address for a DNS peer"));
            }
            Ok(dns)
        })
        .collect()
}

fn capture_routes(
    networks: &[IpNetwork],
    includes: &[IpNetwork],
    excludes: &[IpNetwork],
) -> io::Result<Vec<IpNetwork>> {
    let mut pending = if includes.is_empty() {
        networks
            .iter()
            .map(|network| {
                if network.is_ipv4() {
                    "0.0.0.0/0"
                } else {
                    "::/0"
                }
                .parse()
                .unwrap()
            })
            .collect()
    } else {
        includes.iter().copied().map(canonical).collect::<Vec<_>>()
    };
    let mut routes = Vec::new();
    while let Some(route) = pending.pop() {
        if !networks
            .iter()
            .any(|network| network.is_ipv6() == route.is_ipv6())
        {
            return Err(invalid("route_address selects an unconfigured IP family"));
        }
        if excludes.iter().any(|excluded| covers(*excluded, route)) {
            continue;
        }
        if route.prefix() == 0 || excludes.iter().any(|excluded| covers(route, *excluded)) {
            pending.extend(split(route));
        } else {
            routes.push(route);
        }
    }
    routes.sort_unstable();
    routes.dedup();
    if routes.is_empty() {
        return Err(invalid(
            "managed TUN has no capture routes after exclusions",
        ));
    }
    Ok(routes)
}

fn canonical(network: IpNetwork) -> IpNetwork {
    IpNetwork::new(network.network(), network.prefix()).unwrap()
}

fn covers(outer: IpNetwork, inner: IpNetwork) -> bool {
    outer.prefix() <= inner.prefix() && outer.contains(inner.network())
}

fn split(route: IpNetwork) -> [IpNetwork; 2] {
    use std::net::IpAddr;
    let prefix = route.prefix() + 1;
    let low = route.network();
    let high = match low {
        IpAddr::V4(ip) => IpAddr::V4((u32::from(ip) | (1 << (32 - prefix))).into()),
        IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) | (1 << (128 - prefix))).into()),
    };
    [low, high].map(|address| IpNetwork::new(address, prefix).unwrap())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests;
