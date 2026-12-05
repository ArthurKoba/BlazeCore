use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::sync::Arc;

use blazecore_domain::anti_dpi::{DatagramStrategy, Strategy};
use serde::{Deserialize, Serialize};

use super::anti_dpi::{AntiDpiProfileConfig, resolve_profile, write_strategy_kind};
use super::composition::invalid;
use super::{ResolvedClientChain, ResolvedClientConfig, ResolvedClientHop};
use crate::address::{Address, NetLocation};
use crate::option_util::NoneOrSome;
use crate::outbound_selection::{NamedProfile, ProbeTransport};
use crate::rules::{Network, Predicate, Protocol, Traffic};
use crate::sniff::QuicVersion;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutoProfileConfig {
    target: String,
    profiles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback_profile: Option<String>,
    #[serde(default, skip_serializing_if = "ProbeTransport::is_https")]
    transport: ProbeTransport,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_version: Option<QuicVersion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_pem: Option<String>,
    #[serde(skip)]
    candidates: Vec<NamedProfile>,
    #[serde(skip)]
    fallback: Option<NamedProfile>,
    #[serde(skip)]
    resolved: Option<Arc<crate::outbound_selection::ProbePlan>>,
}

impl AutoProfileConfig {
    pub(super) fn bind_profiles(
        &mut self,
        profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    ) -> io::Result<()> {
        if !(1..=4).contains(&self.profiles.len()) {
            return Err(invalid("anti_dpi_auto requires 1 to 4 profiles"));
        }
        let mut names = HashSet::new();
        let mut candidates: Vec<NamedProfile> = Vec::new();
        for name in &self.profiles {
            let strategy = resolve_profile(profiles, name)?;
            validate_candidate(self.transport, strategy)?;
            if !names.insert(name)
                || candidates
                    .iter()
                    .any(|profile| profile.strategy == strategy)
            {
                return Err(invalid("anti_dpi_auto requires distinct profiles"));
            }
            candidates.push(NamedProfile {
                name: Arc::from(name.as_str()),
                strategy,
            });
        }
        self.candidates = candidates;
        self.fallback = self
            .fallback_profile
            .as_ref()
            .map(|name| {
                let strategy = resolve_profile(profiles, name)?;
                validate_candidate(self.transport, strategy)?;
                Ok::<_, io::Error>(NamedProfile {
                    name: Arc::from(name.as_str()),
                    strategy,
                })
            })
            .transpose()?;
        Ok(())
    }

    pub(super) fn resolve(
        &mut self,
        chains: &NoneOrSome<ResolvedClientChain>,
        named_pems: &HashMap<String, String>,
        predicate: &Predicate,
    ) -> io::Result<()> {
        if self.transport != ProbeTransport::Http3 && self.quic_version.is_some() {
            return Err(invalid(
                "anti_dpi_auto quic_version requires transport: http3",
            ));
        }
        validate_predicate(self.transport, predicate)?;
        let hop = fixed_direct(chains)?;
        if hop.tcp_settings.as_ref().is_some_and(|tcp| !tcp.no_delay)
            && let Some(kind) = self
                .candidates
                .iter()
                .chain(self.fallback.as_ref())
                .map(|profile| profile.strategy)
                .find_map(write_strategy_kind)
        {
            return Err(invalid(format!(
                "{kind} requires TCP_NODELAY on the anti_dpi_auto route"
            )));
        }
        if self.target.len() > 2048 {
            return Err(invalid("anti_dpi_auto target exceeds 2048 bytes"));
        }
        let url = crate::anti_dpi_probe::parse_url(&self.target)?;
        let destination = target_destination(&url)?;
        let pem = self
            .ca_pem
            .as_ref()
            .map(|name| {
                named_pems
                    .get(name)
                    .map(String::as_bytes)
                    .ok_or_else(|| invalid(format!("unknown anti_dpi_auto CA PEM: {name:?}")))
            })
            .transpose()?;
        let tls = crate::anti_dpi_probe::probe_tls_config(pem)?;
        self.resolved = Some(Arc::new(crate::outbound_selection::ProbePlan::new(
            url,
            destination,
            tls,
            self.candidates.clone(),
            self.fallback.clone(),
            self.transport,
            self.quic_version.unwrap_or_default(),
        )));
        Ok(())
    }

    pub(crate) fn plan(&self) -> io::Result<Arc<crate::outbound_selection::ProbePlan>> {
        self.resolved
            .clone()
            .ok_or_else(|| invalid("unresolved anti_dpi_auto plan"))
    }
}

fn validate_candidate(transport: ProbeTransport, strategy: Strategy) -> io::Result<()> {
    match (transport, strategy) {
        (ProbeTransport::Https, Strategy::Stream(_) | Strategy::TcpPipeline { .. })
        | (
            ProbeTransport::Http3,
            Strategy::Datagram(
                DatagramStrategy::QuicInitialRepeat(_) | DatagramStrategy::QuicInitialReorder(_),
            ),
        ) => Ok(()),
        (ProbeTransport::Https, _) => Err(invalid("anti_dpi_auto requires TLS-capable profiles")),
        (ProbeTransport::Http3, _) => Err(invalid(
            "anti_dpi_auto http3 requires QUIC Initial repeat or reorder profiles",
        )),
    }
}

fn validate_predicate(transport: ProbeTransport, predicate: &Predicate) -> io::Result<()> {
    let (network, protocol, message) = match transport {
        ProbeTransport::Https => (
            Network::Tcp,
            Protocol::Tls,
            "anti_dpi_auto requires a rule that can match TLS over TCP",
        ),
        ProbeTransport::Http3 => (
            Network::Udp,
            Protocol::Quic,
            "anti_dpi_auto http3 requires a rule that can match QUIC over UDP",
        ),
    };
    if predicate.may_match_traffic(Traffic {
        network,
        protocol: Some(protocol),
    }) {
        Ok(())
    } else {
        Err(invalid(message))
    }
}

fn fixed_direct(chains: &NoneOrSome<ResolvedClientChain>) -> io::Result<&ResolvedClientConfig> {
    let mut chains = chains.iter();
    let error = || invalid("anti_dpi_auto requires one fixed Direct hop");
    let (Some(chain), None) = (chains.next(), chains.next()) else {
        return Err(error());
    };
    let mut hops = chain.hops.iter();
    if let (Some(ResolvedClientHop::Single(hop)), None) = (hops.next(), hops.next())
        && hop.protocol.is_direct()
    {
        return Ok(hop);
    }
    Err(error())
}

fn target_destination(url: &url::Url) -> io::Result<NetLocation> {
    let address = match url.host().expect("validated HTTPS host") {
        url::Host::Domain(host) => {
            Address::Hostname(crate::rules::domain::normalize(host)?.into_owned())
        }
        url::Host::Ipv4(ip) => Address::Ipv4(ip),
        url::Host::Ipv6(ip) => Address::Ipv6(ip),
    };
    let port = url.port_or_known_default().expect("HTTPS port");
    if port == 0 || address.hostname() == Some("") {
        return Err(invalid("anti_dpi_auto requires a host and nonzero port"));
    }
    Ok(NetLocation::new(address, port))
}
