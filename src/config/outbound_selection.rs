use super::pem::NamedPems;
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::sync::Arc;

use blazecore_domain::anti_dpi::{DatagramStrategy, Strategy};
use serde::{Deserialize, Serialize};

use super::anti_dpi::{AntiDpiProfileConfig, resolve_profile, write_strategy_kind};
use super::composition::invalid;
use super::{ResolvedClientChain, ResolvedClientConfig, ResolvedClientHop};
use crate::address::{Address, NetLocation};
use crate::option_util::NoneOrSome;
use crate::outbound_selection::{NamedProfile, ProbePlan, ProbeTransport};
use crate::rules::{Network, Predicate, Protocol, Traffic};
use crate::sniff::QuicVersion;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct AutoProfileConfig(AutoProfileOptions);

#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct ResolvedAutoProfileConfig {
    // Keep the configured spelling and references when reporting the resolved rule.
    options: AutoProfileOptions,
    #[serde(skip)]
    plan: Arc<ProbePlan>,
}

impl ResolvedAutoProfileConfig {
    pub(crate) fn into_plan(self) -> Arc<ProbePlan> {
        self.plan
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AutoProfileOptions {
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
}

impl AutoProfileConfig {
    pub(super) fn validate_profiles(
        &self,
        profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    ) -> io::Result<()> {
        self.0.resolve_profiles(profiles).map(|_| ())
    }

    pub(super) fn resolve(
        self,
        chains: &NoneOrSome<ResolvedClientChain>,
        named_pems: &NamedPems,
        predicate: &Predicate,
        profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    ) -> io::Result<ResolvedAutoProfileConfig> {
        let options = self.0;
        let (candidates, fallback) = options.resolve_profiles(profiles)?;
        let plan = options.build_plan(chains, named_pems, predicate, candidates, fallback)?;
        Ok(ResolvedAutoProfileConfig {
            options,
            plan: Arc::new(plan),
        })
    }
}

impl AutoProfileOptions {
    fn resolve_profiles(
        &self,
        profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    ) -> io::Result<(Vec<NamedProfile>, Option<NamedProfile>)> {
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
        let fallback = self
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
        Ok((candidates, fallback))
    }

    fn build_plan(
        &self,
        chains: &NoneOrSome<ResolvedClientChain>,
        named_pems: &NamedPems,
        predicate: &Predicate,
        candidates: Vec<NamedProfile>,
        fallback: Option<NamedProfile>,
    ) -> io::Result<ProbePlan> {
        if self.transport != ProbeTransport::Http3 && self.quic_version.is_some() {
            return Err(invalid(
                "anti_dpi_auto quic_version requires transport: http3",
            ));
        }
        validate_predicate(self.transport, predicate)?;
        validate_tcp_delay(
            fixed_direct(chains)?,
            candidates.iter().chain(fallback.as_ref()),
        )?;
        if self.target.len() > 2048 {
            return Err(invalid("anti_dpi_auto target exceeds 2048 bytes"));
        }
        let url = crate::anti_dpi_probe::parse_url(&self.target)?;
        let destination = target_destination(&url)?;
        let pem = self
            .ca_pem
            .as_ref()
            .map(|name| {
                let pem = named_pems
                    .get(name)
                    .ok_or_else(|| invalid(format!("unknown anti_dpi_auto CA PEM: {name:?}")))?;
                named_pems.charge_expansion(pem.len())?;
                Ok::<_, io::Error>(pem.as_bytes())
            })
            .transpose()?;
        let tls = crate::anti_dpi_probe::probe_tls_config(pem)?;
        Ok(ProbePlan::new(
            url,
            destination,
            tls,
            candidates,
            fallback,
            self.transport,
            self.quic_version.unwrap_or_default(),
        ))
    }
}

fn validate_tcp_delay<'a>(
    hop: &ResolvedClientConfig,
    profiles: impl Iterator<Item = &'a NamedProfile>,
) -> io::Result<()> {
    if hop.tcp_settings.as_ref().is_some_and(|tcp| !tcp.no_delay)
        && let Some(kind) = profiles
            .map(|profile| profile.strategy)
            .find_map(write_strategy_kind)
    {
        return Err(invalid(format!(
            "{kind} requires TCP_NODELAY on the anti_dpi_auto route"
        )));
    }
    Ok(())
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
