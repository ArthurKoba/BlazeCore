pub(crate) mod deadline;
pub(crate) mod implicit;
pub(crate) mod native_quic;
pub(crate) mod raw;
mod service;
pub use service::IngressCapability;
pub(crate) use service::IngressService;

use std::io;
use std::sync::Arc;

use blazecore_domain::anti_dpi::{TcpInspectionBudget, TcpInspectionSettings, TcpProtocol};
use tokio::io::AsyncRead;

use crate::address::NetLocation;
use crate::client_proxy_chain::{DialedTcp, TcpPrefix};
use crate::client_proxy_selector::{
    ClientProxySelector, ConnectDecision, IngressTarget, TcpInspection,
};
use crate::control::connection_notes::{self, ConnectionNotes, Phase};
use crate::resolver::Resolver;
use crate::sniff::{HttpHeadFields, SNIFF_TIMEOUT, StreamProbe, ValidatedTls};

use super::tcp_handler::TcpClientSetupResult;

pub(crate) struct PreparedTcp {
    target: IngressTarget,
    prefix: Vec<u8>,
    probe: Option<(StreamProbe, bool)>,
    selected_profile: Option<TcpInspectionSettings>,
    source: Option<std::net::SocketAddr>,
    notes: Option<Arc<ConnectionNotes>>,
}

pub(crate) struct InspectedTcp {
    target: IngressTarget,
    prefix: Vec<u8>,
    hostname: Option<String>,
    http_head_fields: Option<HttpHeadFields>,
    tls: Option<ValidatedTls>,
    source: Option<std::net::SocketAddr>,
    notes: Option<Arc<ConnectionNotes>>,
}

pub(crate) struct RoutedTcp {
    pub wire_destination: NetLocation,
    pub is_local_dns: bool,
    pub setup: Option<TcpClientSetupResult>,
    pub prefix: Vec<u8>,
    direct_bound_addr: Option<std::net::SocketAddr>,
}

pub(crate) struct TcpRoute<'a> {
    wire_destination: NetLocation,
    prefix: Vec<u8>,
    http_head_fields: Option<HttpHeadFields>,
    tls: Option<ValidatedTls>,
    protocol: Option<TcpProtocol>,
    target: TcpRouteTarget<'a>,
    info: crate::control::flows::FlowInfo,
}

enum TcpRouteTarget<'a> {
    LocalDns(Arc<crate::dns::DnsContext>),
    Forward(ConnectDecision<'a>),
}

impl TcpRoute<'_> {
    pub(crate) fn disposition(&self) -> blazecore_domain::ingress::Disposition {
        use blazecore_domain::ingress::Disposition;
        match &self.target {
            TcpRouteTarget::LocalDns(_) => Disposition::LocalDns,
            TcpRouteTarget::Forward(ConnectDecision::Block) => Disposition::Blocked,
            TcpRouteTarget::Forward(ConnectDecision::Allow { .. }) => Disposition::Forward,
        }
    }

    pub(crate) async fn connect(self, resolver: &Arc<dyn Resolver>) -> io::Result<RoutedTcp> {
        let is_local_dns = matches!(&self.target, TcpRouteTarget::LocalDns(_));
        let mut prefix = self.prefix;
        let (setup, direct_bound_addr) = match self.target {
            TcpRouteTarget::LocalDns(context) => (
                Some(TcpClientSetupResult {
                    client_stream: context.tcp_stream(),
                    early_data: None,
                }),
                None,
            ),
            TcpRouteTarget::Forward(ConnectDecision::Allow {
                chain_group,
                remote_location,
            }) => {
                let connected = chain_group
                    .connect_tcp_with_info(
                        remote_location,
                        resolver,
                        self.info,
                        Some(TcpPrefix {
                            bytes: &mut prefix,
                            http_head_fields: self.http_head_fields,
                            tls: self.tls,
                            protocol: self.protocol,
                        }),
                    )
                    .await?;
                (Some(connected.setup), connected.direct_bound_addr)
            }
            TcpRouteTarget::Forward(ConnectDecision::Block) => (None, None),
        };
        Ok(RoutedTcp {
            wire_destination: self.wire_destination,
            is_local_dns,
            setup,
            prefix,
            direct_bound_addr,
        })
    }
}

impl<'a> TcpRoute<'a> {
    async fn dial_for_profile(
        self,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<(NetLocation, DialedTcp<'a>)> {
        debug_assert!(self.prefix.is_empty());
        match self.target {
            TcpRouteTarget::Forward(ConnectDecision::Allow {
                chain_group,
                remote_location,
            }) if chain_group.is_direct_only() && chain_group.needs_tcp_inspection() => {
                let outbound = chain_group
                    .dial_tcp(remote_location, resolver, self.info)
                    .await?;
                Ok((self.wire_destination, outbound))
            }
            _ => Err(io::Error::other(
                "deferred profile requires a selected Direct route",
            )),
        }
    }
}

impl PreparedTcp {
    pub(crate) fn new(
        selector: &ClientProxySelector,
        target: NetLocation,
        mut prefix: Vec<u8>,
    ) -> io::Result<Self> {
        let notes = selector.start_notes();
        if let Some(notes) = &notes {
            notes.event(Phase::Prepare, format_args!("destination {target}"));
        }
        let target = selector.prepare(target.into())?;
        let notes = notes.filter(|_| matches!(target, IngressTarget::Forward(_)));
        let (probe, selected_profile) = if let IngressTarget::Forward(target) = &target {
            let use_hostname = selector.should_sniff(target);
            let inspection = if use_hostname {
                TcpInspection::BeforeRoute
            } else {
                selector.tcp_inspection(target)
            };
            let (probe, settings) = match inspection {
                TcpInspection::Unneeded => (None, None),
                TcpInspection::BeforeRoute => (
                    Some(StreamProbe::from_prefix(std::mem::take(&mut prefix))),
                    None,
                ),
                TcpInspection::SelectedProfile(settings) => (
                    Some(StreamProbe::from_prefix_with_limit(
                        std::mem::take(&mut prefix),
                        settings.limit,
                    )),
                    Some(settings),
                ),
            };
            (probe.map(|probe| (probe, use_hostname)), settings)
        } else {
            (None, None)
        };
        Ok(Self {
            target,
            prefix,
            probe,
            selected_profile,
            source: None,
            notes,
        })
    }

    pub(crate) fn with_source(mut self, source: Option<std::net::SocketAddr>) -> Self {
        self.source = source;
        self
    }

    pub(crate) fn needs_sniff_read(&self) -> bool {
        self.probe
            .as_ref()
            .is_some_and(|(probe, _)| probe.needs_more())
    }

    fn take_selected_profile_probe(&mut self) -> Option<(StreamProbe, TcpInspectionBudget)> {
        let settings = self.selected_profile?;
        if !settings.reject_before_dial && self.needs_sniff_read() {
            return self
                .probe
                .take()
                .map(|(probe, _)| (probe, settings.timeout));
        }
        None
    }

    #[cfg(test)]
    pub(crate) async fn connect<R: AsyncRead + Unpin + ?Sized>(
        self,
        inbound: &mut R,
        selector: &ClientProxySelector,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<RoutedTcp> {
        self.route(inbound, selector, resolver)
            .await?
            .connect(resolver)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn route<'a, R: AsyncRead + Unpin + ?Sized>(
        self,
        inbound: &mut R,
        selector: &'a ClientProxySelector,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<TcpRoute<'a>> {
        self.inspect(inbound)
            .await?
            .evaluate(selector, resolver)
            .await
    }

    pub(crate) async fn inspect<R: AsyncRead + Unpin + ?Sized>(
        mut self,
        inbound: &mut R,
    ) -> io::Result<InspectedTcp> {
        let (hostname, prefix, http_head_fields, tls) =
            if let Some((probe, use_hostname)) = self.probe {
                let timeout = self
                    .selected_profile
                    .map_or(SNIFF_TIMEOUT, |settings| settings.timeout.as_duration());
                let result = probe.finish(inbound, timeout).await?;
                let tls = result.validated_tls();
                if let IngressTarget::Forward(target) = &mut self.target {
                    target.traffic.protocol = result.protocol;
                }
                (
                    if use_hostname { result.hostname } else { None },
                    result.prefix,
                    result.http_head_fields,
                    tls,
                )
            } else {
                (None, self.prefix, None, None)
            };
        Ok(InspectedTcp {
            target: self.target,
            prefix,
            hostname,
            http_head_fields,
            tls,
            source: self.source,
            notes: self.notes,
        })
    }
}

impl InspectedTcp {
    pub(crate) async fn evaluate<'a>(
        self,
        selector: &'a ClientProxySelector,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<TcpRoute<'a>> {
        let Self {
            target,
            prefix,
            hostname,
            http_head_fields,
            tls,
            source,
            notes,
        } = self;
        let mut info = crate::control::flows::FlowInfo::default();
        if selector.tracks_flows()
            && let IngressTarget::Forward(target) = &target
        {
            info = target.flow_info();
            info.source = source;
            info.sniff_host = hostname.clone();
        }
        info.notes = notes;
        let protocol = match &target {
            IngressTarget::Forward(target) => crate::sniff::tcp_protocol(target.traffic.protocol),
            IngressTarget::LocalDns { .. } => None,
        };
        let (wire_destination, target) = match target {
            IngressTarget::LocalDns {
                wire_destination,
                context,
            } => (wire_destination, TcpRouteTarget::LocalDns(context)),
            IngressTarget::Forward(target) => {
                let resolver =
                    connection_notes::resolver(resolver, info.notes.as_ref(), Phase::Routing);
                let routed = selector
                    .judge_prepared_with_notes(
                        target,
                        hostname.as_deref(),
                        &resolver,
                        info.notes.as_deref(),
                    )
                    .await?;
                (
                    routed.wire_destination,
                    TcpRouteTarget::Forward(routed.decision),
                )
            }
        };
        Ok(TcpRoute {
            wire_destination,
            target,
            prefix,
            http_head_fields,
            tls,
            protocol,
            info,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
