use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

#[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
use blazecore_application::datagram_setup::Disposition;
use blazecore_application::datagram_setup::{
    self, BufferedTarget, Context, Forward, PeekRead, Preparation, Prepared, SelectionResult,
};
use blazecore_domain::datagram_association::{BlockCache, ReplyRoute};
use blazecore_domain::datagram_setup::{EarlyAction, PeekLimit, ReplyFormat};
use blazecore_domain::endpoint::ResolvedEndpoint;

use crate::address::NetLocation;
#[cfg(test)]
use crate::address::ResolvedLocation;
use crate::anti_dpi::UdpFirstProtocol;
use crate::async_stream::AsyncMessageStream;
use crate::client_proxy_chain::ClientChainGroup;
use crate::client_proxy_selector::{
    ClientProxySelector, ConnectDecision, IngressTarget, PreparedDestination,
};
use crate::control::connection_notes::{self, Phase};
use crate::dns::DnsContext;
use crate::resolver::{Resolver, resolve_single_address};
use crate::sniff::udp::{self, AutoAuthority, Hint as DatagramHint};

pub(crate) mod fixed;
mod peek;
pub(crate) mod session;
pub(crate) mod targeted;
pub(crate) use peek::PeekMessageStream;

type AddressedBufferedTarget =
    BufferedTarget<Prepared<NetLocation, Arc<DnsContext>, PreparedDestination>, DatagramHint>;

pub(crate) struct DatagramTarget {
    buffered: AddressedBufferedTarget,
    first: Option<UdpFirstProtocol>,
}

impl DatagramTarget {
    pub(super) fn hint_mut(&mut self) -> Option<&mut DatagramHint> {
        self.buffered.hint_mut()
    }
}

/// Bind addressing and resolution for an association owner.
pub(crate) struct DatagramCapability<'a> {
    selector: &'a ClientProxySelector,
    resolver: &'a Arc<dyn Resolver>,
}

impl<'a> DatagramCapability<'a> {
    pub(crate) fn new(selector: &'a ClientProxySelector, resolver: &'a Arc<dyn Resolver>) -> Self {
        Self { selector, resolver }
    }

    fn context(&self, source: Option<SocketAddr>) -> AddressedContext<'a> {
        AddressedContext {
            selector: self.selector,
            resolver: self.resolver,
            source,
            retain_partial_quic: false,
            auto_authority: None,
            first: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn prepare(
        &self,
        destination: NetLocation,
        packet: &[u8],
    ) -> io::Result<DatagramTarget> {
        self.prepare_buffered(destination, packet, false)
    }

    pub(super) fn prepare_association(
        &self,
        destination: NetLocation,
        packet: &[u8],
    ) -> io::Result<DatagramTarget> {
        self.prepare_buffered(destination, packet, true)
    }

    fn prepare_buffered(
        &self,
        destination: NetLocation,
        packet: &[u8],
        retain_partial_quic: bool,
    ) -> io::Result<DatagramTarget> {
        let mut context = self.context(None);
        context.retain_partial_quic = retain_partial_quic;
        let buffered = datagram_setup::prepare_buffered(&mut context, destination, packet)?;
        let first = (self.selector.can_reject_buffered_udp()
            && matches!(buffered.prepared(), Prepared::Forward(_)))
        .then(|| UdpFirstProtocol::detect(packet));
        Ok(DatagramTarget { buffered, first })
    }
    pub(crate) fn block_cache(&self, target: &DatagramTarget) -> BlockCache {
        let (route, auto_authority) = match target.buffered.prepared() {
            Prepared::Forward(target) if !target.is_fake_dns() => (
                ReplyRoute::Forward,
                self.selector.quic_auto_authority(target),
            ),
            Prepared::Forward(_) => (ReplyRoute::FakeAddress, None),
            Prepared::LocalDns { .. } => (ReplyRoute::LocalDns, None),
        };
        BlockCache::select(
            route,
            needs_datagram_classification(self.selector, auto_authority),
        )
    }

    pub(crate) async fn connect(
        &self,
        target: DatagramTarget,
        require_ip_reply: bool,
        source: Option<SocketAddr>,
    ) -> io::Result<UdpSetup> {
        let mut context = self.context(source);
        context.first = target.first;
        let completed = datagram_setup::setup_buffered(
            &mut context,
            target.buffered,
            reply_format(require_ip_reply),
        )
        .await
        .map_err(fixed::into_io_error)?;
        Ok(UdpSetup {
            stream: completed.outbound,
            reply_identity: completed.reply_identity,
            #[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
            disposition: completed.disposition,
        })
    }

    #[cfg(test)]
    pub(crate) async fn connect_packet(
        &self,
        destination: NetLocation,
        source: Option<SocketAddr>,
        packet: &[u8],
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let target = self.prepare(destination, packet)?;
        Ok(self.connect(target, false, source).await?.stream)
    }
}

fn needs_datagram_classification(
    selector: &ClientProxySelector,
    auto_authority: Option<AutoAuthority>,
) -> bool {
    selector.has_protocol_rules() || auto_authority.is_some()
}

fn reply_format(require_ip_reply: bool) -> ReplyFormat {
    if require_ip_reply {
        ReplyFormat::Ip
    } else {
        ReplyFormat::Wire
    }
}

fn split_target(
    target: IngressTarget,
) -> Prepared<NetLocation, Arc<DnsContext>, PreparedDestination> {
    match target {
        IngressTarget::LocalDns {
            wire_destination,
            context,
        } => Prepared::LocalDns {
            wire: wire_destination,
            service: context,
        },
        IngressTarget::Forward(target) => Prepared::Forward(target),
    }
}

struct AddressedContext<'a> {
    selector: &'a ClientProxySelector,
    resolver: &'a Arc<dyn Resolver>,
    source: Option<SocketAddr>,
    retain_partial_quic: bool,
    auto_authority: Option<AutoAuthority>,
    first: Option<UdpFirstProtocol>,
}

impl<'a> Context for AddressedContext<'a> {
    type Requested = NetLocation;
    type Endpoint = NetLocation;
    type LocalDns = Arc<DnsContext>;
    type Prepared = PreparedDestination;
    type Hint = DatagramHint;
    type Replay = [u8; 0];
    type Route = ForwardRoute<'a>;
    type Connected = Box<dyn AsyncMessageStream>;
    type Error = io::Error;

    fn prepare(&mut self, requested: NetLocation) -> io::Result<Preparation<Self>> {
        let prepared = split_target(self.selector.prepare(requested.into())?);
        self.retain_partial_quic &= matches!(
            &prepared,
            Prepared::Forward(target) if self.selector.should_sniff(target)
        );
        self.auto_authority = match &prepared {
            Prepared::Forward(target) => self.selector.quic_auto_authority(target),
            Prepared::LocalDns { .. } => None,
        };
        Ok(prepared)
    }

    fn has_protocol_rules(&self) -> bool {
        needs_datagram_classification(self.selector, self.auto_authority)
    }

    async fn early_action(&mut self, _: EarlyAction) -> io::Result<()> {
        unreachable!("addressed setup has no framed handshake")
    }

    fn ready_for_route(&mut self) {}

    async fn peek_first(&mut self, _: PeekLimit) -> io::Result<PeekRead<Self::Replay>> {
        unreachable!("addressed setup already owns the first datagram")
    }

    fn classify(&self, datagram: &[u8]) -> Option<Self::Hint> {
        udp::inspect_for_route(
            datagram,
            self.selector.wants_hostname_hint(),
            self.retain_partial_quic,
            self.auto_authority,
        )
    }

    async fn select(
        &mut self,
        prepared: PreparedDestination,
        hint: Option<Self::Hint>,
    ) -> SelectionResult<Self> {
        select_udp_target(self.selector, self.resolver, prepared, hint).await
    }

    fn reject_buffered(&mut self, route: &Self::Route) -> Option<Self::Connected> {
        route.chain.reject_buffered_udp(self.first.take()?)
    }

    async fn resolve_local_reply(&mut self, wire: &NetLocation) -> io::Result<SocketAddr> {
        resolve_single_address(self.resolver, wire).await
    }

    async fn resolve_forward_reply(
        &mut self,
        route: &mut Self::Route,
        target: &NetLocation,
    ) -> io::Result<SocketAddr> {
        if route.chain.is_direct_only() {
            return self
                .selector
                .resolve_direct_udp_peer(
                    &route.routing_resolver,
                    target,
                    route.chain.direct_ip_family(),
                )
                .await;
        }
        resolve_single_address(&route.routing_resolver, target).await
    }

    fn open_local_dns(&mut self, service: Arc<DnsContext>) -> Self::Connected {
        service.udp_stream()
    }

    async fn acquire(
        &mut self,
        route: Self::Route,
        target: ResolvedEndpoint<NetLocation>,
    ) -> io::Result<Self::Connected> {
        let ForwardRoute {
            chain,
            mut info,
            routing_resolver,
        } = route;
        drop(routing_resolver);
        info.source = self.source;
        chain
            .connect_udp_with_info(self.resolver, target.into(), info)
            .await
    }
}

pub(crate) struct UdpSetup {
    pub stream: Box<dyn AsyncMessageStream>,
    pub reply_identity: NetLocation,
    #[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
    pub disposition: Disposition,
}

#[derive(Debug)]
struct PolicyBlock;

impl std::fmt::Display for PolicyBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Destination blocked by routing rules")
    }
}

impl std::error::Error for PolicyBlock {}

fn policy_error() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, PolicyBlock)
}

pub(crate) fn is_policy_block(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<PolicyBlock>())
}

#[cfg(test)]
pub(crate) enum UdpRoute<'a> {
    Local(UdpSetup),
    Forward {
        chain: &'a ClientChainGroup,
        target: ResolvedLocation,
        reply_identity: NetLocation,
        info: crate::control::flows::FlowInfo,
    },
}

#[cfg(test)]
impl UdpRoute<'_> {
    pub(crate) async fn connect(self, resolver: &Arc<dyn Resolver>) -> io::Result<UdpSetup> {
        match self {
            Self::Local(setup) => Ok(setup),
            Self::Forward {
                chain,
                target,
                reply_identity,
                info,
            } => Ok(UdpSetup {
                stream: chain.connect_udp_with_info(resolver, target, info).await?,
                reply_identity,
                disposition: Disposition::Forwarding,
            }),
        }
    }
}

#[cfg(test)]
pub(crate) async fn route_udp<'a>(
    selector: &'a ClientProxySelector,
    destination: NetLocation,
    resolver: &'a Arc<dyn Resolver>,
) -> io::Result<UdpRoute<'a>> {
    route_prepared_udp(
        selector,
        selector.prepare(destination.into())?,
        resolver,
        false,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn connect_udp(
    selector: &ClientProxySelector,
    destination: NetLocation,
    resolver: &Arc<dyn Resolver>,
    source: Option<SocketAddr>,
) -> io::Result<Box<dyn AsyncMessageStream>> {
    connect_udp_packet(selector, destination, resolver, source, &[]).await
}

#[cfg(test)]
async fn connect_udp_packet(
    selector: &ClientProxySelector,
    destination: NetLocation,
    resolver: &Arc<dyn Resolver>,
    source: Option<SocketAddr>,
    packet: &[u8],
) -> io::Result<Box<dyn AsyncMessageStream>> {
    DatagramCapability::new(selector, resolver)
        .connect_packet(destination, source, packet)
        .await
}

#[cfg(test)]
fn existing_target(target: IngressTarget) -> DatagramTarget {
    let hint = match &target {
        IngressTarget::Forward(target) => target.traffic.protocol,
        IngressTarget::LocalDns { .. } => None,
    };
    let hint = hint.map(|protocol| DatagramHint {
        protocol,
        hostname: None,
        pending_initial: None,
        auto_initial: None,
    });
    DatagramTarget {
        buffered: BufferedTarget::new(split_target(target), hint),
        first: None,
    }
}

#[cfg(test)]
pub(crate) async fn connect_prepared_udp(
    selector: &ClientProxySelector,
    target: IngressTarget,
    resolver: &Arc<dyn Resolver>,
    require_ip_reply: bool,
    source: Option<SocketAddr>,
) -> io::Result<UdpSetup> {
    DatagramCapability::new(selector, resolver)
        .connect(existing_target(target), require_ip_reply, source)
        .await
}

#[cfg(test)]
async fn route_prepared_udp<'a>(
    selector: &'a ClientProxySelector,
    target: IngressTarget,
    resolver: &'a Arc<dyn Resolver>,
    require_ip_reply: bool,
) -> io::Result<UdpRoute<'a>> {
    let mut context = DatagramCapability::new(selector, resolver).context(None);
    let routed = datagram_setup::route_buffered(
        &mut context,
        existing_target(target).buffered,
        reply_format(require_ip_reply),
    )
    .await
    .map_err(fixed::into_io_error)?;
    Ok(match routed {
        datagram_setup::Routed::Local(stream, reply_identity) => UdpRoute::Local(UdpSetup {
            stream,
            reply_identity,
            disposition: Disposition::Forwarding,
        }),
        datagram_setup::Routed::Rejected(stream, reply_identity) => UdpRoute::Local(UdpSetup {
            stream,
            reply_identity,
            disposition: Disposition::Rejected,
        }),
        datagram_setup::Routed::Forward {
            route,
            target,
            reply_identity,
        } => UdpRoute::Forward {
            chain: route.chain,
            info: route.info,
            target: target.into(),
            reply_identity,
        },
    })
}

struct ForwardRoute<'a> {
    chain: &'a ClientChainGroup,
    info: crate::control::flows::FlowInfo,
    routing_resolver: Arc<dyn Resolver>,
}

async fn select_udp_target<'a>(
    selector: &'a ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    mut target: PreparedDestination,
    mut hint: Option<DatagramHint>,
) -> io::Result<Option<Forward<NetLocation, ForwardRoute<'a>>>> {
    target.traffic.network = crate::rules::Network::Udp;
    target.traffic.protocol = hint.as_ref().map(|hint| hint.protocol);
    let hostname = hint
        .as_ref()
        .and_then(|hint| hint.hostname.as_deref())
        .filter(|_| selector.should_sniff(&target));
    let mut info = if selector.tracks_flows() {
        let mut info = target.flow_info();
        info.sniff_host = hostname.map(str::to_owned);
        info
    } else {
        Default::default()
    };
    info.sniff_protocol = target.traffic.protocol;
    info.notes = selector.start_notes();
    let routing_resolver =
        connection_notes::resolver(resolver, info.notes.as_ref(), Phase::Routing);
    let routed = selector
        .judge_prepared_with_notes(target, hostname, &routing_resolver, info.notes.as_deref())
        .await?;
    let ConnectDecision::Allow {
        chain_group,
        remote_location,
    } = routed.decision
    else {
        return Ok(None);
    };
    if let Some((authority, version)) = chain_group.auto_quic_target()
        && !hint
            .as_mut()
            .is_some_and(|hint| hint.auto_initial_verified(authority, version))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "anti_dpi_auto http3 requires verified QUIC Initial evidence for its configured version and authority",
        ));
    }
    Ok(Some(Forward {
        wire: routed.wire_destination,
        target: remote_location.into(),
        route: ForwardRoute {
            chain: chain_group,
            info,
            routing_resolver,
        },
    }))
}

#[cfg(test)]
pub(crate) mod tests;
