use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use blazecore_application::datagram_setup::{
    self, BufferedTarget, Context, Forward, PeekRead, Preparation, Prepared, SelectionResult,
};
use blazecore_domain::datagram_association::{BlockCache, ReplyRoute};
use blazecore_domain::datagram_setup::{EarlyAction, PeekLimit, ReplyFormat};
use blazecore_domain::endpoint::ResolvedEndpoint;

use crate::address::NetLocation;
#[cfg(test)]
use crate::address::ResolvedLocation;
use crate::async_stream::AsyncMessageStream;
use crate::client_proxy_chain::ClientChainGroup;
use crate::client_proxy_selector::{
    ClientProxySelector, ConnectDecision, IngressTarget, PreparedDestination,
};
use crate::control::connection_notes::{self, Phase};
use crate::dns::DnsContext;
use crate::resolver::{Resolver, resolve_single_address};

pub(crate) mod fixed;
mod peek;
pub(crate) mod session;
pub(crate) mod targeted;
pub(crate) use peek::PeekMessageStream;

pub(crate) type DatagramTarget = BufferedTarget<
    Prepared<NetLocation, Arc<DnsContext>, PreparedDestination>,
    crate::rules::Protocol,
>;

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
        }
    }

    pub(crate) fn prepare(
        &self,
        destination: NetLocation,
        packet: &[u8],
    ) -> io::Result<DatagramTarget> {
        datagram_setup::prepare_buffered(&mut self.context(None), destination, packet)
    }

    pub(crate) fn block_cache(&self, target: &DatagramTarget) -> BlockCache {
        let route = match target.prepared() {
            Prepared::Forward(target) if target.is_fake_dns() => ReplyRoute::FakeAddress,
            Prepared::Forward(_) => ReplyRoute::Forward,
            Prepared::LocalDns { .. } => ReplyRoute::LocalDns,
        };
        BlockCache::select(route, self.selector.has_protocol_rules())
    }

    pub(crate) async fn connect(
        &self,
        target: DatagramTarget,
        require_ip_reply: bool,
        source: Option<SocketAddr>,
    ) -> io::Result<UdpSetup> {
        let mut context = self.context(source);
        let completed =
            datagram_setup::setup_buffered(&mut context, target, reply_format(require_ip_reply))
                .await
                .map_err(fixed::into_io_error)?;
        Ok(UdpSetup {
            stream: completed.outbound,
            reply_identity: completed.reply_identity,
        })
    }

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
}

impl<'a> Context for AddressedContext<'a> {
    type Requested = NetLocation;
    type Endpoint = NetLocation;
    type LocalDns = Arc<DnsContext>;
    type Prepared = PreparedDestination;
    type Hint = crate::rules::Protocol;
    type Replay = [u8; 0];
    type Route = ForwardRoute<'a>;
    type Connected = Box<dyn AsyncMessageStream>;
    type Error = io::Error;

    fn prepare(&mut self, requested: NetLocation) -> io::Result<Preparation<Self>> {
        self.selector.prepare(requested.into()).map(split_target)
    }

    fn has_protocol_rules(&self) -> bool {
        self.selector.has_protocol_rules()
    }

    async fn early_action(&mut self, _: EarlyAction) -> io::Result<()> {
        unreachable!("addressed setup has no framed handshake")
    }

    fn ready_for_route(&mut self) {}

    async fn peek_first(&mut self, _: PeekLimit) -> io::Result<PeekRead<Self::Replay>> {
        unreachable!("addressed setup already owns the first datagram")
    }

    fn classify(&self, datagram: &[u8]) -> Option<Self::Hint> {
        crate::sniff::udp::classify(datagram)
    }

    async fn select(
        &mut self,
        mut prepared: PreparedDestination,
        hint: Option<Self::Hint>,
    ) -> SelectionResult<Self> {
        prepared.traffic.protocol = hint;
        select_udp_target(self.selector, self.resolver, prepared).await
    }

    async fn resolve_local_reply(&mut self, wire: &NetLocation) -> io::Result<SocketAddr> {
        resolve_single_address(self.resolver, wire).await
    }

    async fn resolve_forward_reply(
        &mut self,
        route: &mut Self::Route,
        target: &NetLocation,
    ) -> io::Result<SocketAddr> {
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
    BufferedTarget::new(split_target(target), hint)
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
        existing_target(target),
        reply_format(require_ip_reply),
    )
    .await
    .map_err(fixed::into_io_error)?;
    Ok(match routed {
        datagram_setup::Routed::Local(stream, reply_identity) => UdpRoute::Local(UdpSetup {
            stream,
            reply_identity,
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
) -> io::Result<Option<Forward<NetLocation, ForwardRoute<'a>>>> {
    target.traffic.network = crate::rules::Network::Udp;
    let mut info = if selector.tracks_flows() {
        target.flow_info()
    } else {
        Default::default()
    };
    info.notes = selector.start_notes();
    let routing_resolver =
        connection_notes::resolver(resolver, info.notes.as_ref(), Phase::Routing);
    let routed = selector
        .judge_prepared_with_notes(target, None, &routing_resolver, info.notes.as_deref())
        .await?;
    let ConnectDecision::Allow {
        chain_group,
        remote_location,
    } = routed.decision
    else {
        return Ok(None);
    };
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
