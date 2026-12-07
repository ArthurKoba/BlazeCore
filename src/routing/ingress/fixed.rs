use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use blazecore_application::datagram_setup::{
    self, Cause, Context, Deadlines, FirstDatagram, PeekRead, Preparation, Prepared,
    SelectionResult, SetupError, Stage,
};
use blazecore_domain::datagram_setup::{PeekLimit, ReplyFormat, SetupBudget};
use blazecore_domain::endpoint::ResolvedEndpoint;
use blazecore_domain::ingress::ReplyCheckpoint;

use crate::address::NetLocation;
use crate::async_stream::{AsyncFlushMessage, AsyncMessageStream, AsyncStream};
use crate::client_proxy_selector::{ClientProxySelector, IngressTarget, PreparedDestination};
use crate::dns::DnsContext;
use crate::resolver::{Resolver, resolve_single_address};
use crate::vless::VlessMessageStream;

use super::{ForwardRoute, PeekMessageStream, UdpSetup, policy_error, select_udp_target};

pub(crate) use blazecore_domain::datagram_setup::{DeadlineProfile, EarlyAction};

pub(crate) struct FixedRequest {
    pub destination: NetLocation,
    pub source: Option<SocketAddr>,
    pub early_action: EarlyAction,
    pub deadlines: DeadlineProfile,
}

pub(crate) struct FixedSetup {
    pub outbound: UdpSetup,
    pub reply: ReplyCheckpoint,
    pub initial_flush_done: bool,
}

pub(crate) type FixedError = SetupError<io::Error>;

pub(crate) type FixedUdpStream = PeekMessageStream<Box<dyn AsyncMessageStream>>;

/// Setup for a framed fixed UDP stream, bound to the selected ingress at composition.
#[async_trait::async_trait]
pub(crate) trait FixedUdpSetup: Send + Sync {
    async fn setup(
        &self,
        inbound: &mut dyn FixedInbound,
        resolver: &Arc<dyn Resolver>,
        request: FixedRequest,
    ) -> Result<FixedSetup, FixedError>;
}

#[derive(Clone)]
pub struct FixedUdpIngress(Arc<dyn FixedUdpSetup>);

impl std::fmt::Debug for FixedUdpIngress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FixedUdpIngress")
            .finish_non_exhaustive()
    }
}

impl FixedUdpIngress {
    pub(crate) fn new(setup: Arc<dyn FixedUdpSetup>) -> Self {
        Self(setup)
    }

    pub(crate) async fn setup(
        self,
        inbound: &mut dyn FixedInbound,
        resolver: &Arc<dyn Resolver>,
        request: FixedRequest,
    ) -> Result<FixedSetup, FixedError> {
        self.0.setup(inbound, resolver, request).await
    }
}

#[async_trait::async_trait]
impl FixedUdpSetup for ClientProxySelector {
    async fn setup(
        &self,
        inbound: &mut dyn FixedInbound,
        resolver: &Arc<dyn Resolver>,
        request: FixedRequest,
    ) -> Result<FixedSetup, FixedError> {
        setup_fixed(inbound, self, resolver, SetupTimeout::STANDARD, request).await
    }
}

pub(crate) fn route_permission_denial(failure: &FixedError) -> bool {
    matches!(
        failure.stage,
        Stage::Inspect | Stage::Select | Stage::ReplyIdentity | Stage::Budget(SetupBudget::Route)
    ) && match &failure.cause {
        Cause::Blocked => true,
        Cause::Effect(error) => error.kind() == io::ErrorKind::PermissionDenied,
        Cause::EndOfStream => false,
    }
}

pub(crate) fn into_io_error(failure: FixedError) -> io::Error {
    match failure.cause {
        Cause::Blocked => policy_error(),
        Cause::Effect(error) => error,
        Cause::EndOfStream => io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "UDP stream closed before first datagram",
        ),
    }
}

pub(crate) struct SetupTimeout {
    duration: Duration,
    message: &'static str,
}

impl SetupTimeout {
    pub(crate) const STANDARD: Self =
        Self::new(crate::util::STREAM_SETUP_TIMEOUT, "stream setup timed out");

    pub(crate) const fn new(duration: Duration, message: &'static str) -> Self {
        Self { duration, message }
    }
}

impl Deadlines<io::Error> for SetupTimeout {
    async fn run<T: Send>(
        &self,
        _: SetupBudget,
        effect: impl Future<Output = T> + Send,
    ) -> io::Result<T> {
        tokio::time::timeout(self.duration, effect)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, self.message))
    }
}

/// Inbound framing and first-datagram operations used during fixed UDP setup.
/// Relay keeps the concrete framed stream once setup completes.
#[async_trait::async_trait]
pub(crate) trait FixedInbound: Send {
    async fn early_action(&mut self, action: EarlyAction) -> io::Result<()>;

    fn ready_for_route(&mut self);

    async fn capture(&mut self, limit: PeekLimit) -> io::Result<PeekRead<Box<[u8]>>>;

    fn replay(&mut self, packet: Option<Box<[u8]>>);
}

#[async_trait::async_trait]
impl<S: AsyncMessageStream> FixedInbound for PeekMessageStream<S> {
    async fn early_action(&mut self, action: EarlyAction) -> io::Result<()> {
        debug_assert_eq!(action, EarlyAction::Flush);
        futures::future::poll_fn(|cx| Pin::new(&mut *self).poll_flush_message(cx)).await
    }

    fn ready_for_route(&mut self) {}

    async fn capture(&mut self, limit: PeekLimit) -> io::Result<PeekRead<Box<[u8]>>> {
        PeekMessageStream::capture(self, limit).await
    }

    fn replay(&mut self, packet: Option<Box<[u8]>>) {
        PeekMessageStream::replay(self, packet);
    }
}

pub(crate) trait Acknowledge<S>: Send {
    fn acknowledge(&mut self, stream: &mut S) -> impl Future<Output = io::Result<()>> + Send;
}

pub(crate) struct DeferredVless<S, A> {
    stream: Option<S>,
    framed: Option<PeekMessageStream<VlessMessageStream<S>>>,
    acknowledge: A,
}

impl<S: AsyncStream, A> DeferredVless<S, A> {
    pub(crate) fn new(stream: S, acknowledge: A) -> Self {
        Self {
            stream: Some(stream),
            framed: None,
            acknowledge,
        }
    }

    pub(crate) fn into_framed(self) -> PeekMessageStream<VlessMessageStream<S>> {
        self.framed.expect("routed datagram stream has been framed")
    }
    fn framed(&mut self) -> &mut PeekMessageStream<VlessMessageStream<S>> {
        self.framed.get_or_insert_with(|| {
            let stream = self.stream.take().expect("unframed datagram stream");
            PeekMessageStream::new(VlessMessageStream::new(stream))
        })
    }
}

#[async_trait::async_trait]
impl<S: AsyncStream, A: Acknowledge<S>> FixedInbound for DeferredVless<S, A> {
    async fn early_action(&mut self, action: EarlyAction) -> io::Result<()> {
        debug_assert_eq!(action, EarlyAction::Acknowledge);
        let stream = self.stream.as_mut().expect("early reply precedes framing");
        self.acknowledge.acknowledge(stream).await
    }

    fn ready_for_route(&mut self) {
        self.framed();
    }

    async fn capture(&mut self, limit: PeekLimit) -> io::Result<PeekRead<Box<[u8]>>> {
        self.framed().capture(limit).await
    }

    fn replay(&mut self, packet: Option<Box<[u8]>>) {
        self.framed().replay(packet);
    }
}

pub(crate) async fn setup_fixed<I: FixedInbound + ?Sized>(
    inbound: &mut I,
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    timeout: SetupTimeout,
    request: FixedRequest,
) -> Result<FixedSetup, FixedError> {
    let mut context = FixedContext {
        inbound,
        selector,
        resolver,
        source: request.source,
        auto_authority: None,
    };
    let result = datagram_setup::setup(
        &mut context,
        &timeout,
        datagram_setup::Request {
            requested: request.destination,
            first_datagram: FirstDatagram::Peek,
            reply_format: ReplyFormat::Wire,
            early_action: request.early_action,
            deadlines: request.deadlines,
        },
    )
    .await?;
    context.inbound.replay(result.replay);
    Ok(FixedSetup {
        outbound: UdpSetup {
            stream: result.outbound,
            reply_identity: result.reply_identity,
            #[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
            disposition: result.disposition,
        },
        reply: result.reply,
        initial_flush_done: result.initial_flush_done,
    })
}

struct FixedContext<'a, I: ?Sized> {
    inbound: &'a mut I,
    selector: &'a ClientProxySelector,
    resolver: &'a Arc<dyn Resolver>,
    source: Option<SocketAddr>,
    auto_authority: Option<crate::sniff::udp::AutoAuthority>,
}

impl<'a, I: FixedInbound + ?Sized> Context for FixedContext<'a, I> {
    type Requested = NetLocation;
    type Endpoint = NetLocation;
    type LocalDns = Arc<DnsContext>;
    type Prepared = PreparedDestination;
    type Hint = crate::sniff::udp::Hint;
    type Replay = Box<[u8]>;
    type Route = ForwardRoute<'a>;
    type Connected = Box<dyn AsyncMessageStream>;
    type Error = io::Error;

    fn prepare(&mut self, requested: NetLocation) -> io::Result<Preparation<Self>> {
        match self.selector.prepare(requested.into())? {
            IngressTarget::LocalDns {
                wire_destination,
                context,
            } => Ok(Prepared::LocalDns {
                wire: wire_destination,
                service: context,
            }),
            IngressTarget::Forward(target) => {
                self.auto_authority = self.selector.quic_auto_authority(&target);
                Ok(Prepared::Forward(target))
            }
        }
    }

    fn has_protocol_rules(&self) -> bool {
        self.selector.has_protocol_rules() || self.auto_authority.is_some()
    }

    async fn early_action(&mut self, action: EarlyAction) -> io::Result<()> {
        self.inbound.early_action(action).await
    }

    fn ready_for_route(&mut self) {
        self.inbound.ready_for_route();
    }

    async fn peek_first(&mut self, limit: PeekLimit) -> io::Result<PeekRead<Self::Replay>> {
        self.inbound.capture(limit).await
    }

    fn classify(&self, datagram: &[u8]) -> Option<Self::Hint> {
        crate::sniff::udp::inspect_for_route(
            datagram,
            self.selector.wants_hostname_hint(),
            false,
            self.auto_authority,
        )
    }

    async fn select(
        &mut self,
        prepared: Self::Prepared,
        hint: Option<Self::Hint>,
    ) -> SelectionResult<Self> {
        select_udp_target(self.selector, self.resolver, prepared, hint).await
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
