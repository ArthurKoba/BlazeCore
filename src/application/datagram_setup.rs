//! Fixed-destination and targeted datagram setup through protocol-neutral effects.
use core::future::Future;
use core::net::SocketAddr;

use blazecore_domain::datagram_setup::{
    DeadlineProfile, EarlyAction, FIRST_DATAGRAM_PEEK, PeekLimit, ReplyFormat, ReplyIdentity,
    SetupBudget,
};
use blazecore_domain::endpoint::{Endpoint, ResolvedEndpoint};
use blazecore_domain::ingress::ReplyCheckpoint;
use blazecore_domain::route_preparation::RouteEndpoint;

#[derive(Clone, Copy)]
pub enum FirstDatagram<'a> {
    Unavailable,
    /// The association driver already owns the packet and will forward it.
    Buffered(&'a [u8]),
    /// Read one framed datagram and retain it for relay.
    Peek,
}

pub struct Request<'a, L> {
    pub requested: L,
    pub first_datagram: FirstDatagram<'a>,
    pub reply_format: ReplyFormat,
    pub early_action: EarlyAction,
    pub deadlines: DeadlineProfile,
}

pub enum Prepared<L, D, F> {
    LocalDns { wire: L, service: D },
    Forward(F),
}

/// The prepared addressed input and its first-packet classification travel
/// together across the association admission boundary.
pub struct BufferedTarget<T, H> {
    prepared: T,
    hint: Option<H>,
}

impl<T, H> BufferedTarget<T, H> {
    pub fn new(prepared: T, hint: Option<H>) -> Self {
        Self { prepared, hint }
    }

    pub fn prepared(&self) -> &T {
        &self.prepared
    }

    pub fn hint_mut(&mut self) -> Option<&mut H> {
        self.hint.as_mut()
    }
}

pub enum PeekRead<P> {
    TimedOut,
    Read { bytes: P, empty_is_eof: bool },
}

pub struct Forward<L, R> {
    pub wire: L,
    pub target: ResolvedEndpoint<L>,
    pub route: R,
}

pub trait Deadlines<E>: Sync {
    fn run<T: Send>(
        &self,
        budget: SetupBudget,
        effect: impl Future<Output = T> + Send,
    ) -> impl Future<Output = Result<T, E>> + Send;
}

pub trait Context: Send + Sized {
    type Requested: Send;
    type Endpoint: RouteEndpoint + Send + Sync;
    type LocalDns: Send;
    type Prepared: Send;
    type Hint: Send;
    type Replay: AsRef<[u8]> + Send;
    type Route: Send;
    type Connected: Send;
    type Error: Send;

    fn prepare(&mut self, requested: Self::Requested) -> Result<Preparation<Self>, Self::Error>;
    fn has_protocol_rules(&self) -> bool;
    fn early_action(
        &mut self,
        action: EarlyAction,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn ready_for_route(&mut self);
    fn peek_first(
        &mut self,
        limit: PeekLimit,
    ) -> impl Future<Output = Result<PeekRead<Self::Replay>, Self::Error>> + Send;
    fn classify(&self, datagram: &[u8]) -> Option<Self::Hint>;
    fn select(
        &mut self,
        prepared: Self::Prepared,
        hint: Option<Self::Hint>,
    ) -> impl Future<Output = SelectionResult<Self>> + Send;
    /// Return a silent destination for a buffered packet rejected by the selected route.
    fn reject_buffered(&mut self, _route: &Self::Route) -> Option<Self::Connected> {
        None
    }
    fn resolve_local_reply(
        &mut self,
        wire: &Self::Endpoint,
    ) -> impl Future<Output = Result<SocketAddr, Self::Error>> + Send;
    fn resolve_forward_reply(
        &mut self,
        route: &mut Self::Route,
        target: &Self::Endpoint,
    ) -> impl Future<Output = Result<SocketAddr, Self::Error>> + Send;
    fn open_local_dns(&mut self, service: Self::LocalDns) -> Self::Connected;
    fn acquire(
        &mut self,
        route: Self::Route,
        target: ResolvedEndpoint<Self::Endpoint>,
    ) -> impl Future<Output = Result<Self::Connected, Self::Error>> + Send;
}

pub type Preparation<C> =
    Prepared<<C as Context>::Endpoint, <C as Context>::LocalDns, <C as Context>::Prepared>;

pub type Buffered<C> = BufferedTarget<Preparation<C>, <C as Context>::Hint>;

pub type SelectionResult<C> =
    Result<Option<Forward<<C as Context>::Endpoint, <C as Context>::Route>>, <C as Context>::Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Prepare,
    EarlyAction,
    Inspect,
    Select,
    ReplyIdentity,
    Acquire,
    Budget(SetupBudget),
}

#[derive(Debug, Eq, PartialEq)]
pub enum Cause<E> {
    Effect(E),
    Blocked,
    EndOfStream,
}

#[derive(Debug)]
pub struct SetupError<E> {
    pub stage: Stage,
    pub cause: Cause<E>,
    pub reply: ReplyCheckpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Forwarding,
    Rejected,
}

pub struct Completed<C: Context> {
    pub outbound: C::Connected,
    pub reply_identity: C::Endpoint,
    pub disposition: Disposition,
    pub replay: Option<C::Replay>,
    pub reply: ReplyCheckpoint,
    pub initial_flush_done: bool,
}

#[derive(Default)]
struct Progress {
    reply: ReplyCheckpoint,
    initial_flush_done: bool,
}

impl Progress {
    fn failure<E>(&self, stage: Stage, cause: Cause<E>) -> SetupError<E> {
        SetupError {
            stage,
            cause,
            reply: self.reply,
        }
    }
}

/// Prepare and classify before the driver looks up a block, reserves capacity,
/// or copies the first datagram into the startup queue.
pub fn prepare_buffered<C: Context>(
    context: &mut C,
    requested: C::Requested,
    packet: &[u8],
) -> Result<Buffered<C>, C::Error> {
    let prepared = context.prepare(requested)?;
    let hint = if context.has_protocol_rules() && matches!(prepared, Prepared::Forward(_)) {
        context.classify(packet)
    } else {
        None
    };
    Ok(BufferedTarget::new(prepared, hint))
}

/// Route already-classified input without consuming the caller's transport
/// operation. The addressed caller owns the setup timeout.
pub async fn route_buffered<C: Context>(
    context: &mut C,
    target: Buffered<C>,
    format: ReplyFormat,
) -> Result<Routed<C>, SetupError<C::Error>> {
    let (routed, _) = select_route(
        context,
        target.prepared,
        Inspection::Classified(target.hint),
        format,
        &Progress::default(),
    )
    .await?;
    Ok(routed)
}

pub async fn setup_buffered<C: Context>(
    context: &mut C,
    target: Buffered<C>,
    format: ReplyFormat,
) -> Result<Completed<C>, SetupError<C::Error>> {
    let routed = route_buffered(context, target, format).await?;
    acquire_route(context, routed, None, &Progress::default()).await
}

pub async fn setup<C: Context, D: Deadlines<C::Error>>(
    context: &mut C,
    deadlines: &D,
    request: Request<'_, C::Requested>,
) -> Result<Completed<C>, SetupError<C::Error>> {
    let mut progress = Progress::default();
    if request.deadlines == DeadlineProfile::WholeSetup {
        let result = deadlines
            .run(
                SetupBudget::Whole,
                setup_inner(context, deadlines, request, &mut progress),
            )
            .await;
        return result.map_err(|error| {
            progress.failure(Stage::Budget(SetupBudget::Whole), Cause::Effect(error))
        })?;
    }
    setup_inner(context, deadlines, request, &mut progress).await
}

async fn setup_inner<C: Context, D: Deadlines<C::Error>>(
    context: &mut C,
    deadlines: &D,
    request: Request<'_, C::Requested>,
    progress: &mut Progress,
) -> Result<Completed<C>, SetupError<C::Error>> {
    let prepared = context
        .prepare(request.requested)
        .map_err(|error| progress.failure(Stage::Prepare, Cause::Effect(error)))?;
    let first_datagram = if matches!(prepared, Prepared::Forward(_)) && context.has_protocol_rules()
    {
        request.first_datagram
    } else {
        FirstDatagram::Unavailable
    };
    if matches!(first_datagram, FirstDatagram::Peek) {
        optimistic(context, progress, request.early_action).await?;
    }
    context.ready_for_route();
    let split = request.deadlines == DeadlineProfile::RouteAndAcquire;
    let route = select_route(
        context,
        prepared,
        Inspection::Raw(first_datagram),
        request.reply_format,
        progress,
    );
    let (routed, replay) = if split {
        deadlines
            .run(SetupBudget::Route, route)
            .await
            .map_err(|error| {
                progress.failure(Stage::Budget(SetupBudget::Route), Cause::Effect(error))
            })??
    } else {
        route.await?
    };
    let acquire = acquire_route(context, routed, replay, progress);
    if split {
        deadlines
            .run(SetupBudget::Acquire, acquire)
            .await
            .map_err(|error| {
                progress.failure(Stage::Budget(SetupBudget::Acquire), Cause::Effect(error))
            })?
    } else {
        acquire.await
    }
}

async fn optimistic<C: Context>(
    context: &mut C,
    progress: &mut Progress,
    action: EarlyAction,
) -> Result<(), SetupError<C::Error>> {
    match action {
        EarlyAction::None => return Ok(()),
        EarlyAction::Flush => {}
        EarlyAction::Acknowledge => progress.reply.commit(),
    }
    context
        .early_action(action)
        .await
        .map_err(|error| progress.failure(Stage::EarlyAction, Cause::Effect(error)))?;
    progress.initial_flush_done = true;
    Ok(())
}

enum Inspection<'a, H> {
    Raw(FirstDatagram<'a>),
    Classified(Option<H>),
}

pub enum Routed<C: Context> {
    Local(C::Connected, C::Endpoint),
    Rejected(C::Connected, C::Endpoint),
    Forward {
        route: C::Route,
        target: ResolvedEndpoint<C::Endpoint>,
        reply_identity: C::Endpoint,
    },
}

async fn select_route<C: Context>(
    context: &mut C,
    prepared: Preparation<C>,
    input: Inspection<'_, C::Hint>,
    format: ReplyFormat,
    progress: &Progress,
) -> Result<(Routed<C>, Option<C::Replay>), SetupError<C::Error>> {
    match prepared {
        Prepared::LocalDns { wire, service } => {
            let identity = match format.identity(wire) {
                ReplyIdentity::Ready(wire) => wire,
                ReplyIdentity::NeedsAddress(wire) => {
                    to_identity(context.resolve_local_reply(&wire).await.map_err(|error| {
                        progress.failure(Stage::ReplyIdentity, Cause::Effect(error))
                    })?)
                }
            };
            // Local DNS stream creation belongs to the route phase.
            Ok((
                Routed::Local(context.open_local_dns(service), identity),
                None,
            ))
        }
        Prepared::Forward(prepared) => {
            let buffered = matches!(&input, Inspection::Classified(_));
            let (hint, replay) = match input {
                Inspection::Raw(raw) => inspect(context, raw, progress).await?,
                Inspection::Classified(hint) => (hint, None),
            };
            let selected = context
                .select(prepared, hint)
                .await
                .map_err(|error| progress.failure(Stage::Select, Cause::Effect(error)))?
                .ok_or_else(|| progress.failure(Stage::Select, Cause::Blocked))?;
            if buffered && let Some(sink) = context.reject_buffered(&selected.route) {
                return Ok((Routed::Rejected(sink, selected.wire), replay));
            }
            let route = forward_identity(context, selected, format)
                .await
                .map_err(|error| progress.failure(Stage::ReplyIdentity, Cause::Effect(error)))?;
            Ok((route, replay))
        }
    }
}

async fn inspect<C: Context>(
    context: &mut C,
    input: FirstDatagram<'_>,
    progress: &Progress,
) -> Result<(Option<C::Hint>, Option<C::Replay>), SetupError<C::Error>> {
    match input {
        FirstDatagram::Unavailable => Ok((None, None)),
        FirstDatagram::Buffered(bytes) => Ok((context.classify(bytes), None)),
        FirstDatagram::Peek => {
            match context
                .peek_first(FIRST_DATAGRAM_PEEK)
                .await
                .map_err(|error| progress.failure(Stage::Inspect, Cause::Effect(error)))?
            {
                PeekRead::TimedOut => Ok((None, None)),
                PeekRead::Read {
                    bytes,
                    empty_is_eof,
                } => {
                    if bytes.as_ref().is_empty() && empty_is_eof {
                        return Err(progress.failure(Stage::Inspect, Cause::EndOfStream));
                    }
                    Ok((context.classify(bytes.as_ref()), Some(bytes)))
                }
            }
        }
    }
}

async fn forward_identity<C: Context>(
    context: &mut C,
    selected: Forward<C::Endpoint, C::Route>,
    format: ReplyFormat,
) -> Result<Routed<C>, C::Error> {
    let Forward {
        wire,
        mut route,
        mut target,
    } = selected;
    let reply_identity = match format.identity(wire) {
        ReplyIdentity::Ready(wire) => wire,
        ReplyIdentity::NeedsAddress(_) => {
            let address = match target.resolved_addr() {
                Some(address) => address,
                None => {
                    let address = context
                        .resolve_forward_reply(&mut route, target.endpoint())
                        .await?;
                    target.set_resolved(address);
                    address
                }
            };
            to_identity(address)
        }
    };
    Ok(Routed::Forward {
        route,
        target,
        reply_identity,
    })
}

fn to_identity<L: RouteEndpoint>(address: SocketAddr) -> L {
    Endpoint::from_ip_addr(address.ip(), address.port()).into()
}

async fn acquire_route<C: Context>(
    context: &mut C,
    routed: Routed<C>,
    replay: Option<C::Replay>,
    progress: &Progress,
) -> Result<Completed<C>, SetupError<C::Error>> {
    let (outbound, reply_identity, disposition) = match routed {
        Routed::Local(outbound, identity) => (outbound, identity, Disposition::Forwarding),
        Routed::Rejected(outbound, identity) => (outbound, identity, Disposition::Rejected),
        Routed::Forward {
            route,
            target,
            reply_identity,
        } => (
            context
                .acquire(route, target)
                .await
                .map_err(|error| progress.failure(Stage::Acquire, Cause::Effect(error)))?,
            reply_identity,
            Disposition::Forwarding,
        ),
    };
    Ok(Completed {
        outbound,
        reply_identity,
        disposition,
        replay,
        reply: progress.reply,
        initial_flush_done: progress.initial_flush_done,
    })
}

#[cfg(test)]
mod tests;
