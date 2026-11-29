//! Native QUIC clients share stream setup while retaining their wire replies.
use super::{IngressService, InspectedTcp, PreparedTcp, RoutedTcp, TcpRoute};
use crate::{
    address::NetLocation,
    async_stream::AsyncStream,
    tcp::tcp_handler::TcpClientSetupResult,
    util::{STREAM_SETUP_TIMEOUT, timeout_stream_setup, write_all},
};
use blazecore_application::ingress::{self, Context, Failure, PhaseBoundary, Responses};
use blazecore_domain::ingress::{Disposition, RouteBudgetStart, SetupPhase, SetupStage};
use std::{future::Future, io};
use tokio::{
    io::AsyncWriteExt,
    time::{Instant, error::Elapsed, timeout, timeout_at},
};

pub(crate) type StatusFrame = fn(bool, &str) -> Vec<u8>;

#[derive(Clone, Copy)]
pub(crate) enum Reply {
    Hysteria2(StatusFrame),
    Tuic,
}

pub(crate) struct Established {
    pub inbound: Box<dyn AsyncStream>,
    pub outbound: Box<dyn AsyncStream>,
    pub prefix: Vec<u8>,
}

pub(crate) async fn setup(
    service: IngressService,
    stream: Box<dyn AsyncStream>,
    destination: &NetLocation,
    prefix: Vec<u8>,
    reply: Reply,
) -> io::Result<Option<Established>> {
    let mut wire = Wire {
        stream,
        reply,
        established: false,
        final_prelude_sent: false,
    };
    let acquired = ingress::acquire_route(&mut Routing {
        service: &service,
        wire: &mut wire,
        destination,
        prefix,
        route_deadline: None,
        connect_deadline: None,
    })
    .await;
    drop(service);

    let result = ingress::finish(&mut wire, acquired)
        .await
        .map_err(|failure| reply.setup_error(destination, failure))?;
    let Some(routed) = result else {
        return Ok(None);
    };
    Ok(Some(Established {
        inbound: wire.stream,
        outbound: routed
            .setup
            .expect("acquired routes have a stream")
            .client_stream,
        prefix: routed.prefix,
    }))
}

#[derive(Debug)]
enum SetupFailure {
    Io(io::Error),
    Deadline(Elapsed),
}

impl From<io::Error> for SetupFailure {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl SetupFailure {
    fn kind(&self) -> io::ErrorKind {
        match self {
            Self::Io(error) => error.kind(),
            Self::Deadline(_) => io::ErrorKind::TimedOut,
        }
    }

    fn into_io(self) -> io::Error {
        match self {
            Self::Io(error) => error,
            Self::Deadline(_) => io::Error::new(io::ErrorKind::TimedOut, "stream setup timed out"),
        }
    }
}

impl Reply {
    fn setup_error(
        self,
        destination: &NetLocation,
        failure: ingress::SetupError<SetupFailure>,
    ) -> io::Error {
        match self {
            Self::Hysteria2(_) => {
                let error = failure.error.into_io();
                io::Error::new(
                    error.kind(),
                    format!("TCP setup for {destination} failed: {error}"),
                )
            }
            Self::Tuic => match failure.error {
                SetupFailure::Deadline(elapsed) => io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("client setup to {destination} timed out: {elapsed}"),
                ),
                SetupFailure::Io(error)
                    if matches!(
                        failure.stage,
                        SetupStage::FinalAck | SetupStage::InitialData
                    ) =>
                {
                    error
                }
                SetupFailure::Io(error) => io::Error::new(
                    error.kind(),
                    format!("failed to setup client stream to {destination}: {error}"),
                ),
            },
        }
    }
}

async fn before<T>(
    deadline: Instant,
    future: impl Future<Output = io::Result<T>>,
) -> Result<T, SetupFailure> {
    timeout_at(deadline, future)
        .await
        .map_err(SetupFailure::Deadline)?
        .map_err(SetupFailure::Io)
}

struct Routing<'a, 'w> {
    service: &'a IngressService,
    wire: &'w mut Wire,
    destination: &'a NetLocation,
    prefix: Vec<u8>,
    route_deadline: Option<Instant>,
    connect_deadline: Option<Instant>,
}

impl PhaseBoundary for Routing<'_, '_> {
    fn begin_phase(&mut self, phase: SetupPhase) {
        let deadline = Some(Instant::now() + STREAM_SETUP_TIMEOUT);
        match phase {
            SetupPhase::Route => self.route_deadline = deadline,
            SetupPhase::Connect => self.connect_deadline = deadline,
        }
    }
}

impl<'a> Context for Routing<'a, '_> {
    type Prepared = PreparedTcp;
    type Inspected = InspectedTcp;
    type Route = TcpRoute<'a>;
    type Connected = RoutedTcp;
    type Error = SetupFailure;

    fn route_budget_start(&self) -> RouteBudgetStart {
        RouteBudgetStart::BeforePrepare
    }

    fn prepare(&mut self) -> Result<PreparedTcp, SetupFailure> {
        let target = self.destination.clone();
        Ok(self
            .service
            .prepare(target, std::mem::take(&mut self.prefix))?
            .with_source(self.wire.stream.peer_addr()))
    }

    fn needs_early_ack(&self, prepared: &PreparedTcp) -> bool {
        matches!(self.wire.reply, Reply::Hysteria2(_)) && prepared.needs_sniff_read()
    }

    async fn early_ack(&mut self) -> Result<(), SetupFailure> {
        let Reply::Hysteria2(status) = self.wire.reply else {
            return Ok(());
        };
        let stream = &mut self.wire.stream;
        before(self.route_deadline.unwrap(), async {
            write_all(stream, &status(true, "")).await?;
            stream.flush().await
        })
        .await
    }

    async fn inspect(&mut self, prepared: PreparedTcp) -> Result<InspectedTcp, SetupFailure> {
        before(
            self.route_deadline.unwrap(),
            prepared.inspect(&mut self.wire.stream),
        )
        .await
    }

    async fn evaluate_route(
        &mut self,
        inspected: InspectedTcp,
    ) -> Result<TcpRoute<'a>, SetupFailure> {
        before(
            self.route_deadline.unwrap(),
            self.service.evaluate(inspected),
        )
        .await
    }

    fn disposition(&self, route: &TcpRoute<'a>) -> Disposition {
        route.disposition()
    }

    async fn acquire(&mut self, route: TcpRoute<'a>) -> Result<RoutedTcp, SetupFailure> {
        let routed = before(
            self.connect_deadline.unwrap(),
            route.connect(self.service.resolver()),
        )
        .await?;
        self.wire.established = true;
        Ok(routed)
    }

    async fn final_ack(&mut self, connected: &mut RoutedTcp) -> Result<(), SetupFailure> {
        self.wire.final_ack(connected).await
    }

    async fn initial_data(&mut self, connected: &mut RoutedTcp) -> Result<(), SetupFailure> {
        self.wire.initial_data(connected).await
    }

    async fn failure_reply(
        &mut self,
        failure: Failure<'_, SetupFailure>,
    ) -> Result<(), SetupFailure> {
        self.wire.failure_reply(failure).await
    }

    async fn cleanup(&mut self) {
        self.wire.cleanup().await;
    }
}

struct Wire {
    stream: Box<dyn AsyncStream>,
    reply: Reply,
    established: bool,
    final_prelude_sent: bool,
}

impl Responses for Wire {
    type Connected = RoutedTcp;
    type Error = SetupFailure;

    async fn final_ack(&mut self, routed: &mut RoutedTcp) -> Result<(), SetupFailure> {
        if let Reply::Hysteria2(status) = self.reply {
            hysteria_prelude(
                &mut self.stream,
                routed.setup.as_mut().unwrap(),
                Some(status),
            )
            .await?;
            self.final_prelude_sent = true;
        }
        Ok(())
    }

    async fn initial_data(&mut self, routed: &mut RoutedTcp) -> Result<(), SetupFailure> {
        let setup = routed.setup.as_mut().unwrap();
        match self.reply {
            Reply::Hysteria2(_) if !self.final_prelude_sent => {
                hysteria_prelude(&mut self.stream, setup, None).await?;
            }
            Reply::Hysteria2(_) => {}
            Reply::Tuic => {
                tuic_prelude(&mut self.stream, setup, &routed.prefix).await?;
                drop(std::mem::take(&mut routed.prefix));
            }
        }
        Ok(())
    }

    async fn failure_reply(
        &mut self,
        failure: Failure<'_, SetupFailure>,
    ) -> Result<(), SetupFailure> {
        if let Reply::Hysteria2(status) = self.reply {
            let kind = match failure {
                Failure::Blocked => io::ErrorKind::PermissionDenied,
                Failure::Error { error, .. } => error.kind(),
            };
            hysteria_failure(&mut self.stream, status, kind).await;
        }
        Ok(())
    }

    async fn cleanup(&mut self) {
        if !self.established {
            crate::util::shutdown_stream(&mut self.stream).await;
        }
    }
}

pub(crate) async fn hysteria_prelude(
    server: &mut Box<dyn AsyncStream>,
    setup: &mut TcpClientSetupResult,
    status: Option<StatusFrame>,
) -> io::Result<()> {
    let flow = setup.client_stream.flow().cloned();
    crate::control::tracked_stream::during_flow(
        flow.as_deref(),
        timeout_stream_setup(async {
            if let Some(status) = status {
                write_all(server, &status(true, "")).await?;
            }
            if let Some(data) = setup.early_data.take() {
                write_all(server, &data).await?;
            }
            server.flush().await
        }),
    )
    .await
}

pub(crate) async fn hysteria_failure(
    server: &mut Box<dyn AsyncStream>,
    status: StatusFrame,
    kind: io::ErrorKind,
) {
    let message = match kind {
        io::ErrorKind::PermissionDenied => "connection blocked",
        io::ErrorKind::TimedOut => "connection timed out",
        _ => "connection failed",
    };
    let _ = timeout(crate::util::SHUTDOWN_TIMEOUT, async {
        write_all(server, &status(false, message)).await?;
        server.flush().await
    })
    .await;
}

async fn tuic_prelude(
    server: &mut Box<dyn AsyncStream>,
    setup: &mut TcpClientSetupResult,
    prefix: &[u8],
) -> io::Result<()> {
    let flow = setup.client_stream.flow().cloned();
    crate::control::tracked_stream::during_flow(
        flow.as_deref(),
        timeout_stream_setup(async {
            if let Some(data) = setup.early_data.take() {
                write_all(server, &data).await?;
                server.flush().await?;
            }
            if !prefix.is_empty() {
                write_all(&mut setup.client_stream, prefix).await?;
                setup.client_stream.flush().await?;
            }
            Ok(())
        }),
    )
    .await
}
