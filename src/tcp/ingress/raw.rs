use super::{
    IngressService, InspectedTcp, PreparedTcp, RoutedTcp, TcpRoute,
    deadline::{Deadline, is_phase_timeout},
};
use crate::{address::NetLocation, async_stream::AsyncStream, control::flows::FlowEntry};
use blazecore_application::ingress::{Context, Failure, PhaseBoundary};
use blazecore_domain::ingress::{Disposition, RouteBudgetStart, SetupPhase, SetupStage};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::AsyncWriteExt;

pub(crate) struct Request {
    pub target: NetLocation,
    pub source: Option<SocketAddr>,
    pub prefix: Vec<u8>,
    pub success: Option<Box<[u8]>>,
    pub failure: Option<fn(io::ErrorKind) -> Vec<u8>>,
    pub need_flush: bool,
    pub timeout: Duration,
}
pub(crate) async fn setup(
    service: &IngressService,
    stream: Box<dyn AsyncStream>,
    request: Request,
) -> io::Result<Option<(Box<dyn AsyncStream>, RoutedTcp)>> {
    let mut context = Raw {
        service,
        stream: Some(stream),
        request,
        route_deadline: None,
        connect_deadline: None,
        prelude_deadline: None,
        cleanup_deadline: None,
        ready: false,
        flow: None,
    };
    match blazecore_application::ingress::setup(&mut context).await {
        Ok(Some(routed)) => Ok(Some((context.stream.take().unwrap(), routed))),
        Ok(None) => Ok(None),
        Err(error) => {
            if matches!(error.stage, SetupStage::FinalAck | SetupStage::InitialData) {
                return Err(error.error);
            }
            let message = if is_phase_timeout(&error.error) {
                format!(
                    "client setup to {} timed out: {}",
                    context.request.target, error.error
                )
            } else {
                format!(
                    "failed to setup client stream to {}: {}",
                    context.request.target, error.error
                )
            };
            Err(io::Error::new(error.error.kind(), message))
        }
    }
}
struct Raw<'a> {
    service: &'a IngressService,
    stream: Option<Box<dyn AsyncStream>>,
    request: Request,
    route_deadline: Option<Deadline>,
    connect_deadline: Option<Deadline>,
    prelude_deadline: Option<Deadline>,
    cleanup_deadline: Option<Deadline>,
    ready: bool,
    flow: Option<Arc<FlowEntry>>,
}
impl Raw<'_> {
    fn prelude(&mut self) -> Deadline {
        *self.prelude_deadline.get_or_insert_with(|| {
            Deadline::after(crate::util::STREAM_SETUP_TIMEOUT, "stream setup timed out")
        })
    }
}
impl PhaseBoundary for Raw<'_> {
    fn begin_phase(&mut self, phase: SetupPhase) {
        let deadline = Deadline::after(self.request.timeout, "deadline has elapsed");
        match phase {
            SetupPhase::Route => self.route_deadline = Some(deadline),
            SetupPhase::Connect => self.connect_deadline = Some(deadline),
        }
    }
}
impl<'a> Context for Raw<'a> {
    type Prepared = PreparedTcp;
    type Inspected = InspectedTcp;
    type Route = TcpRoute<'a>;
    type Connected = RoutedTcp;
    type Error = io::Error;
    fn route_budget_start(&self) -> RouteBudgetStart {
        RouteBudgetStart::BeforePrepare
    }
    fn prepare(&mut self) -> io::Result<PreparedTcp> {
        self.service
            .prepare(
                self.request.target.clone(),
                std::mem::take(&mut self.request.prefix),
            )
            .map(|prepared| prepared.with_source(self.request.source))
    }
    fn needs_early_ack(&self, prepared: &PreparedTcp) -> bool {
        prepared.needs_sniff_read()
    }
    async fn early_ack(&mut self) -> io::Result<()> {
        self.request.failure = None;
        let response = self.request.success.take();
        let flush = response.is_some() || self.request.need_flush;
        self.route_deadline
            .unwrap()
            .run(crate::util::timeout_stream_setup(async {
                let stream = self.stream.as_mut().unwrap();
                if let Some(response) = response {
                    crate::util::write_all(stream, &response).await?;
                }
                if flush {
                    stream.flush().await?;
                }
                Ok(())
            }))
            .await
    }
    async fn inspect(&mut self, prepared: PreparedTcp) -> io::Result<InspectedTcp> {
        self.route_deadline
            .unwrap()
            .run(prepared.inspect(self.stream.as_mut().unwrap()))
            .await
    }
    async fn evaluate_route(&mut self, inspected: InspectedTcp) -> io::Result<TcpRoute<'a>> {
        let service = self.service;
        self.route_deadline
            .unwrap()
            .run(service.evaluate(inspected))
            .await
    }
    fn disposition(&self, route: &TcpRoute<'a>) -> Disposition {
        route.disposition()
    }
    async fn acquire(&mut self, route: TcpRoute<'a>) -> io::Result<RoutedTcp> {
        let routed = self
            .connect_deadline
            .unwrap()
            .run(route.connect(self.service.resolver()))
            .await?;
        log::debug!("TCP setup completed for {}", routed.wire_destination);
        self.ready = true;
        self.flow = routed
            .setup
            .as_ref()
            .and_then(|setup| setup.client_stream.flow().cloned());
        Ok(routed)
    }
    async fn final_ack(&mut self, _: &mut RoutedTcp) -> io::Result<()> {
        let deadline = self.prelude();
        crate::control::tracked_stream::during_flow(
            self.flow.as_deref(),
            deadline.run(async {
                if let Some(response) = self.request.success.take() {
                    crate::util::write_all(self.stream.as_mut().unwrap(), &response).await?;
                }
                Ok(())
            }),
        )
        .await
    }
    async fn initial_data(&mut self, routed: &mut RoutedTcp) -> io::Result<()> {
        let deadline = self.prelude();
        let setup = routed.setup.as_mut().unwrap();
        crate::control::tracked_stream::during_flow(
            self.flow.as_deref(),
            deadline.run(async {
                let stream = self.stream.as_mut().unwrap();
                let flush = self.request.need_flush || setup.early_data.is_some();
                if let Some(data) = setup.early_data.take() {
                    crate::util::write_all(stream, &data).await?;
                }
                if flush {
                    stream.flush().await?;
                }
                if !routed.is_local_dns && !routed.prefix.is_empty() {
                    crate::util::write_all(&mut setup.client_stream, &routed.prefix).await?;
                    setup.client_stream.flush().await?;
                }
                Ok(())
            }),
        )
        .await?;
        let prefix = std::mem::take(&mut routed.prefix);
        if routed.is_local_dns {
            self.stream = Some(Box::new(crate::prepend_stream::PrependStream::new(
                self.stream.take().unwrap(),
                Some(prefix.into_boxed_slice()),
            )));
        }
        Ok(())
    }
    async fn failure_reply(&mut self, failure: Failure<'_, io::Error>) -> io::Result<()> {
        let kind = match failure {
            Failure::Blocked => io::ErrorKind::PermissionDenied,
            Failure::Error { error, .. } => error.kind(),
        };
        let deadline = Deadline::after(crate::util::SHUTDOWN_TIMEOUT, "shutdown timed out");
        self.cleanup_deadline = Some(deadline);
        let _ = deadline
            .run(async {
                if let Some(response) = self.request.failure {
                    let stream = self.stream.as_mut().unwrap();
                    if stream.write_all(&response(kind)).await.is_ok() {
                        let _ = stream.flush().await;
                    }
                }
                Ok(())
            })
            .await;
        Ok(())
    }
    async fn cleanup(&mut self) {
        if self.ready {
            return;
        }
        let deadline = self.cleanup_deadline.unwrap_or_else(|| {
            Deadline::after(crate::util::SHUTDOWN_TIMEOUT, "shutdown timed out")
        });
        let _ = deadline.run(self.stream.as_mut().unwrap().shutdown()).await;
    }
}
