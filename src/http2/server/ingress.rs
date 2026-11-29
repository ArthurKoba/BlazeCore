use super::super::stream::H2MultiStream;
use crate::{
    address::NetLocation,
    tcp::{
        ingress::{
            IngressService, InspectedTcp, PreparedTcp, RoutedTcp, TcpRoute, deadline::Deadline,
        },
        tcp_handler::TcpClientSetupResult,
    },
};
use blazecore_application::ingress::{Context, Failure, PhaseBoundary};
use blazecore_domain::ingress::{Disposition, RouteBudgetStart, SetupPhase, SetupStage};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use std::{future::Future, io, net::SocketAddr};
use tokio::io::AsyncWriteExt;

pub(super) async fn setup(
    request: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    target: NetLocation,
    service: &IngressService,
) -> io::Result<Option<(H2MultiStream, TcpClientSetupResult)>> {
    let source = request.extensions().get::<SocketAddr>().copied();
    let mut context = Tunnel {
        service,
        target: Some(target),
        source,
        body: Some(request.into_body()),
        respond,
        stream: None,
        deadline: None,
        failure_sent: false,
    };
    match blazecore_application::ingress::setup(&mut context).await {
        Ok(Some(routed)) => Ok(Some((
            context.stream.take().unwrap(),
            routed.setup.unwrap(),
        ))),
        Ok(None) => Ok(None),
        Err(error) if context.failure_sent || is_reset(&error.error) => Ok(None),
        Err(error) => Err(error.error),
    }
}
#[derive(Debug)]
struct ResetSetup;
impl std::fmt::Display for ResetSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HTTP/2 stream reset during setup")
    }
}
impl std::error::Error for ResetSetup {}
fn reset_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, ResetSetup)
}
fn is_reset(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<ResetSetup>())
}
struct Tunnel<'a> {
    service: &'a IngressService,
    target: Option<NetLocation>,
    source: Option<SocketAddr>,
    body: Option<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    stream: Option<H2MultiStream>,
    deadline: Option<Deadline>,
    failure_sent: bool,
}
impl Tunnel<'_> {
    fn acknowledge(&mut self) -> io::Result<()> {
        let send = self
            .respond
            .send_response(Response::new(()), false)
            .map_err(io::Error::other)?;
        self.stream = Some(H2MultiStream::new(send, self.body.take().unwrap()));
        Ok(())
    }
    async fn watch<T: Send>(
        &mut self,
        work: impl Future<Output = io::Result<T>> + Send,
    ) -> io::Result<T> {
        if let Some(stream) = &self.stream {
            tokio::select! { biased; _ = stream.reset() => Err(reset_error()), _result = work => _result }
        } else {
            tokio::select! { biased; _ = std::future::poll_fn(|cx| self.respond.poll_reset(cx)) => Err(reset_error()), _result = work => _result }
        }
    }
}
impl PhaseBoundary for Tunnel<'_> {
    fn begin_phase(&mut self, _: SetupPhase) {
        self.deadline = Some(Deadline::after(
            crate::util::STREAM_SETUP_TIMEOUT,
            "stream setup timed out",
        ));
    }
}
impl<'a> Context for Tunnel<'a> {
    type Prepared = PreparedTcp;
    type Inspected = InspectedTcp;
    type Route = TcpRoute<'a>;
    type Connected = RoutedTcp;
    type Error = io::Error;
    fn route_budget_start(&self) -> RouteBudgetStart {
        RouteBudgetStart::AfterEarlyAck
    }
    fn prepare(&mut self) -> io::Result<PreparedTcp> {
        self.service
            .prepare(self.target.take().unwrap(), Vec::new())
            .map(|prepared| prepared.with_source(self.source))
    }
    fn needs_early_ack(&self, prepared: &PreparedTcp) -> bool {
        prepared.needs_sniff_read()
    }
    async fn early_ack(&mut self) -> io::Result<()> {
        self.acknowledge()
    }
    async fn inspect(&mut self, prepared: PreparedTcp) -> io::Result<InspectedTcp> {
        let deadline = self.deadline.unwrap();
        if let Some(stream) = &mut self.stream {
            let reset = stream.reset();
            tokio::select! { biased; _ = reset => Err(reset_error()), _result = deadline.run(prepared.inspect(stream)) => _result }
        } else {
            let mut no_read = tokio::io::empty();
            tokio::select! {
                biased;
                _ = std::future::poll_fn(|cx| self.respond.poll_reset(cx)) => Err(reset_error()),
                _result = deadline.run(prepared.inspect(&mut no_read)) => _result,
            }
        }
    }
    async fn evaluate_route(&mut self, inspected: InspectedTcp) -> io::Result<TcpRoute<'a>> {
        let service = self.service;
        self.watch(self.deadline.unwrap().run(service.evaluate(inspected)))
            .await
    }
    fn disposition(&self, route: &TcpRoute<'a>) -> Disposition {
        route.disposition()
    }
    async fn acquire(&mut self, route: TcpRoute<'a>) -> io::Result<RoutedTcp> {
        let service = self.service;
        self.watch(
            self.deadline
                .unwrap()
                .run(route.connect(service.resolver())),
        )
        .await
    }
    async fn final_ack(&mut self, _: &mut RoutedTcp) -> io::Result<()> {
        self.acknowledge()
    }
    async fn initial_data(&mut self, routed: &mut RoutedTcp) -> io::Result<()> {
        let stream = self.stream.as_mut().unwrap();
        let reset = stream.reset();
        let upstream = routed.setup.as_mut().unwrap();
        let flow = upstream.client_stream.flow().cloned();
        tokio::select! {
            biased;
            _ = reset => return Err(reset_error()),
            _result = crate::control::tracked_stream::during_flow(flow.as_deref(), crate::util::timeout_stream_setup(async {
                if let Some(data) = upstream.early_data.take() { stream.write_all(&data).await?; stream.flush().await?; }
                if !routed.prefix.is_empty() {
                    upstream.client_stream.write_all(&routed.prefix).await?;
                    upstream.client_stream.flush().await?;
                }
                Ok(())
            })) => _result?,
        }
        drop(std::mem::take(&mut routed.prefix));
        Ok(())
    }
    async fn failure_reply(&mut self, failure: Failure<'_, io::Error>) -> io::Result<()> {
        let status = match failure {
            Failure::Blocked => StatusCode::FORBIDDEN,
            Failure::Error {
                stage: SetupStage::Prepare,
                ..
            } => StatusCode::BAD_GATEWAY,
            Failure::Error { error, .. } if is_reset(error) => return Ok(()),
            Failure::Error { error, .. } if error.kind() == io::ErrorKind::TimedOut => {
                StatusCode::GATEWAY_TIMEOUT
            }
            Failure::Error { .. } => StatusCode::BAD_GATEWAY,
        };
        super::reject(&mut self.respond, status)?;
        self.failure_sent = true;
        Ok(())
    }
    async fn cleanup(&mut self) {
        drop(self.stream.take());
    }
}
