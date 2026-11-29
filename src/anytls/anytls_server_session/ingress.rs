use super::{
    AnyTlsSession, CONTROL_FRAME_TIMEOUT, STREAM_SETUP_TIMEOUT, cancelled_fin, setup_timeout,
};
use crate::{
    address::NetLocation,
    anytls::anytls_stream::AnyTlsStream,
    tcp::{
        ingress::{
            IngressService, InspectedTcp, PreparedTcp, RoutedTcp, TcpRoute, deadline::Deadline,
        },
        tcp_handler::TcpClientSetupResult,
    },
};
use blazecore_application::ingress::{Context, Failure, PhaseBoundary};
use blazecore_domain::ingress::{Disposition, RouteBudgetStart, SetupPhase};
use std::io;
use tokio::io::AsyncWriteExt;

pub(super) async fn setup(
    session: &AnyTlsSession,
    stream: AnyTlsStream,
    target: NetLocation,
    service: &IngressService,
) -> io::Result<(AnyTlsStream, TcpClientSetupResult)> {
    let mut context = Forward {
        session,
        service,
        stream: Some(stream),
        target,
        deadline: None,
        ready: false,
        cleaned: false,
        early_ack_failed: false,
    };
    match blazecore_application::ingress::setup(&mut context).await {
        Ok(Some(routed)) => Ok((context.stream.take().unwrap(), routed.setup.unwrap())),
        Ok(None) => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Connection to {} blocked by rules", context.target),
        )),
        Err(error) => Err(error.error),
    }
}
struct Forward<'a, 'b> {
    session: &'b AnyTlsSession,
    service: &'a IngressService,
    stream: Option<AnyTlsStream>,
    target: NetLocation,
    deadline: Option<Deadline>,
    ready: bool,
    cleaned: bool,
    early_ack_failed: bool,
}
impl Forward<'_, '_> {
    async fn failed_data(&mut self, routed: &mut RoutedTcp) {
        let flow = routed
            .setup
            .as_ref()
            .and_then(|setup| setup.client_stream.flow().cloned());
        drop(routed.setup.take());
        let stream = self.stream.as_mut().unwrap();
        stream.close_read();
        if flow.as_ref().is_some_and(|flow| flow.cancel.is_cancelled()) {
            cancelled_fin(stream).await;
        }
        self.cleaned = true;
    }
}
impl PhaseBoundary for Forward<'_, '_> {
    fn begin_phase(&mut self, _: SetupPhase) {
        self.deadline = Some(Deadline::after(
            STREAM_SETUP_TIMEOUT,
            "AnyTLS stream setup timed out",
        ));
    }
}
impl<'a> Context for Forward<'a, '_> {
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
            .prepare(self.target.clone(), Vec::new())
            .map(|prepared| prepared.with_source(self.session.peer))
    }
    fn needs_early_ack(&self, prepared: &PreparedTcp) -> bool {
        prepared.needs_sniff_read()
    }
    async fn early_ack(&mut self) -> io::Result<()> {
        let result = self
            .session
            .send_synack(self.stream.as_ref().unwrap().id(), None)
            .await;
        self.early_ack_failed = result.is_err();
        result
    }
    async fn inspect(&mut self, prepared: PreparedTcp) -> io::Result<InspectedTcp> {
        self.deadline
            .unwrap()
            .run(prepared.inspect(self.stream.as_mut().unwrap()))
            .await
    }
    async fn evaluate_route(&mut self, inspected: InspectedTcp) -> io::Result<TcpRoute<'a>> {
        let service = self.service;
        self.deadline
            .unwrap()
            .run(service.evaluate(inspected))
            .await
    }
    fn disposition(&self, route: &TcpRoute<'a>) -> Disposition {
        route.disposition()
    }
    async fn acquire(&mut self, route: TcpRoute<'a>) -> io::Result<RoutedTcp> {
        let result = self
            .deadline
            .unwrap()
            .run(route.connect(self.service.resolver()))
            .await?;
        self.ready = true;
        Ok(result)
    }
    async fn final_ack(&mut self, routed: &mut RoutedTcp) -> io::Result<()> {
        let flow = routed
            .setup
            .as_ref()
            .and_then(|setup| setup.client_stream.flow().cloned());
        let synack = self
            .session
            .send_synack(self.stream.as_ref().unwrap().id(), None);
        tokio::pin!(synack);
        tokio::select! {
            _result = &mut synack => _result?,
            _ = crate::control::tracked_stream::wait_cancel(flow.as_deref()) => {
                drop(routed.setup.take());
                self.stream.as_mut().unwrap().close_read();
                // A shared frame must finish within its own bounded write before FIN.
                let _ = synack.await;
                cancelled_fin(self.stream.as_mut().unwrap()).await;
                self.cleaned = true;
                return Err(crate::control::tracked_stream::cancelled());
            }
        }
        Ok(())
    }
    async fn initial_data(&mut self, routed: &mut RoutedTcp) -> io::Result<()> {
        let flow = routed
            .setup
            .as_ref()
            .and_then(|setup| setup.client_stream.flow().cloned());
        let early_data = routed.setup.as_mut().unwrap().early_data.take();
        if let Some(data) = early_data {
            let result = crate::control::tracked_stream::during_flow(
                flow.as_deref(),
                setup_timeout(async {
                    let stream = self.stream.as_mut().unwrap();
                    stream.write_all(&data).await?;
                    stream.flush().await
                }),
            )
            .await;
            if let Err(error) = result {
                self.failed_data(routed).await;
                return Err(error);
            }
        }
        if !routed.prefix.is_empty() {
            let result = crate::control::tracked_stream::during_flow(
                flow.as_deref(),
                setup_timeout(async {
                    let stream = &mut routed.setup.as_mut().unwrap().client_stream;
                    stream.write_all(&routed.prefix).await?;
                    stream.flush().await
                }),
            )
            .await;
            if let Err(error) = result {
                self.failed_data(routed).await;
                return Err(error);
            }
        }
        drop(std::mem::take(&mut routed.prefix));
        Ok(())
    }
    async fn failure_reply(&mut self, failure: Failure<'_, io::Error>) -> io::Result<()> {
        let message = match failure {
            Failure::Blocked => format!("blocked by rules: {}", self.target),
            Failure::Error { error, .. } => format!("connect failed: {error}"),
        };
        let _ = self
            .session
            .send_synack(self.stream.as_ref().unwrap().id(), Some(&message))
            .await;
        Ok(())
    }
    async fn cleanup(&mut self) {
        if self.cleaned || self.ready || self.early_ack_failed {
            return;
        }
        let _ = tokio::time::timeout(
            CONTROL_FRAME_TIMEOUT,
            self.stream.as_mut().unwrap().shutdown(),
        )
        .await;
        self.cleaned = true;
    }
}
