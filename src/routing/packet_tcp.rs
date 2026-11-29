//! TCP routing for connections accepted by packet stacks and transparent listeners.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use blazecore_application::ingress::{self, Context, Failure, PhaseBoundary};
use blazecore_domain::ingress::{Disposition, RouteBudgetStart, SetupPhase, SetupStage};
use log::{debug, warn};
use tokio::io::AsyncWriteExt;

use crate::{
    address::NetLocation,
    async_stream::AsyncStream,
    client_proxy_selector::ClientProxySelector,
    resolver::Resolver,
    tcp::ingress::{
        IngressCapability, IngressService, InspectedTcp, PreparedTcp, RoutedTcp, TcpRoute,
        deadline::Deadline,
    },
};

const SETUP_PHASE_BUDGET: Duration = Duration::from_secs(30);

/// Handle a TCP connection by forwarding it through the proxy chain.
pub(crate) async fn handle_tcp_connection<T: AsyncStream>(
    mut connection: T,
    target: NetLocation,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    source: Option<SocketAddr>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let _permit = resources
        .try_stream()
        .ok_or_else(crate::resources::exhausted)?;
    let service = IngressCapability::from(proxy_selector).bind(resolver);
    let connected = ingress::setup(&mut PacketSetup {
        service: &service,
        connection: &mut connection,
        target: &target,
        source,
        deadline: None,
    })
    .await
    .map_err(|failure| {
        if matches!(failure.stage, SetupStage::Connect | SetupStage::InitialData) {
            warn!("Failed to connect to {}: {}", target, failure.error);
        }
        failure.error
    })?;
    drop(service);

    let Some(routed) = connected else {
        debug!("TCP connection blocked by rules");
        return Ok(());
    };
    let wire_destination = routed.wire_destination;
    let mut remote = routed
        .setup
        .expect("acquired routes have a stream")
        .client_stream;
    let flow = remote.flow().cloned();
    let result = tokio::select! {
        _result = tokio::io::copy_bidirectional(&mut connection, &mut remote) => _result,
        _ = crate::control::tracked_stream::wait_cancel(flow.as_deref()) => Err(crate::control::tracked_stream::cancelled()),
    };
    match result {
        Ok((sent, received)) => debug!(
            "TCP connection to {} completed: {} bytes sent, {} bytes received",
            wire_destination, sent, received,
        ),
        Err(error) => debug!("TCP connection to {} error: {}", wire_destination, error),
    }
    Ok(())
}

struct PacketSetup<'a, T> {
    service: &'a IngressService,
    connection: &'a mut T,
    target: &'a NetLocation,
    source: Option<SocketAddr>,
    deadline: Option<Deadline>,
}

impl<T> PhaseBoundary for PacketSetup<'_, T> {
    fn begin_phase(&mut self, phase: SetupPhase) {
        let message = match phase {
            SetupPhase::Route => "TUN routing timed out",
            SetupPhase::Connect => "TUN TCP setup timed out",
        };
        self.deadline = Some(Deadline::after(SETUP_PHASE_BUDGET, message));
    }
}

impl<'a, T: AsyncStream> Context for PacketSetup<'a, T> {
    type Prepared = PreparedTcp;
    type Inspected = InspectedTcp;
    type Route = TcpRoute<'a>;
    type Connected = RoutedTcp;
    type Error = io::Error;

    fn route_budget_start(&self) -> RouteBudgetStart {
        RouteBudgetStart::AfterEarlyAck
    }

    fn prepare(&mut self) -> io::Result<PreparedTcp> {
        Ok(self
            .service
            .prepare(self.target.clone(), Vec::new())?
            .with_source(self.source))
    }

    fn needs_early_ack(&self, _: &PreparedTcp) -> bool {
        false
    }

    async fn early_ack(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn inspect(&mut self, prepared: PreparedTcp) -> io::Result<InspectedTcp> {
        self.deadline
            .unwrap()
            .run(prepared.inspect(self.connection))
            .await
    }

    async fn evaluate_route(&mut self, inspected: InspectedTcp) -> io::Result<TcpRoute<'a>> {
        self.deadline
            .unwrap()
            .run(self.service.evaluate(inspected))
            .await
    }

    fn disposition(&self, route: &TcpRoute<'a>) -> Disposition {
        route.disposition()
    }

    async fn acquire(&mut self, route: TcpRoute<'a>) -> io::Result<RoutedTcp> {
        self.deadline
            .unwrap()
            .run(route.connect(self.service.resolver()))
            .await
    }

    async fn final_ack(&mut self, _: &mut RoutedTcp) -> io::Result<()> {
        Ok(())
    }

    async fn initial_data(&mut self, routed: &mut RoutedTcp) -> io::Result<()> {
        let setup = routed
            .setup
            .as_mut()
            .expect("acquired routes have a stream");
        let flow = setup.client_stream.flow().cloned();
        let connection = &mut self.connection;
        self.deadline
            .unwrap()
            .run(crate::control::tracked_stream::during_flow(
                flow.as_deref(),
                async {
                    if let Some(data) = setup.early_data.take() {
                        connection.write_all(&data).await?;
                        connection.flush().await?;
                    }
                    if !routed.prefix.is_empty() {
                        setup.client_stream.write_all(&routed.prefix).await?;
                        setup.client_stream.flush().await?;
                    }
                    Ok(())
                },
            ))
            .await?;
        drop(std::mem::take(&mut routed.prefix));
        Ok(())
    }

    async fn failure_reply(&mut self, _: Failure<'_, io::Error>) -> io::Result<()> {
        Ok(())
    }

    async fn cleanup(&mut self) {}
}

#[cfg(test)]
mod tests;
