use std::io;
use std::sync::Arc;

use crate::async_stream::AsyncTargetedMessageStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
use crate::routing::{ServerStream, run_udp_routing};

#[async_trait::async_trait]
pub(crate) trait TargetedUdpSetup: Send + Sync {
    async fn run(
        self: Arc<Self>,
        stream: Box<dyn AsyncTargetedMessageStream>,
        resolver: Arc<dyn Resolver>,
        need_initial_flush: bool,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<()>;
}

/// Routes addressed UDP packets without a separate session identifier.
#[derive(Clone)]
pub struct TargetedUdpIngress(Arc<dyn TargetedUdpSetup>);

impl std::fmt::Debug for TargetedUdpIngress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TargetedUdpIngress")
            .finish_non_exhaustive()
    }
}

impl TargetedUdpIngress {
    pub(crate) fn new(setup: Arc<dyn TargetedUdpSetup>) -> Self {
        Self(setup)
    }

    pub(crate) async fn run(
        self,
        stream: Box<dyn AsyncTargetedMessageStream>,
        resolver: Arc<dyn Resolver>,
        need_initial_flush: bool,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<()> {
        self.0
            .run(stream, resolver, need_initial_flush, resources)
            .await
    }
}

#[async_trait::async_trait]
impl TargetedUdpSetup for ClientProxySelector {
    async fn run(
        self: Arc<Self>,
        stream: Box<dyn AsyncTargetedMessageStream>,
        resolver: Arc<dyn Resolver>,
        need_initial_flush: bool,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<()> {
        run_udp_routing(
            ServerStream::Targeted(stream),
            self,
            resolver,
            need_initial_flush,
            resources,
        )
        .await
    }
}
