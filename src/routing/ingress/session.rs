use std::io;
use std::sync::Arc;

use crate::async_stream::AsyncSessionMessageStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
use crate::routing::udp_router::{ServerStream, run_udp_routing};

#[async_trait::async_trait]
pub(crate) trait SessionUdpSetup: Send + Sync {
    async fn run(
        self: Arc<Self>,
        stream: Box<dyn AsyncSessionMessageStream>,
        resolver: Arc<dyn Resolver>,
        need_initial_flush: bool,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<()>;
}

/// Routes framed UDP sessions using the policy selected for this ingress.
#[derive(Clone)]
pub struct SessionUdpIngress(Arc<dyn SessionUdpSetup>);

impl std::fmt::Debug for SessionUdpIngress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionUdpIngress").finish_non_exhaustive()
    }
}

impl SessionUdpIngress {
    pub(crate) fn new(setup: Arc<dyn SessionUdpSetup>) -> Self {
        Self(setup)
    }

    pub(crate) async fn run(
        self,
        stream: Box<dyn AsyncSessionMessageStream>,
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
impl SessionUdpSetup for ClientProxySelector {
    async fn run(
        self: Arc<Self>,
        stream: Box<dyn AsyncSessionMessageStream>,
        resolver: Arc<dyn Resolver>,
        need_initial_flush: bool,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<()> {
        run_udp_routing(
            ServerStream::Session(stream),
            self,
            resolver,
            need_initial_flush,
            resources,
        )
        .await
    }
}
