use std::io;
use std::sync::Arc;

use crate::address::NetLocation;
use crate::clock::RuntimeClock;
use crate::resolver::{NativeResolver, ResolveFuture, Resolver};
use crate::resources::ResourceScope;
use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::thread_util::WorkerCount;

/// Outbound services behind one configured DNS registry, retained by refreshed plans.
#[derive(Debug)]
pub(crate) struct RuntimeDns {
    pub(super) resources: Arc<ResourceScope>,
    pub(super) clock: Arc<RuntimeClock>,
    pub(super) egress: EgressSockets,
}

impl RuntimeDns {
    pub(crate) fn new(factory: &ClientTransportFactory<'_>) -> Arc<Self> {
        Arc::new(Self {
            resources: factory.resources().clone(),
            clock: factory.clock().clone(),
            egress: factory.egress().clone(),
        })
    }

    pub(crate) fn standalone(resources: &Arc<ResourceScope>) -> Arc<Self> {
        let clock = Arc::default();
        Self::new(&ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            &clock,
            &EgressSockets::Standalone,
        ))
    }

    pub(crate) fn clock(&self) -> &Arc<RuntimeClock> {
        &self.clock
    }

    pub(crate) fn egress(&self) -> &EgressSockets {
        &self.egress
    }

    pub(super) fn factory(&self, workers: WorkerCount) -> ClientTransportFactory<'_> {
        ClientTransportFactory::new(&self.resources, workers, &self.clock, &self.egress)
    }

    pub(super) fn managed_bootstrap(&self) -> io::Result<Option<Arc<dyn Resolver>>> {
        self.egress.managed_bootstrap()
    }

    pub(super) fn same_egress(&self, other: &EgressSockets) -> bool {
        self.egress.same_owner(other)
    }
}

impl Resolver for RuntimeDns {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        match self.managed_bootstrap() {
            Ok(Some(bootstrap)) => bootstrap.resolve_location(location),
            Ok(None) => NativeResolver::resolve_via_system(location),
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }
}

pub(crate) fn scoped_native_resolver(factory: &ClientTransportFactory<'_>) -> Arc<dyn Resolver> {
    RuntimeDns::new(factory)
}
