use std::{io, sync::Arc};

use super::{InspectedTcp, PreparedTcp, TcpRoute};
use crate::{address::NetLocation, client_proxy_selector::ClientProxySelector, resolver::Resolver};

/// A scoped ingress capability. Protocol framing cannot access the concrete router.
#[derive(Clone, Debug)]
pub struct IngressCapability {
    selector: Arc<ClientProxySelector>,
}
impl From<Arc<ClientProxySelector>> for IngressCapability {
    fn from(selector: Arc<ClientProxySelector>) -> Self {
        Self { selector }
    }
}
impl IngressCapability {
    pub(crate) fn bind(self, resolver: Arc<dyn Resolver>) -> IngressService {
        IngressService {
            capability: self,
            resolver,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct IngressService {
    capability: IngressCapability,
    resolver: Arc<dyn Resolver>,
}
impl IngressService {
    pub(crate) fn prepare(&self, target: NetLocation, prefix: Vec<u8>) -> io::Result<PreparedTcp> {
        PreparedTcp::new(&self.capability.selector, target, prefix)
    }
    pub(crate) async fn evaluate(&self, inspected: InspectedTcp) -> io::Result<TcpRoute<'_>> {
        inspected
            .evaluate(&self.capability.selector, &self.resolver)
            .await
    }
    pub(crate) fn resolver(&self) -> &Arc<dyn Resolver> {
        &self.resolver
    }
}
