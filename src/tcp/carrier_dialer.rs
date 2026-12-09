use std::{fmt::Debug, io, sync::Arc};

use async_trait::async_trait;

use crate::{
    address::NetLocation,
    async_stream::{AsyncMessageStream, AsyncStream},
    quic_endpoint::QuicEndpoint,
};

/// Identity of the selected route, not merely its destination. Connector instances
/// are retained by the dialer, so their addresses cannot be recycled while pooled.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RouteKey(pub Vec<usize>);

pub struct QuicCarrier {
    pub connection: quinn::Connection,
    pub(crate) _endpoint: Arc<QuicEndpoint>,
}

#[async_trait]
pub trait CarrierDialer: Debug + Send + Sync {
    fn route_key(&self) -> &RouteKey;
    fn native_socket_resolver(&self) -> io::Result<&Arc<dyn crate::resolver::Resolver>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "alternate XHTTP socket requires a first-hop proxy",
        ))
    }
    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>>;
    async fn open_stream_to(&self, _target: &NetLocation) -> io::Result<Box<dyn AsyncStream>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "carrier does not support an alternate TCP destination",
        ))
    }
    fn target(&self) -> Option<&NetLocation> {
        None
    }
    fn has_direct_peer(&self) -> bool {
        false
    }
    async fn open_datagram_to(
        &self,
        _target: &NetLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "carrier cannot open an alternate UDP destination",
        ))
    }
    async fn open_quic(&self) -> io::Result<QuicCarrier> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native QUIC requires a first-hop QUIC carrier",
        ))
    }
    async fn open_quic_to(&self, _target: &NetLocation) -> io::Result<QuicCarrier> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "carrier does not support an alternate QUIC destination",
        ))
    }
}
