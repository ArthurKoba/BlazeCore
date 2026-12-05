//! AnyTLS Server Handler
//!
//! Implements TcpServerHandler for AnyTLS protocol.
//! This handler:
//! 1. Authenticates clients via SHA256(password)
//! 2. Creates an AnyTlsSession with all routing dependencies
//! 3. Runs the session which handles streams internally

use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

use crate::address::NetLocation;
use crate::anytls::anytls_padding::PaddingFactory;
use crate::anytls::anytls_server_session::AnyTlsSession;
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional;
use crate::inbound_access::{AccessSession, anytls_key, authenticated_setup};
use crate::resolver::Resolver;
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
use crate::util::write_all;

pub(crate) enum Authentication {
    Static {
        users: HashMap<[u8; 32], String>,
        prefixes: HashSet<[u8; 8]>,
    },
    Managed,
}

impl Authentication {
    pub(crate) fn from_passwords(users: impl IntoIterator<Item = (String, String)>) -> Self {
        let users: HashMap<_, _> = users
            .into_iter()
            .map(|(name, password)| (super::password_hash(&password), name))
            .collect();
        let prefixes = users
            .keys()
            .map(|hash| hash[..8].try_into().expect("AnyTLS hash prefix"))
            .collect();
        Self::Static { users, prefixes }
    }
}

impl std::fmt::Debug for Authentication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Static { .. } => formatter.write_str("Static"),
            Self::Managed => formatter.write_str("Managed"),
        }
    }
}

struct Authorized {
    user_name: String,
    session: Option<AccessSession>,
}

/// AnyTLS server handler implementing TcpServerHandler
///
/// This handler receives a post-TLS stream and handles AnyTLS protocol.
/// It authenticates the client, creates a session with routing dependencies,
/// and runs the session which handles all streams internally.
#[derive(Debug)]
pub struct AnyTlsServerHandler {
    egress: crate::socket_util::EgressSockets,
    authentication: Authentication,
    /// Padding factory for traffic obfuscation
    padding: Arc<PaddingFactory>,
    /// Resolver for destination addresses
    resolver: Arc<dyn Resolver>,
    /// Proxy provider for routing decisions
    proxy_provider: Arc<ClientProxySelector>,
    resources: Arc<crate::resources::ResourceScope>,
    /// UDP enabled for UoT support
    udp_enabled: bool,
    /// Fallback destination for failed authentication
    fallback: Option<NetLocation>,
}

impl AnyTlsServerHandler {
    /// Create a new AnyTLS server handler.
    ///
    /// # Arguments
    /// * `users` - Vec of (name, password) tuples for authentication
    /// * `padding` - Padding factory for traffic obfuscation
    /// * `resolver` - DNS resolver for destination addresses
    /// * `proxy_provider` - Proxy selector for routing decisions
    /// * `udp_enabled` - Whether UDP-over-TCP is enabled
    /// * `fallback` - Optional fallback destination for failed auth
    #[cfg(test)]
    pub fn new(
        users: Vec<(String, String)>,
        padding: Arc<PaddingFactory>,
        resolver: Arc<dyn Resolver>,
        proxy_provider: Arc<ClientProxySelector>,
        udp_enabled: bool,
        fallback: Option<NetLocation>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> Self {
        Self::for_runtime(
            Authentication::from_passwords(users),
            padding,
            resolver,
            proxy_provider,
            udp_enabled,
            fallback,
            &crate::tcp::chain_builder::ClientTransportFactory::new(
                resources,
                crate::thread_util::WorkerCount::STANDALONE,
                &Arc::default(),
                &crate::socket_util::EgressSockets::Standalone,
            ),
        )
    }

    pub(crate) fn for_runtime(
        authentication: Authentication,
        padding: Arc<PaddingFactory>,
        resolver: Arc<dyn Resolver>,
        proxy_provider: Arc<ClientProxySelector>,
        udp_enabled: bool,
        fallback: Option<NetLocation>,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> Self {
        Self {
            authentication,
            padding,
            resolver,
            proxy_provider,
            resources: factory.resources().clone(),
            egress: factory.egress().clone(),
            udp_enabled,
            fallback,
        }
    }
}

#[async_trait]
impl TcpServerHandler for AnyTlsServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let mut reader = StreamReader::new();
        let Some(authorized) = self.authenticate(&mut server_stream, &mut reader).await? else {
            if let (Authentication::Static { .. }, Some(fallback)) =
                (&self.authentication, &self.fallback)
            {
                return self.fallback_to_dest(server_stream, reader, fallback).await;
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "AnyTLS authentication failed",
            ));
        };
        reader.consume(32);
        authenticated_setup(
            authorized.session,
            self.start_session(server_stream, reader, authorized.user_name),
        )
        .await
    }
}

impl AnyTlsServerHandler {
    async fn authenticate(
        &self,
        stream: &mut Box<dyn AsyncStream>,
        reader: &mut StreamReader,
    ) -> io::Result<Option<Authorized>> {
        match &self.authentication {
            Authentication::Static { users, prefixes } => {
                // Preserve fallback for short non-AnyTLS requests without consuming bytes.
                if !prefixes.contains(reader.peek_slice(stream, 8).await?) {
                    return Ok(None);
                }
                let hash = reader.peek_slice(stream, 32).await?;
                Ok(users.get(hash).map(|name| Authorized {
                    user_name: name.clone(),
                    session: None,
                }))
            }
            Authentication::Managed => {
                let key = anytls_key(reader.peek_slice(stream, 32).await?);
                Ok(self
                    .resources
                    .inbound_access()
                    .login(key)
                    .map(|session| Authorized {
                        user_name: "managed".into(),
                        session: Some(session),
                    }))
            }
        }
    }

    async fn start_session(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        mut reader: StreamReader,
        user_name: String,
    ) -> io::Result<TcpServerSetupResult> {
        let mut padding_len = reader.read_u16_be(&mut server_stream).await? as usize;

        // Skip padding bytes (consume them from the reader)
        while padding_len > 0 {
            let chunk = padding_len.min(8192);
            reader.read_slice(&mut *server_stream, chunk).await?;
            padding_len -= chunk;
        }

        // Get any remaining unparsed data that may have been buffered
        let initial_data = reader.unparsed_data_owned();

        // Create session with all dependencies for internal stream handling
        let session = AnyTlsSession::new_server_with_initial_data(
            server_stream,
            Arc::clone(&self.padding),
            Arc::clone(&self.resolver),
            Arc::clone(&self.proxy_provider),
            crate::anytls::anytls_server_session::ServerSessionOptions {
                udp_enabled: self.udp_enabled,
                user_name,
            },
            initial_data,
            &self.resources,
        );

        // Keep the session outside the handshake timeout, but owned by the caller.
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(e) = session.run().await {
                log::debug!("AnyTLS session ended: {}", e);
            }
        })))
    }
    /// Forward the connection to a fallback destination when authentication fails.
    ///
    /// This makes the server indistinguishable from a legitimate server by transparently
    /// proxying failed auth attempts to the configured fallback destination.
    async fn fallback_to_dest(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        reader: StreamReader,
        fallback: &NetLocation,
    ) -> std::io::Result<TcpServerSetupResult> {
        log::debug!("AnyTLS FALLBACK: Connecting to fallback: {}", fallback);

        // Get the unconsumed data from the reader (includes auth header)
        let unconsumed_data = reader.unparsed_data();

        // Resolve and connect to the fallback destination
        let dest_addr = crate::resolver::resolve_single_address(&self.resolver, fallback).await?;

        log::debug!("AnyTLS FALLBACK: Resolved {} to {}", fallback, dest_addr);

        let socket = self.egress.tcp_for(None, dest_addr)?;
        let mut dest_stream: Box<dyn AsyncStream> = Box::new(socket.connect(dest_addr).await?);

        log::debug!(
            "AnyTLS FALLBACK: Connected to fallback, forwarding {} bytes",
            unconsumed_data.len()
        );

        // Forward the unconsumed data (auth header that the client sent)
        if !unconsumed_data.is_empty() {
            write_all(&mut dest_stream, unconsumed_data).await?;
            dest_stream.flush().await?;
        }

        log::debug!("AnyTLS FALLBACK: Spawning bidirectional copy");

        // Return the transfer to the caller so cancellation owns the entire connection.
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            let result = copy_bidirectional(
                &mut *client_stream,
                &mut *dest_stream,
                false, // client doesn't need initial flush
                false, // dest doesn't need initial flush
            )
            .await;

            futures::join!(
                crate::util::shutdown_stream(&mut client_stream),
                crate::util::shutdown_stream(&mut dest_stream),
            );

            if let Err(e) = result {
                log::debug!("AnyTLS FALLBACK: Connection ended: {}", e);
            } else {
                log::debug!("AnyTLS FALLBACK: Connection completed");
            }
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;
    use crate::resolver::NativeResolver;
    use std::io::ErrorKind;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    use crate::anytls::password_hash as compute_password_hash;

    fn handler(fallback: Option<NetLocation>) -> AnyTlsServerHandler {
        AnyTlsServerHandler::new(
            vec![("alice".into(), "secret123".into())],
            PaddingFactory::default_factory(),
            Arc::new(NativeResolver::new()),
            Arc::new(ClientProxySelector::new(Vec::new())),
            false,
            fallback,
            &crate::resources::test_support::new_scope(Default::default()),
        )
    }

    #[tokio::test]
    async fn invalid_credentials_are_rejected_at_both_authentication_stages() {
        for corrupt_index in [0, 8] {
            let mut auth = compute_password_hash("secret123");
            auth[corrupt_index] ^= 1;
            let (io, mut peer) = tokio::io::duplex(1024);
            let offered = if corrupt_index == 0 { 8 } else { 32 };
            peer.write_all(&auth[..offered]).await.unwrap();
            let error = tokio::time::timeout(
                Duration::from_secs(2),
                handler(None).setup_server_stream(Box::new(io)),
            )
            .await
            .expect("authentication waited for more bytes")
            .err()
            .expect("invalid credentials created a session");
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        }
    }

    #[tokio::test]
    async fn complete_authentication_and_padding_are_required_for_a_session() {
        let mut auth = compute_password_hash("secret123").to_vec();
        auth.extend_from_slice(&[0, 3, 1, 2, 3]);
        for len in 0..auth.len() {
            let (io, mut peer) = tokio::io::duplex(1024);
            peer.write_all(&auth[..len]).await.unwrap();
            peer.shutdown().await.unwrap();
            let error = handler(None)
                .setup_server_stream(Box::new(io))
                .await
                .err()
                .expect("truncated authentication created a session");
            assert_eq!(error.kind(), ErrorKind::ConnectionAborted, "len={len}");
        }

        let (io, mut peer) = tokio::io::duplex(1024);
        peer.write_all(&auth).await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            handler(None).setup_server_stream(Box::new(io)),
        )
        .await
        .expect("complete authentication stalled")
        .unwrap();
        let TcpServerSetupResult::Session(session) = result else {
            panic!("valid credentials did not create a session");
        };
        drop(session);
        let read = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut [0; 1]))
            .await
            .expect("unpolled session retained the stream");
        assert_eq!(read.unwrap(), 0);
    }

    #[tokio::test]
    async fn fallback_preserves_bytes_and_session_owns_both_connections() {
        for corrupt_index in [0, 8] {
            for start_session in [false, true] {
                tokio::time::timeout(Duration::from_secs(2), async {
                    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
                    let fallback = NetLocation::new(
                        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                        listener.local_addr().unwrap().port(),
                    );
                    let mut flight = compute_password_hash("secret123").to_vec();
                    flight[corrupt_index] ^= 1;
                    flight.extend_from_slice(b"buffered");
                    let (io, mut peer) = tokio::io::duplex(1024);
                    peer.write_all(&flight).await.unwrap();
                    let result = handler(Some(fallback))
                        .setup_server_stream(Box::new(io))
                        .await
                        .unwrap();
                    let TcpServerSetupResult::Session(mut session) = result else {
                        panic!("expected fallback session");
                    };
                    let (mut remote, _) = listener.accept().await.unwrap();
                    let mut received = vec![0; flight.len()];
                    remote.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, flight);

                    if start_session {
                        let exchange = async {
                            peer.write_all(b"live").await.unwrap();
                            let mut received = [0; 4];
                            remote.read_exact(&mut received).await.unwrap();
                            assert_eq!(&received, b"live");
                            remote.write_all(b"back").await.unwrap();
                            peer.read_exact(&mut received).await.unwrap();
                            assert_eq!(&received, b"back");
                        };
                        tokio::select! {
                            () = &mut session => panic!("fallback ended before the exchange"),
                            () = exchange => {},
                        }
                    }
                    drop(session);
                    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
                    assert_eq!(remote.read(&mut [0; 1]).await.unwrap(), 0);
                })
                .await
                .unwrap_or_else(|_| {
                    panic!("corrupt_index={corrupt_index}, running={start_session}")
                });
            }
        }
    }

    #[tokio::test]
    async fn authentication_accepts_full_u16_padding_with_fragmented_input() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (io, mut peer) = tokio::io::duplex(127);
            let sending = tokio::spawn(async move {
                peer.write_all(&compute_password_hash("secret123"))
                    .await
                    .unwrap();
                peer.write_all(&u16::MAX.to_be_bytes()).await.unwrap();
                peer.write_all(&vec![0; u16::MAX as usize]).await.unwrap();
                peer
            });
            let result = handler(None)
                .setup_server_stream(Box::new(io))
                .await
                .unwrap();
            assert!(matches!(result, TcpServerSetupResult::Session(_)));
            drop(result);
            let mut peer = sending.await.unwrap();
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        })
        .await
        .unwrap();
    }
}
