use std::sync::Arc;

use async_trait::async_trait;
use log::debug;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;

use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, handle_h2mux_session};
use crate::inbound_access::{AccessSession, InboundAccess, authenticated_setup, vless_key};
use crate::resolver::Resolver;
use crate::routing::ingress::fixed::FixedUdpIngress;
use crate::routing::ingress::session::SessionUdpIngress;
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
use crate::util::write_all;
use crate::uuid_util::parse_uuid;
use crate::xudp::XudpMessageStream;

use super::encryption::ServerEncryption;
use super::vision_stream::{VisionStream, VisionWriteErrorPolicy};
use super::vision_transport::VisionTransport;
use super::vless_message_stream::VlessMessageStream;
use super::vless_util::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, XTLS_VISION_FLOW, parse_addons_from_reader,
    parse_remote_location_from_reader,
};

pub struct VlessTcpServerHandler {
    egress: crate::socket_util::EgressSockets,
    resources: Arc<crate::resources::ResourceScope>,
    users: VlessUsers,
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    fixed_udp: FixedUdpIngress,
    session_udp: SessionUdpIngress,
    resolver: Arc<dyn Resolver>,
    legacy_xudp_resolver: Option<Arc<dyn Resolver>>,
    fallback: Option<NetLocation>,
    encryption: Option<Arc<ServerEncryption>>,
    vision: bool,
}

pub(crate) struct VlessRoutes {
    pub selector: Arc<ClientProxySelector>,
    pub fixed_udp: FixedUdpIngress,
    pub session_udp: SessionUdpIngress,
}

pub(crate) struct VlessSecurity {
    pub encryption: Option<Arc<ServerEncryption>>,
    pub vision: bool,
}

#[derive(Clone)]
pub(crate) enum VlessUsers {
    Static(Box<[u8]>),
    Managed(Arc<InboundAccess>),
}

impl std::fmt::Debug for VlessUsers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VlessUsers([redacted])")
    }
}

impl VlessUsers {
    pub(crate) fn for_runtime(
        user_id: Option<&str>,
        managed: bool,
        resources: &crate::resources::ResourceScope,
    ) -> std::io::Result<Self> {
        match (user_id, managed) {
            (Some(user_id), false) => Self::single(user_id),
            (None, true) => Ok(Self::Managed(resources.inbound_access().clone())),
            _ => Err(std::io::Error::other("invalid VLESS authentication policy")),
        }
    }

    fn single(user_id: &str) -> std::io::Result<Self> {
        parse_uuid(user_id).map(|id| Self::Static(id.into_boxed_slice()))
    }

    fn authenticate(&self, target_id: &[u8]) -> Result<Option<AccessSession>, ()> {
        match self {
            Self::Static(user_id) if user_id.ct_eq(target_id).unwrap_u8() == 1 => Ok(None),
            Self::Static(_) => Err(()),
            Self::Managed(access) => access.login(vless_key(target_id)).map(Some).ok_or(()),
        }
    }
}

impl std::fmt::Debug for VlessTcpServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessTcpServerHandler")
            .field("users", &self.users)
            .field("udp_enabled", &self.udp_enabled)
            .field("fallback", &self.fallback)
            .finish()
    }
}

impl VlessTcpServerHandler {
    #[cfg(test)]
    pub(crate) fn new(
        user_id: &str,
        udp_enabled: bool,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        fallback: Option<NetLocation>,
        security: VlessSecurity,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> std::io::Result<Self> {
        Self::for_runtime(
            VlessUsers::single(user_id)?,
            udp_enabled,
            VlessRoutes {
                fixed_udp: FixedUdpIngress::new(proxy_selector.clone()),
                session_udp: SessionUdpIngress::new(proxy_selector.clone()),
                selector: proxy_selector,
            },
            resolver,
            fallback,
            security,
            &crate::tcp::chain_builder::ClientTransportFactory::new(
                resources,
                crate::thread_util::WorkerCount::STANDALONE,
                &Arc::default(),
                &crate::socket_util::EgressSockets::Standalone,
            ),
        )
    }

    pub(crate) fn for_runtime(
        users: VlessUsers,
        udp_enabled: bool,
        routes: VlessRoutes,
        resolver: Arc<dyn Resolver>,
        fallback: Option<NetLocation>,
        security: VlessSecurity,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> std::io::Result<Self> {
        let VlessSecurity { encryption, vision } = security;
        let VlessRoutes {
            selector: proxy_selector,
            fixed_udp,
            session_udp,
        } = routes;
        if (vision && encryption.is_none()) || (encryption.is_some() && fallback.is_some()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Native VLESS Vision requires encryption; native encryption does not support fallback",
            ));
        }
        Ok(Self {
            resources: factory.resources().clone(),
            egress: factory.egress().clone(),
            users,
            udp_enabled,
            legacy_xudp_resolver: crate::xudp::legacy_resolver(
                udp_enabled,
                &proxy_selector,
                factory,
            ),
            proxy_selector,
            fixed_udp,
            session_udp,
            resolver,
            fallback,
            encryption,
            vision,
        })
    }
}

const SERVER_RESPONSE_HEADER: &[u8] = &[
    0u8, // version
    0u8, // addons length
];

struct VlessFallback<'a> {
    address: &'a NetLocation,
    resolver: &'a Arc<dyn Resolver>,
    egress: &'a crate::socket_util::EgressSockets,
}

/// Forward the connection to a fallback destination when VLESS authentication fails.
///
/// This makes the server indistinguishable from a legitimate server by transparently
/// proxying failed auth attempts to the configured fallback destination.
///
/// Used by both `VlessTcpServerHandler` and `setup_custom_tls_vision_vless_server_stream`.
async fn vless_fallback_to_dest<S: AsyncStream + 'static>(
    client_stream: S,
    reader: StreamReader,
    fallback: &VlessFallback<'_>,
) -> std::io::Result<TcpServerSetupResult> {
    let &VlessFallback {
        address,
        resolver,
        egress,
    } = fallback;
    debug!("VLESS FALLBACK: Connecting to fallback: {}", address);

    let unconsumed_data = reader.unparsed_data();
    let dest_addr = crate::resolver::resolve_single_address(resolver, address).await?;

    debug!("VLESS FALLBACK: Resolved {} to {}", address, dest_addr);

    let socket = egress.tcp_for(None, dest_addr)?;
    let mut dest_stream: Box<dyn AsyncStream> = Box::new(socket.connect(dest_addr).await?);

    debug!(
        "VLESS FALLBACK: Connected to fallback, forwarding {} bytes",
        unconsumed_data.len()
    );

    if !unconsumed_data.is_empty() {
        write_all(&mut dest_stream, unconsumed_data).await?;
        dest_stream.flush().await?;
    }

    debug!("VLESS FALLBACK: Spawning bidirectional copy");

    // Return the transfer to the caller so cancellation owns the entire connection.
    Ok(TcpServerSetupResult::Session(Box::pin(async move {
        let mut client_stream = client_stream;
        let result = crate::copy_bidirectional::copy_bidirectional(
            &mut client_stream,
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
            debug!("VLESS FALLBACK: Connection ended: {}", e);
        } else {
            debug!("VLESS FALLBACK: Connection completed");
        }
    })))
}

#[async_trait]
impl TcpServerHandler for VlessTcpServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        if let Some(encryption) = &self.encryption {
            let stream = encryption.handshake(server_stream).await?;
            if self.vision {
                return setup_vision_vless_server_stream(
                    stream,
                    &self.users,
                    self.udp_enabled,
                    VlessRoutes {
                        selector: self.proxy_selector.clone(),
                        fixed_udp: self.fixed_udp.clone(),
                        session_udp: self.session_udp.clone(),
                    },
                    None,
                    self.legacy_xudp_resolver.clone(),
                    VisionWriteErrorPolicy::AcknowledgeAccepted,
                )
                .await;
            }
            server_stream = Box::new(stream);
        }
        let mut stream_reader = StreamReader::new_with_buffer_size(800);

        let client_version = stream_reader.peek_u8(&mut server_stream).await?;
        if client_version != 0 {
            debug!("VLESS version mismatch: expected 0, got {}", client_version);
            if let Some(ref fallback) = self.fallback {
                return vless_fallback_to_dest(
                    server_stream,
                    stream_reader,
                    &VlessFallback {
                        address: fallback,
                        resolver: &self.resolver,
                        egress: &self.egress,
                    },
                )
                .await;
            }
            return Err(std::io::Error::other(format!(
                "invalid client protocol version, expected 0, got {client_version}"
            )));
        }

        let header = stream_reader.peek_slice(&mut server_stream, 17).await?;
        let target_id = &header[1..17];

        let Ok(session) = self.users.authenticate(target_id) else {
            debug!("VLESS UUID mismatch");
            if let Some(ref fallback) = self.fallback {
                return vless_fallback_to_dest(
                    server_stream,
                    stream_reader,
                    &VlessFallback {
                        address: fallback,
                        resolver: &self.resolver,
                        egress: &self.egress,
                    },
                )
                .await;
            }
            return Err(std::io::Error::other("Unknown user id"));
        };

        stream_reader.consume(17);
        authenticated_setup(session, self.plain_request(server_stream, stream_reader)).await
    }
}

impl VlessTcpServerHandler {
    async fn plain_request(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        mut stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        let addon_length = stream_reader.read_u8(&mut server_stream).await?;
        if addon_length > 0 {
            let message = if self.encryption.is_some() {
                "VLESS addons not supported in current configuration, set vision: true on this VLESS server for VISION support"
            } else {
                "VLESS addons not supported in current configuration, use TLS protocol config for VISION support"
            };
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                message,
            ));
        }

        let instruction = stream_reader.read_u8(&mut server_stream).await?;

        self.dispatch_plain(instruction, server_stream, stream_reader)
            .await
    }
    async fn dispatch_plain(
        &self,
        instruction: u8,
        server_stream: Box<dyn AsyncStream>,
        stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        match instruction {
            COMMAND_TCP => self.plain_tcp(server_stream, stream_reader).await,
            COMMAND_UDP => self.plain_udp(server_stream, stream_reader).await,
            COMMAND_MUX => self.plain_mux(server_stream, stream_reader).await,
            unknown_protocol_type => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unknown requested protocol: {unknown_protocol_type}"),
            )),
        }
    }
    async fn plain_tcp(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        mut stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        let remote_location =
            parse_remote_location_from_reader(&mut stream_reader, &mut server_stream).await?;

        // Check for h2mux magic destination
        if let Address::Hostname(host) = remote_location.address()
            && host == MUX_DESTINATION_HOST
            && remote_location.port() == MUX_DESTINATION_PORT
        {
            // Send VLESS success response before spawning h2mux session
            write_all(&mut server_stream, SERVER_RESPONSE_HEADER).await?;
            server_stream.flush().await?;

            let proxy_selector = self.proxy_selector.clone();
            let resolver = self.resolver.clone();
            let udp_enabled = self.udp_enabled;
            let resources = self.resources.clone();

            // Pass any unparsed data for the h2mux session
            let initial_data = stream_reader.unparsed_data_owned();

            return Ok(TcpServerSetupResult::Session(Box::pin(async move {
                if let Err(e) = handle_h2mux_session(
                    server_stream,
                    initial_data,
                    udp_enabled,
                    proxy_selector,
                    resolver,
                    &resources,
                )
                .await
                {
                    debug!("H2MUX session ended: {}", e);
                }
            })));
        }

        let unparsed_data = stream_reader.unparsed_data();

        Ok(TcpServerSetupResult::TcpForward {
            connection_failure_response: None,
            remote_location,
            stream: server_stream,
            need_initial_flush: self.encryption.is_some(),
            connection_success_response: Some(SERVER_RESPONSE_HEADER.to_vec().into_boxed_slice()),
            initial_remote_data: if unparsed_data.is_empty() {
                None
            } else {
                Some(unparsed_data.to_vec().into_boxed_slice())
            },
            ingress: (self.proxy_selector.clone()).into(),
        })
    }
    async fn plain_udp(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        mut stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        if !self.udp_enabled {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "UDP not enabled",
            ));
        }

        let remote_location =
            parse_remote_location_from_reader(&mut stream_reader, &mut server_stream).await?;
        let unparsed_data = stream_reader.unparsed_data();

        write_all(&mut server_stream, SERVER_RESPONSE_HEADER).await?;
        let mut vless_stream = VlessMessageStream::new(server_stream);
        if !unparsed_data.is_empty() {
            vless_stream.feed_initial_read_data(unparsed_data)?;
        }

        Ok(TcpServerSetupResult::FixedUdp {
            remote_location,
            stream: Box::new(vless_stream),
            need_initial_flush: self.encryption.is_some(),
            ingress: self.fixed_udp.clone(),
        })
    }
    async fn plain_mux(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        if !self.udp_enabled {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "MUX/XUDP requires UDP to be enabled",
            ));
        }

        // MUX/XUDP: Destination comes in XUDP frames, not VLESS header
        let unparsed_data = stream_reader.unparsed_data();
        write_all(&mut server_stream, SERVER_RESPONSE_HEADER).await?;
        let mut xudp_stream = XudpMessageStream::new(server_stream)
            .with_legacy_resolution(self.legacy_xudp_resolver.clone());
        if !unparsed_data.is_empty() {
            xudp_stream.feed_initial_read_data(unparsed_data)?;
        }

        Ok(TcpServerSetupResult::SessionBasedUdp {
            stream: Box::new(xudp_stream),
            need_initial_flush: self.encryption.is_some(),
            ingress: self.session_udp.clone(),
        })
    }
}

/// Sets up legacy Vision over a record-preserving TLS transport.
#[cfg(test)]
pub(crate) async fn setup_custom_tls_vision_vless_server_stream<S: VisionTransport + 'static>(
    tls_stream: S,
    user_id: &[u8],
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    fallback: Option<NetLocation>,
) -> std::io::Result<TcpServerSetupResult> {
    let config = crate::tls_server_handler::VisionVlessConfig {
        users: VlessUsers::Static(user_id.into()),
        udp_enabled,
        fallback,
        fixed_udp: FixedUdpIngress::new(proxy_selector.clone()),
        session_udp: SessionUdpIngress::new(proxy_selector.clone()),
        legacy_xudp_resolver: (udp_enabled && !proxy_selector.fake_dns_enabled())
            .then(|| Arc::new(crate::resolver::NativeResolver::new()) as Arc<dyn Resolver>),
    };
    setup_tls_vision_with_egress(
        tls_stream,
        &config,
        proxy_selector,
        resolver,
        &crate::socket_util::EgressSockets::Standalone,
    )
    .await
}

pub(crate) async fn setup_tls_vision_with_egress<S>(
    tls_stream: S,
    config: &crate::tls_server_handler::VisionVlessConfig,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    egress: &crate::socket_util::EgressSockets,
) -> std::io::Result<TcpServerSetupResult>
where
    S: VisionTransport + 'static,
{
    setup_vision_vless_server_stream(
        tls_stream,
        &config.users,
        config.udp_enabled,
        VlessRoutes {
            selector: proxy_selector,
            fixed_udp: config.fixed_udp.clone(),
            session_udp: config.session_udp.clone(),
        },
        config.fallback.as_ref().map(|address| VlessFallback {
            address,
            resolver,
            egress,
        }),
        config.legacy_xudp_resolver.clone(),
        VisionWriteErrorPolicy::Legacy,
    )
    .await
}

async fn setup_vision_vless_server_stream<S: VisionTransport + 'static>(
    mut tls_stream: S,
    users: &VlessUsers,
    udp_enabled: bool,
    routes: VlessRoutes,
    fallback: Option<VlessFallback<'_>>,
    legacy_xudp_resolver: Option<Arc<dyn Resolver>>,
    policy: VisionWriteErrorPolicy,
) -> std::io::Result<TcpServerSetupResult> {
    let native_encryption = policy == VisionWriteErrorPolicy::AcknowledgeAccepted;
    tls_stream.require_record_framing()?;
    let mut stream_reader = StreamReader::new_with_buffer_size(800);

    let client_version = stream_reader.peek_u8(&mut tls_stream).await?;
    if client_version != 0 {
        debug!(
            "VLESS/Vision version mismatch: expected 0, got {}",
            client_version
        );
        if let Some(ref fb) = fallback {
            tls_stream.allow_streaming_reads();
            return vless_fallback_to_dest(tls_stream, stream_reader, fb).await;
        }
        return Err(std::io::Error::other(format!(
            "invalid client protocol version, expected 0, got {client_version}"
        )));
    }

    let header = stream_reader.peek_slice(&mut tls_stream, 17).await?;
    let target_id = &header[1..17];

    let Ok(session) = users.authenticate(target_id) else {
        debug!("VLESS/Vision UUID mismatch");
        if let Some(ref fb) = fallback {
            tls_stream.allow_streaming_reads();
            return vless_fallback_to_dest(tls_stream, stream_reader, fb).await;
        }
        return Err(std::io::Error::other("Unknown user id"));
    };

    // Both checks passed - copy UUID for VisionStream, then consume version + UUID
    let mut user_uuid = [0u8; 16];
    user_uuid.copy_from_slice(target_id);
    stream_reader.consume(17);

    let request = async {
        let addon_length = stream_reader.read_u8(&mut tls_stream).await?;
        let flow = if addon_length > 0 {
            parse_addons_from_reader(&mut stream_reader, &mut tls_stream, addon_length).await?
        } else {
            String::new()
        };

        let instruction = stream_reader.read_u8(&mut tls_stream).await?;

        VisionCommand {
            user_uuid,
            udp_enabled,
            proxy_selector: routes.selector,
            fixed_udp: routes.fixed_udp,
            session_udp: routes.session_udp,
            legacy_xudp_resolver,
            flow,
            policy,
            native_encryption,
        }
        .dispatch(instruction, tls_stream, stream_reader)
        .await
    };
    authenticated_setup(session, request).await
}

struct VisionCommand {
    user_uuid: [u8; 16],
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    fixed_udp: FixedUdpIngress,
    session_udp: SessionUdpIngress,
    legacy_xudp_resolver: Option<Arc<dyn Resolver>>,
    flow: String,
    policy: VisionWriteErrorPolicy,
    native_encryption: bool,
}
impl VisionCommand {
    async fn dispatch<S: VisionTransport + 'static>(
        self,
        instruction: u8,
        tls_stream: S,
        stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        match instruction {
            COMMAND_TCP => self.tcp(tls_stream, stream_reader).await,
            COMMAND_UDP => self.udp(tls_stream, stream_reader).await,
            COMMAND_MUX => self.mux(tls_stream, stream_reader).await,
            unknown_protocol_type => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unknown requested protocol: {unknown_protocol_type}"),
            )),
        }
    }
    async fn tcp<S: VisionTransport + 'static>(
        self,
        mut tls_stream: S,
        mut stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        if self.flow != XTLS_VISION_FLOW {
            return Err(std::io::Error::other("expected vision flow for TCP"));
        }

        debug!("Parsing remote location...");
        let remote_location =
            parse_remote_location_from_reader(&mut stream_reader, &mut tls_stream).await?;
        if self.native_encryption
            && matches!(remote_location.address(), Address::Hostname(host) if host == MUX_DESTINATION_HOST)
            && remote_location.port() == MUX_DESTINATION_PORT
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Native VLESS Vision does not support H2MUX",
            ));
        }
        debug!("Remote location parsed: {}", remote_location);
        let unparsed_data = stream_reader.unparsed_data();

        debug!(
            "Creating VISION stream (Custom TLS) for flow: {}",
            self.flow
        );
        let vision_stream = VisionStream::new_server(tls_stream, self.user_uuid, unparsed_data)?
            .with_write_error_policy(self.policy);

        Ok(TcpServerSetupResult::TcpForward {
            connection_failure_response: None,
            remote_location,
            stream: Box::new(vision_stream),
            need_initial_flush: false,
            connection_success_response: None, // VisionStream will send VLESS response with first write
            initial_remote_data: None,         // Data fed to VisionStream instead
            ingress: (self.proxy_selector.clone()).into(),
        })
    }
    async fn udp<S: VisionTransport + 'static>(
        self,
        mut tls_stream: S,
        mut stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        if self.native_encryption && !self.flow.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "VLESS command-2 UDP requires an empty flow with native encryption",
            ));
        }
        if !self.udp_enabled {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "UDP not enabled",
            ));
        }

        debug!("Parsing remote location...");
        let remote_location =
            parse_remote_location_from_reader(&mut stream_reader, &mut tls_stream).await?;
        debug!("Remote location parsed: {}", remote_location);
        let unparsed_data = stream_reader.unparsed_data();

        tls_stream.allow_streaming_reads();
        write_all(&mut tls_stream, SERVER_RESPONSE_HEADER).await?;
        let mut vless_stream = VlessMessageStream::new(tls_stream);
        if !unparsed_data.is_empty() {
            vless_stream.feed_initial_read_data(unparsed_data)?;
        }

        Ok(TcpServerSetupResult::FixedUdp {
            remote_location,
            stream: Box::new(vless_stream),
            need_initial_flush: self.native_encryption,
            ingress: self.fixed_udp,
        })
    }
    async fn mux<S: VisionTransport + 'static>(
        self,
        mut tls_stream: S,
        stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        if !self.udp_enabled {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "MUX/XUDP requires UDP to be enabled",
            ));
        }
        // MUX/XUDP: Destination is NOT in the VLESS header - it comes in XUDP frames
        debug!("MUX/XUDP: No destination in VLESS header (destinations come in XUDP frames)");
        let unparsed_data = stream_reader.unparsed_data();

        if self.flow == XTLS_VISION_FLOW {
            debug!("Creating VISION+XUDP stream (Custom TLS) with session-based UDP sockets");

            // Create VISION stream (will send VLESS response automatically on first write)
            let vision_stream =
                VisionStream::new_xudp_server(tls_stream, self.user_uuid, unparsed_data)?
                    .with_write_error_policy(self.policy);

            // Wrap VISION stream in XUDP stream
            let xudp_stream = XudpMessageStream::new(Box::new(vision_stream))
                .with_legacy_resolution(self.legacy_xudp_resolver.clone());

            Ok(TcpServerSetupResult::SessionBasedUdp {
                stream: Box::new(xudp_stream),
                need_initial_flush: false, // VisionStream sends VLESS response on first write
                ingress: self.session_udp,
            })
        } else {
            debug!("Creating XUDP stream (Custom TLS, no VISION) with session-based UDP sockets");

            tls_stream.allow_streaming_reads();
            // Send VLESS response header immediately
            write_all(&mut tls_stream, SERVER_RESPONSE_HEADER).await?;

            // Wrap TLS stream in XUDP stream
            let mut xudp_stream = XudpMessageStream::new(Box::new(tls_stream))
                .with_legacy_resolution(self.legacy_xudp_resolver.clone());

            // Feed any unparsed data to XUDP stream
            if !unparsed_data.is_empty() {
                xudp_stream.feed_initial_read_data(unparsed_data)?;
            }

            Ok(TcpServerSetupResult::SessionBasedUdp {
                stream: Box::new(xudp_stream),
                need_initial_flush: self.native_encryption,
                ingress: self.session_udp,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;
    use crate::async_stream::{AsyncSessionMessageStream, test_streams::FlushGatedStream};
    use crate::resolver::NativeResolver;
    use crate::resources::ResourceScope;
    use crate::routing::ingress::{
        UdpSetup,
        fixed::{
            DeadlineProfile, EarlyAction, FixedError, FixedInbound, FixedRequest, FixedSetup,
            FixedUdpIngress, FixedUdpSetup,
        },
        session::{SessionUdpIngress, SessionUdpSetup},
    };
    use std::time::Duration;
    use std::{future::poll_fn, net::SocketAddr, pin::Pin};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};
    use tokio::sync::{Notify, oneshot};
    use tokio_util::task::AbortOnDropHandle;

    const USER_ID: &str = "b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4";

    fn handler(fallback: Option<NetLocation>) -> VlessTcpServerHandler {
        VlessTcpServerHandler::new(
            USER_ID,
            false,
            Arc::new(ClientProxySelector::new(Vec::new())),
            Arc::new(NativeResolver::new()),
            fallback,
            VlessSecurity {
                encryption: None,
                vision: false,
            },
            &crate::resources::test_support::new_scope(Default::default()),
        )
        .unwrap()
    }

    #[test]
    fn debug_omits_the_bearer_user_identity() {
        let handler = handler(None);
        let debug = format!("{handler:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains(USER_ID));
        assert!(!debug.contains(&format!("{:?}", parse_uuid(USER_ID).unwrap())));
    }

    fn probes() -> [(&'static str, Vec<u8>); 2] {
        let mut wrong_user = vec![0];
        wrong_user.extend_from_slice(&[0x42; 16]);
        wrong_user.extend_from_slice(&[0, 1, 0, 80, 1, 127, 0, 0, 1]);
        wrong_user.extend_from_slice(b"payload after the header");
        [
            ("wrong user id", wrong_user),
            (
                "non-VLESS version",
                b"GET / HTTP/1.1\r\nHost: front.example\r\n\r\n".to_vec(),
            ),
        ]
    }

    #[tokio::test]
    async fn h2mux_response_is_flushed_before_session_handoff() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (server_io, mut client) = tokio::io::duplex(4096);
            let mut request = vec![0];
            request.extend_from_slice(&parse_uuid(USER_ID).unwrap());
            request.extend_from_slice(&[0, COMMAND_TCP]);
            request.extend_from_slice(&MUX_DESTINATION_PORT.to_be_bytes());
            request.extend_from_slice(&[2, MUX_DESTINATION_HOST.len() as u8]);
            request.extend_from_slice(MUX_DESTINATION_HOST.as_bytes());
            client.write_all(&request).await.unwrap();

            let setup = handler(None)
                .setup_server_stream(Box::new(FlushGatedStream::new(server_io)))
                .await
                .unwrap();
            assert!(matches!(setup, TcpServerSetupResult::Session(_)));
            let mut response = [0; 2];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, SERVER_RESPONSE_HEADER);
        })
        .await
        .unwrap();
    }

    #[derive(Debug)]
    struct TestFixedUdpSetup {
        resolver: Arc<dyn Resolver>,
        source: SocketAddr,
        outbound: parking_lot::Mutex<Option<DuplexStream>>,
    }

    #[async_trait::async_trait]
    impl FixedUdpSetup for TestFixedUdpSetup {
        async fn setup(
            &self,
            _: &mut dyn FixedInbound,
            resolver: &Arc<dyn Resolver>,
            request: FixedRequest,
        ) -> Result<FixedSetup, FixedError> {
            assert!(Arc::ptr_eq(resolver, &self.resolver));
            assert_eq!(request.source, Some(self.source));
            assert_eq!(request.destination.to_string(), "192.0.2.10:5353");
            assert_eq!(request.early_action, EarlyAction::Flush);
            assert_eq!(request.deadlines, DeadlineProfile::WholeSetup);
            let outbound = self.outbound.lock().take().expect("one fixed UDP setup");
            Ok(FixedSetup {
                outbound: UdpSetup {
                    stream: Box::new(VlessMessageStream::new(outbound)),
                    reply_identity: request.destination,
                    disposition: blazecore_application::datagram_setup::Disposition::Forwarding,
                },
                reply: Default::default(),
                initial_flush_done: false,
            })
        }
    }

    #[derive(Debug)]
    struct FlushBufferedResponse(VlessTcpServerHandler);

    #[async_trait::async_trait]
    impl TcpServerHandler for FlushBufferedResponse {
        async fn setup_server_stream(
            &self,
            inbound: Box<dyn AsyncStream>,
        ) -> std::io::Result<TcpServerSetupResult> {
            let mut setup = self.0.setup_server_stream(inbound).await?;
            // Match the outer TLS/REALITY handoff from the plain VLESS handler.
            setup.set_need_initial_flush(true);
            Ok(setup)
        }
    }

    #[tokio::test]
    async fn command_two_flushes_ack_and_relays_preread_datagram_with_runtime_context() {
        use crate::socket_util::EgressSockets;
        use crate::tcp::chain_builder::ClientTransportFactory;
        use crate::thread_util::WorkerCount;

        let resources = crate::resources::test_support::new_scope(Default::default());
        let clock = Arc::default();
        let factory = ClientTransportFactory::new(
            &resources,
            WorkerCount::STANDALONE,
            &clock,
            &EgressSockets::Standalone,
        );
        let (server, mut client) = tokio::io::duplex(256);
        let (outbound, mut target) = tokio::io::duplex(256);
        let source = "198.51.100.7:24000".parse().unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
        let selector = Arc::new(ClientProxySelector::new(Vec::new()));
        let handler = VlessTcpServerHandler::for_runtime(
            VlessUsers::single(USER_ID).unwrap(),
            true,
            VlessRoutes {
                session_udp: SessionUdpIngress::new(selector.clone()),
                selector,
                fixed_udp: FixedUdpIngress::new(Arc::new(TestFixedUdpSetup {
                    resolver: resolver.clone(),
                    source,
                    outbound: parking_lot::Mutex::new(Some(outbound)),
                })),
            },
            Arc::new(NativeResolver::new()),
            None,
            VlessSecurity {
                encryption: None,
                vision: false,
            },
            &factory,
        )
        .unwrap();

        let first_datagram = b"\x00\x04data";
        let mut request = vec![0];
        request.extend_from_slice(&parse_uuid(USER_ID).unwrap());
        request.extend_from_slice(&[0, 2, 0x14, 0xe9, 1, 192, 0, 2, 10]);
        request.extend_from_slice(first_datagram);
        client.write_all(&request).await.unwrap();
        let driver = crate::tcp::tcp_server::process_stream(
            FlushGatedStream::new(server).with_peer_addr(source),
            Arc::new(FlushBufferedResponse(handler)),
            resolver,
            &resources,
        );
        let exchange = async {
            let mut ack = [0; 2];
            client.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack, [0, 0]);

            let mut forwarded = [0; 6];
            target.read_exact(&mut forwarded).await.unwrap();
            assert_eq!(&forwarded, first_datagram);
            let reply = b"\x00\x05reply";
            target.write_all(reply).await.unwrap();
            let mut framed = [0; 7];
            client.read_exact(&mut framed).await.unwrap();
            assert_eq!(&framed, reply);

            client.shutdown().await.unwrap();
            target.shutdown().await.unwrap();
            let mut remaining = Vec::new();
            target.read_to_end(&mut remaining).await.unwrap();
            assert!(remaining.is_empty(), "first datagram was replayed twice");
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(driver, exchange)
        })
        .await
        .expect("command 2 did not flush the ACK or complete the datagram exchange");
        result.unwrap();
    }

    struct TestSessionUdpSetup {
        source: SocketAddr,
        resolver: Arc<dyn Resolver>,
        resources: Arc<ResourceScope>,
        ack_read: Notify,
        drained: Notify,
        lifetime: parking_lot::Mutex<Option<oneshot::Sender<()>>>,
    }

    #[async_trait::async_trait]
    impl SessionUdpSetup for TestSessionUdpSetup {
        async fn run(
            self: Arc<Self>,
            mut stream: Box<dyn AsyncSessionMessageStream>,
            resolver: Arc<dyn Resolver>,
            need_initial_flush: bool,
            resources: &Arc<ResourceScope>,
        ) -> std::io::Result<()> {
            assert_eq!(stream.peer_addr(), Some(self.source));
            assert!(Arc::ptr_eq(&resolver, &self.resolver));
            assert!(Arc::ptr_eq(resources, &self.resources));
            assert!(need_initial_flush);
            let lifetime = self.lifetime.lock().take().expect("one XUDP relay");

            poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx)).await?;
            let mut bytes = [0; 32];
            let mut packet = ReadBuf::new(&mut bytes);
            let (route, target) =
                poll_fn(|cx| Pin::new(&mut *stream).poll_read_session_message(cx, &mut packet))
                    .await?;
            assert_eq!(target.to_string(), "192.0.2.10:5353");
            assert_eq!(packet.filled(), b"data");

            self.ack_read.notified().await;
            let reply_source = NetLocation::from_str("198.51.100.40:9999", None).unwrap();
            poll_fn(|cx| {
                Pin::new(&mut *stream).poll_write_session_message(
                    cx,
                    route,
                    b"reply",
                    &reply_source,
                )
            })
            .await?;
            poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx)).await?;

            packet.clear();
            let error =
                poll_fn(|cx| Pin::new(&mut *stream).poll_read_session_message(cx, &mut packet))
                    .await
                    .expect_err("first datagram was delivered twice");
            assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
            self.drained.notify_one();

            // Stays owned by the TCP driver until the driver is cancelled.
            let result = std::future::pending().await;
            drop(lifetime);
            result
        }
    }

    #[tokio::test]
    async fn command_mux_preserves_the_first_xudp_datagram_and_owns_its_relay() {
        use crate::socket_util::EgressSockets;
        use crate::tcp::chain_builder::ClientTransportFactory;
        use crate::thread_util::WorkerCount;

        tokio::time::timeout(Duration::from_secs(5), async {
            let resources =
                crate::resources::test_support::new_scope(crate::config::GlobalLimits {
                    max_streams: Some(1),
                    ..Default::default()
                });
            let handler_resources = crate::resources::test_support::new_scope(Default::default());
            let clock = Arc::default();
            let factory = ClientTransportFactory::new(
                &handler_resources,
                WorkerCount::STANDALONE,
                &clock,
                &EgressSockets::Standalone,
            );
            let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
            let source = "198.51.100.7:24000".parse().unwrap();
            let (lifetime, dropped) = oneshot::channel();
            let setup = Arc::new(TestSessionUdpSetup {
                source,
                resolver: resolver.clone(),
                resources: resources.clone(),
                ack_read: Notify::new(),
                drained: Notify::new(),
                lifetime: parking_lot::Mutex::new(Some(lifetime)),
            });
            let selector = Arc::new(ClientProxySelector::new(Vec::new()));
            let handler = VlessTcpServerHandler::for_runtime(
                VlessUsers::single(USER_ID).unwrap(),
                true,
                VlessRoutes {
                    fixed_udp: FixedUdpIngress::new(selector.clone()),
                    selector,
                    session_udp: SessionUdpIngress::new(setup.clone()),
                },
                Arc::new(NativeResolver::new()),
                None,
                VlessSecurity {
                    encryption: None,
                    vision: false,
                },
                &factory,
            )
            .unwrap();

            // The complete VLESS request and a New UDP frame fit in the parser's first read.
            let (server, mut client) = tokio::io::duplex(256);
            let mut request = vec![0];
            request.extend_from_slice(&parse_uuid(USER_ID).unwrap());
            request.extend_from_slice(&[0, COMMAND_MUX]);
            request.extend_from_slice(
                b"\x00\x0c\x12\x34\x01\x01\x02\x14\xe9\x01\xc0\x00\x02\x0a\x00\x04data",
            );
            client.write_all(&request).await.unwrap();

            let driver_resources = resources.clone();
            let driver = AbortOnDropHandle::new(tokio::spawn(async move {
                crate::tcp::tcp_server::process_stream(
                    FlushGatedStream::new(server).with_peer_addr(source),
                    Arc::new(FlushBufferedResponse(handler)),
                    resolver,
                    &driver_resources,
                )
                .await
            }));

            let mut ack = [0; 2];
            client.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack, [0, 0]);
            setup.ack_read.notify_one();
            let mut reply = [0; 21];
            client.read_exact(&mut reply).await.unwrap();
            // Keep status and the original wire session 0x1234 and destination 192.0.2.10:5353.
            assert_eq!(
                &reply,
                b"\x00\x0c\x12\x34\x02\x01\x02\x14\xe9\x01\xc0\x00\x02\x0a\x00\x05reply"
            );

            client.shutdown().await.unwrap();
            setup.drained.notified().await;
            assert!(!driver.is_finished());
            assert_eq!(resources.snapshot().streams.active, 1);

            driver.abort();
            assert!(driver.await.unwrap_err().is_cancelled());
            assert!(dropped.await.is_err());
            assert_eq!(resources.snapshot().streams.active, 0);
            let mut remaining = Vec::new();
            client.read_to_end(&mut remaining).await.unwrap();
            assert!(remaining.is_empty());
        })
        .await
        .expect("VLESS MUX did not complete or release its relay after cancellation");
    }

    #[tokio::test]
    async fn failed_authentication_relays_every_byte_to_the_fallback() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for (name, probe) in probes() {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let fallback = NetLocation::new(
                    Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                    listener.local_addr().unwrap().port(),
                );
                let (server_io, mut client) = tokio::io::duplex(4096);
                client.write_all(&probe).await.unwrap();
                let setup = handler(Some(fallback))
                    .setup_server_stream(Box::new(server_io))
                    .await
                    .unwrap();
                let TcpServerSetupResult::Session(session) = setup else {
                    panic!("{name}: expected a fallback session");
                };
                let session = tokio::spawn(session);
                let (mut origin, _) = listener.accept().await.unwrap();

                let mut forwarded = vec![0; probe.len()];
                origin.read_exact(&mut forwarded).await.unwrap();
                assert_eq!(forwarded, probe, "{name}");
                client.write_all(b" and later bytes").await.unwrap();
                let mut later = [0; 16];
                origin.read_exact(&mut later).await.unwrap();
                assert_eq!(&later, b" and later bytes", "{name}");

                origin.write_all(b"camouflage reply").await.unwrap();
                origin.shutdown().await.unwrap();
                let mut reply = [0; 16];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"camouflage reply", "{name}");
                client.shutdown().await.unwrap();
                assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0, "{name}");
                session.await.unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_authentication_without_a_fallback_is_an_error() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for (name, probe) in probes() {
                let (server_io, mut client) = tokio::io::duplex(4096);
                client.write_all(&probe).await.unwrap();
                assert!(
                    handler(None)
                        .setup_server_stream(Box::new(server_io))
                        .await
                        .is_err(),
                    "{name}"
                );
            }
        })
        .await
        .unwrap();
    }
}
