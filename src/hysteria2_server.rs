use std::collections::hash_map::Entry;
use std::io;
use std::net::SocketAddr;
use std::str;
use std::sync::Arc;
use std::time::Duration;

use blazecore_domain::inbound_access::Credential;
use bytes::BytesMut;
use log::{debug, error};
use rand::distr::Alphanumeric;
use rand::{Rng, RngExt};
use rustc_hash::FxHashMap;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tokio::task::coop::consume_budget;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

/// Authentication timeout - close connection if client doesn't authenticate within this time.
/// Default is 3 seconds per sing-box reference implementation.
const AUTH_TIMEOUT: Duration = Duration::from_secs(3);

/// HTTP/3 error code for normal closure.
/// Per official hysteria reference: https://github.com/apernet/hysteria/blob/master/core/server/server.go#L20
const CLOSE_ERR_CODE_OK: u32 = 0x100; // HTTP3 ErrCodeNoError

use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncStream;
#[cfg(test)]
use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional_with_sizes;
use crate::inbound_access::{AccessSession, InboundAccess, hysteria2_key, inherit_accounting};
use crate::quic_stream::QuicStream;
#[cfg(test)]
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
#[cfg(test)]
use crate::routing::udp_relay::routed_association_opener;
use crate::routing::udp_relay::{OpenUdpAssociation, UdpAssociation};
use crate::stream_reader::StreamReader;
#[cfg(test)]
use crate::tcp::ingress::IngressCapability;
use crate::tcp::ingress::{
    IngressService,
    native_quic::{self, Established, Reply},
};
#[cfg(test)]
use crate::tcp::tcp_handler::TcpClientSetupResult;
use crate::udp_fragments::UdpFragments;
use crate::util::{timeout_stream_setup, write_all};

#[derive(Clone, Copy)]
pub(crate) enum Authentication {
    Static(Credential),
    Managed,
}

impl Authentication {
    pub(crate) fn from_config(password: Option<&str>, managed: bool) -> io::Result<Self> {
        match (password, managed) {
            (Some(password), false) => Ok(Self::Static(hysteria2_key(password.as_bytes()))),
            (None, true) => Ok(Self::Managed),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria2 requires exactly one of password or managed_users",
            )),
        }
    }

    fn authenticate(
        self,
        password: &[u8],
        access: &InboundAccess,
    ) -> io::Result<Option<AccessSession>> {
        let key = hysteria2_key(password);
        match self {
            Self::Static(expected) if bool::from(key.0.ct_eq(&expected.0)) => Ok(None),
            Self::Static(_) => Err(invalid_password()),
            Self::Managed => access.login(key).map(Some).ok_or_else(invalid_password),
        }
    }
}

fn invalid_password() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "incorrect auth password")
}

async fn process_connection(
    tcp_ingress: IngressService,
    open_udp: OpenUdpAssociation,
    authentication: Authentication,
    conn: quinn::Connecting,
    udp_enabled: bool,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    let connection = conn.await?;

    // we unfortunately need to keep the h3 connection around because it closes the underlying
    // connection on drop, see
    // https://github.com/hyperium/h3/blob/dbf2523d26e115f096b66cdd8a6f68127a17a156/h3/src/server/connection.rs#L427
    //
    // we keep this function waiting for the tcp and udp tasks both to finish before dropping,
    // instead of passing the connection to one of the two loops, incase one finishes first.
    let h3_quinn_connection = h3_quinn::Connection::new(connection.clone());

    let mut h3_conn: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
        h3::server::Connection::new(h3_quinn_connection)
            .await
            .map_err(|e| std::io::Error::other(format!("H3 connection setup failed: {e}")))?;

    // Per sing-box reference, authentication timeout is 3 seconds
    let access = match timeout(
        AUTH_TIMEOUT,
        auth_connection(
            &mut h3_conn,
            authentication,
            udp_enabled,
            resources.inbound_access(),
        ),
    )
    .await
    {
        Ok(Ok(access)) => access,
        Ok(Err(e)) => {
            connection.close(CLOSE_ERR_CODE_OK.into(), b"auth failed");
            return Err(e);
        }
        Err(_elapsed) => {
            error!("Authentication timeout");
            connection.close(CLOSE_ERR_CODE_OK.into(), b"auth timeout");
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "authentication timeout",
            ));
        }
    };

    let relay =
        run_authenticated_connection(&connection, tcp_ingress, open_udp, udp_enabled, resources);
    let result = match access {
        Some(access) => access.run(relay).await,
        None => relay.await,
    };
    if let Err(ref error) = result {
        error!("Connection failed: {error}");
        connection.close(CLOSE_ERR_CODE_OK.into(), b"");
    }
    result
}

async fn run_authenticated_connection(
    connection: &quinn::Connection,
    tcp_ingress: IngressService,
    open_udp: OpenUdpAssociation,
    udp_enabled: bool,
    resources: &Arc<ResourceScope>,
) -> io::Result<()> {
    let cancel_token = CancellationToken::new();
    let _cancel_on_drop = cancel_token.clone().drop_guard();
    let udp_connection = connection.clone();
    let uni_connection = connection.clone();

    // Use try_join! to run all loops concurrently within the same task, like Quinn's perf example.
    // This reduces task count and avoids spawning separate tasks for the main loops.
    let udp_loop = async {
        if udp_enabled {
            run_udp_local_to_remote_loop(udp_connection, open_udp, cancel_token, resources).await
        } else {
            Ok(())
        }
    };

    let uni_loop = async {
        // Depending on the client, unidirectional streams could still be sent, accept and drop.
        loop {
            consume_budget().await;
            match uni_connection.accept_uni().await {
                Ok(mut recv_stream) => {
                    let _ = recv_stream.stop(0u32.into());
                }
                Err(quinn::ConnectionError::ApplicationClosed(_)) => break,
                Err(quinn::ConnectionError::ConnectionClosed(_)) => break,
                Err(e) => {
                    return Err(std::io::Error::other(format!(
                        "unidirectional loop error: {e}"
                    )));
                }
            }
        }
        Ok(())
    };

    let tcp_connection = connection.clone();
    let tcp_loop = run_tcp_loop(tcp_connection, tcp_ingress, resources);

    tokio::try_join!(udp_loop, uni_loop, tcp_loop).map(|_| ())
}

fn auth_password<T>(req: &http::Request<T>) -> io::Result<&[u8]> {
    if req.uri() != "https://hysteria/auth" {
        return Err(io::Error::other("unexpected Hysteria2 auth URI"));
    }
    if req.method() != "POST" {
        return Err(io::Error::other("unexpected Hysteria2 auth method"));
    }
    let headers = req.headers();
    headers
        .get("hysteria-auth")
        .ok_or_else(|| io::Error::other("missing auth header"))?
        .to_str()
        .map(str::as_bytes)
        .map_err(|_| io::Error::other("invalid auth header value"))
}

fn generate_ascii_string() -> String {
    let mut rng = rand::rng();
    let length = rng.random_range(1..80);
    rng.sample_iter(Alphanumeric)
        .take(length)
        .map(char::from)
        .collect()
}

async fn auth_connection(
    h3_conn: &mut h3::server::Connection<h3_quinn::Connection, bytes::Bytes>,
    authentication: Authentication,
    udp_enabled: bool,
    access: &InboundAccess,
) -> io::Result<Option<AccessSession>> {
    while let Some(resolver) = h3_conn
        .accept()
        .await
        .map_err(|e| io::Error::other(format!("H3 accept failed: {e}")))?
    {
        consume_budget().await;
        let (req, mut stream) = resolver
            .resolve_request()
            .await
            .map_err(|err| io::Error::other(format!("Failed to resolve request: {err}")))?;
        let admitted =
            auth_password(&req).and_then(|password| authentication.authenticate(password, access));
        let response = match &admitted {
            Ok(_) => http::Response::builder()
                .status(http::status::StatusCode::from_u16(233).unwrap())
                .header("Hysteria-UDP", if udp_enabled { "true" } else { "false" })
                .header("Hysteria-CC-RX", "auto")
                .header("Hysteria-Padding", generate_ascii_string()),
            Err(error) => {
                error!("Received non-hysteria2 auth http3 request: {error}");
                http::Response::builder().status(http::status::StatusCode::NOT_FOUND)
            }
        }
        .body(())
        .unwrap();
        let send = async {
            stream
                .send_response(response)
                .await
                .map_err(io::Error::other)?;
            stream.finish().await.map_err(io::Error::other)
        };
        match &admitted {
            Ok(Some(session)) => session.guard(send).await?,
            _ => send.await?,
        }
        if admitted.is_ok() {
            return admitted;
        }
    }
    Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no streams"))
}

struct UdpSession {
    send_socket: Arc<UdpAssociation>,
    cancel_token: CancellationToken,
    task: tokio::task::AbortHandle,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.cancel_token.cancel();
        self.task.abort();
    }
}

impl UdpSession {
    fn start(
        session_id: u32,
        connection: quinn::Connection,
        client_socket: Arc<UdpAssociation>,
        parent_cancel_token: &CancellationToken,
    ) -> Self {
        // Create a child token so this session is cancelled when the parent (connection) is cancelled
        let session_cancel_token = parent_cancel_token.child_token();

        let send_socket = client_socket.clone();
        let cancel_token = session_cancel_token.clone();
        let task = tokio::spawn(async move {
            if let Err(e) = run_udp_remote_to_local_loop(
                session_id,
                connection,
                client_socket,
                session_cancel_token,
            )
            .await
            {
                error!("UDP remote-to-local write loop ended with error: {e}");
            }
        })
        .abort_handle();

        Self {
            send_socket,
            cancel_token,
            task,
        }
    }
}

async fn run_udp_remote_to_local_loop(
    session_id: u32,
    connection: quinn::Connection,
    socket: Arc<UdpAssociation>,
    cancel_token: CancellationToken,
) -> std::io::Result<()> {
    let max_datagram_size = connection
        .max_datagram_size()
        .ok_or_else(|| std::io::Error::other("datagram not supported by remote endpoint"))?;

    let mut next_packet_id: u16 = 0;
    let mut loop_count: u8 = 0;

    loop {
        let (payload, src_addr) = tokio::select! {
            _ = cancel_token.cancelled() => return Ok(()),
            _result = socket.recv() => _result?,
        };
        let payload_len = payload.len();

        // Yield periodically to allow quinn's internal tasks to run (keepalives, ACKs, etc.)
        // This prevents starvation during heavy UDP traffic.
        loop_count = loop_count.wrapping_add(1);
        if loop_count == 0 {
            tokio::task::yield_now().await;
        }

        let packet_id = next_packet_id;
        next_packet_id = next_packet_id.wrapping_add(1);

        let address_bytes = wire_address(&src_addr).into_bytes();
        let address_len_bytes = encode_varint(address_bytes.len() as u64)?;

        // session_id(4) + packet_id(2) + fragment id(1) + fragment count(1) + address length varint + address bytes
        let header_overhead = 4 + 2 + 1 + 1 + address_len_bytes.len() + address_bytes.len();

        if max_datagram_size <= header_overhead {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "QUIC datagram cannot fit UDP header",
            ));
        }

        if header_overhead + payload_len <= max_datagram_size {
            let mut datagram = BytesMut::with_capacity(header_overhead + payload_len);
            datagram.extend_from_slice(&session_id.to_be_bytes());
            datagram.extend_from_slice(&packet_id.to_be_bytes());
            // fragment id = 0, fragment count = 0
            datagram.extend_from_slice(&[0, 1]);
            datagram.extend_from_slice(&address_len_bytes);
            datagram.extend_from_slice(&address_bytes);
            datagram.extend_from_slice(&payload);

            connection
                .send_datagram(datagram.freeze())
                .map_err(|e| std::io::Error::other(format!("Failed to send datagram: {e}")))?;
        } else {
            let available_payload = max_datagram_size - header_overhead;
            let fragment_count =
                u8::try_from(payload_len.div_ceil(available_payload)).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "too many UDP fragments")
                })?;
            for fragment_id in 0..fragment_count {
                let start = (fragment_id as usize) * available_payload;
                let end = std::cmp::min(start + available_payload, payload_len);
                let mut datagram = BytesMut::with_capacity(header_overhead + (end - start));
                datagram.extend_from_slice(&session_id.to_be_bytes());
                datagram.extend_from_slice(&packet_id.to_be_bytes());
                datagram.extend_from_slice(&[fragment_id, fragment_count]);
                datagram.extend_from_slice(&address_len_bytes);
                datagram.extend_from_slice(&address_bytes);
                datagram.extend_from_slice(&payload[start..end]);

                connection.send_datagram(datagram.freeze()).map_err(|e| {
                    std::io::Error::other(format!(
                        "Failed to send datagram fragment {fragment_id}: {e}"
                    ))
                })?;
            }
        }
    }
}

struct UdpPacket<'a> {
    session_id: u32,
    packet_id: u16,
    fragment_id: u8,
    fragment_count: u8,
    location: NetLocation,
    payload: &'a [u8],
}

fn parse_udp_packet(data: &[u8]) -> std::io::Result<UdpPacket<'_>> {
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid Hysteria UDP datagram",
        )
    };
    if data.len() < 9 || data[7] == 0 || data[6] >= data[7] {
        return Err(invalid());
    }
    let length = 1usize << (data[8] >> 6);
    let encoded = data.get(8..8 + length).ok_or_else(invalid)?;
    let address_len = encoded[1..]
        .iter()
        .fold((encoded[0] & 63) as u64, |value, byte| {
            (value << 8) | *byte as u64
        });
    if address_len == 0 || address_len > 2048 {
        return Err(invalid());
    }
    let end = 8 + length + address_len as usize;
    let address = data.get(8 + length..end).ok_or_else(invalid)?;
    let location =
        NetLocation::from_authority(str::from_utf8(address).map_err(|_| invalid())?, None)?;
    Ok(UdpPacket {
        session_id: u32::from_be_bytes(data[..4].try_into().unwrap()),
        packet_id: u16::from_be_bytes(data[4..6].try_into().unwrap()),
        fragment_id: data[6],
        fragment_count: data[7],
        location,
        payload: &data[end..],
    })
}

async fn run_udp_local_to_remote_loop(
    connection: quinn::Connection,
    open_udp: OpenUdpAssociation,
    cancel_token: CancellationToken,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    let mut sessions: FxHashMap<u32, UdpSession> = FxHashMap::default();
    let mut fragments = UdpFragments::new();
    let mut cleanup = tokio::time::interval(Duration::from_secs(1));
    const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

    loop {
        // A buffered Quinn datagram can complete without yielding to the lease guard.
        consume_budget().await;
        let data = tokio::select! {
            _ = cancel_token.cancelled() => return Ok(()),
            _ = cleanup.tick() => {
                fragments.expire();
                sessions.retain(|_, session| session.send_socket.idle_for() < IDLE_TIMEOUT);
                continue;
            }
            _data = connection.read_datagram() => _data.map_err(|err| std::io::Error::other(format!("failed to read datagram: {err}")))?,
        };
        let packet = match parse_udp_packet(&data) {
            Ok(packet) => packet,
            Err(e) => {
                debug!("Ignoring invalid Hysteria UDP datagram: {e}");
                continue;
            }
        };
        let session_id = packet.session_id;
        let (remote_location, complete_payload) = match fragments.push(
            (session_id, packet.packet_id),
            packet.fragment_count,
            packet.fragment_id,
            Some(packet.location),
            packet.payload,
        ) {
            Ok(Some(packet)) => packet,
            Ok(None) => continue,
            Err(e) => {
                debug!("Ignoring invalid Hysteria fragments: {e}");
                continue;
            }
        };
        if resources
            .limits()
            .max_udp_destinations
            .is_some_and(|limit| sessions.len() >= limit)
            && !sessions.contains_key(&session_id)
        {
            continue;
        }

        let mut session_entry = sessions.entry(session_id);
        let session = match session_entry {
            Entry::Vacant(entry) => {
                let Ok(association) = open_udp(connection.remote_address()) else {
                    continue;
                };

                let session =
                    UdpSession::start(session_id, connection.clone(), association, &cancel_token);
                entry.insert(session)
            }
            Entry::Occupied(ref mut entry) => entry.get_mut(),
        };

        if let Err(e) = session
            .send_socket
            .send_to(complete_payload, remote_location)
        {
            error!("Failed to forward UDP payload for session {session_id}: {e}");
            sessions.remove(&session_id);
        }
    }
}

async fn run_tcp_loop(
    connection: quinn::Connection,
    tcp_ingress: IngressService,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        consume_budget().await;
        let accepted = tokio::select! {
            _result = connection.accept_bi() => _result,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let (send_stream, recv_stream) = match accepted {
            Ok(s) => s,
            Err(quinn::ConnectionError::ApplicationClosed(_)) => {
                break;
            }
            Err(quinn::ConnectionError::ConnectionClosed(_)) => {
                break;
            }
            Err(e) => {
                return Err(std::io::Error::other(format!(
                    "failed to accept bidirectional stream: {e}"
                )));
            }
        };

        if resources
            .limits()
            .max_streams_per_connection
            .is_some_and(|limit| tasks.len() >= limit)
        {
            continue;
        }
        let Some(permit) = resources.try_stream() else {
            continue;
        };
        let tcp_ingress = tcp_ingress.clone();
        let peer = connection.remote_address();
        tasks.spawn(inherit_accounting(async move {
            let _permit = permit;
            if let Err(e) = process_tcp_stream(tcp_ingress, send_stream, recv_stream, peer).await {
                error!("Failed to process streams: {e}");
            }
        }));
    }
    Ok(())
}

/// TCP request frame type constant from Hysteria2 protocol.
/// See: https://github.com/apernet/hysteria/blob/master/core/internal/protocol/proxy.go#L15
const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;

async fn handle_tcp_header(
    recv: &mut (impl tokio::io::AsyncRead + Unpin),
) -> std::io::Result<(NetLocation, StreamReader)> {
    let mut stream_reader = StreamReader::new_with_buffer_size(8192);

    // Read the TCP request frame type as a QUIC varint per protocol spec.
    // The value 0x401 can be encoded in multiple valid ways (e.g., [0x44, 0x01] as 2-byte form).
    let tcp_request_id = read_varint(recv, &mut stream_reader).await?;
    if tcp_request_id != FRAME_TYPE_TCP_REQUEST {
        return Err(std::io::Error::other(format!(
            "invalid tcp request id: expected {:#x}, got {:#x}",
            FRAME_TYPE_TCP_REQUEST, tcp_request_id
        )));
    }

    // max lengths from https://github.com/apernet/hysteria/blob/5520bcc405ee11a47c164c75bae5c40fc2b1d99d/core/internal/protocol/proxy.go#L19
    let address_len = read_varint(recv, &mut stream_reader).await?;
    if address_len > 2048 {
        return Err(std::io::Error::other("invalid address length"));
    }
    let address_bytes = stream_reader.read_slice(recv, address_len as usize).await?;
    let address = std::str::from_utf8(address_bytes)
        .map_err(|e| std::io::Error::other(format!("invalid address encoding: {e}")))?;
    let remote_location = NetLocation::from_authority(address, None)?;

    let padding_len = read_varint(recv, &mut stream_reader).await?;
    if padding_len > 4096 {
        return Err(std::io::Error::other("invalid padding length"));
    }
    stream_reader.read_slice(recv, padding_len as usize).await?;

    Ok((remote_location, stream_reader))
}

fn wire_address(location: &NetLocation) -> String {
    match location.address() {
        Address::Ipv6(ip) => format!("[{ip}]:{}", location.port()),
        _ => location.to_string(),
    }
}

fn tcp_response(success: bool, message: &str) -> Vec<u8> {
    assert!(message.len() <= 2048);
    let mut response = vec![u8::from(!success)];
    response.extend_from_slice(&encode_varint(message.len() as u64).unwrap());
    response.extend_from_slice(message.as_bytes());
    let padding_len = rand::rng().random_range(0..=63);
    response.push(padding_len);
    let start = response.len();
    response.resize(start + padding_len as usize, 0);
    rand::rng().fill_bytes(&mut response[start..]);
    response
}

#[cfg(test)]
async fn complete_tcp_setup(
    server: &mut Box<dyn AsyncStream>,
    setup: impl std::future::Future<Output = std::io::Result<Option<TcpClientSetupResult>>>,
) -> std::io::Result<Option<Box<dyn AsyncStream>>> {
    finish_tcp_setup(server, timeout_stream_setup(setup).await, false).await
}

#[cfg(test)]
async fn finish_tcp_setup(
    server: &mut Box<dyn AsyncStream>,
    result: std::io::Result<Option<TcpClientSetupResult>>,
    success_sent: bool,
) -> std::io::Result<Option<Box<dyn AsyncStream>>> {
    match result {
        Ok(Some(mut setup)) => {
            let status = (!success_sent).then_some(tcp_response as native_quic::StatusFrame);
            native_quic::hysteria_prelude(server, &mut setup, status).await?;
            Ok(Some(setup.client_stream))
        }
        result => {
            if !success_sent {
                let kind = result
                    .as_ref()
                    .err()
                    .map_or(std::io::ErrorKind::PermissionDenied, std::io::Error::kind);
                native_quic::hysteria_failure(server, tcp_response, kind).await;
            }
            crate::util::shutdown_stream(server).await;
            result.map(|_| None)
        }
    }
}

async fn process_tcp_stream(
    tcp_ingress: IngressService,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer: std::net::SocketAddr,
) -> std::io::Result<()> {
    let (remote_location, stream_reader) =
        match timeout_stream_setup(handle_tcp_header(&mut recv)).await {
            Ok(res) => res,
            Err(e) => {
                crate::util::shutdown_stream(&mut send).await;
                return Err(e);
            }
        };

    relay_tcp_stream(
        Box::new(QuicStream::from(send, recv).with_peer(peer)),
        remote_location,
        stream_reader.into_unparsed_data(),
        tcp_ingress,
    )
    .await
}

async fn relay_tcp_stream(
    server_stream: Box<dyn AsyncStream>,
    remote_location: NetLocation,
    initial_data: Vec<u8>,
    tcp_ingress: IngressService,
) -> std::io::Result<()> {
    let Some(Established {
        inbound: mut server_stream,
        outbound: mut client_stream,
        prefix,
    }) = native_quic::setup(
        tcp_ingress,
        server_stream,
        &remote_location,
        initial_data,
        Reply::Hysteria2(tcp_response),
    )
    .await?
    else {
        return Ok(());
    };

    if !prefix.is_empty() {
        timeout_stream_setup(async {
            write_all(&mut client_stream, &prefix).await?;
            client_stream.flush().await
        })
        .await?;
    }
    drop(prefix);

    // Use 32KB buffers to match hysteria2/sing-box reference implementations
    let copy_result = copy_bidirectional_with_sizes(
        &mut server_stream,
        &mut client_stream,
        // no need to flush even through we wrote this response since it's quic
        false,
        false,
        32768,
        32768,
    )
    .await;

    crate::util::shutdown_stream_pair(&mut server_stream, &mut client_stream).await;

    copy_result?;
    Ok(())
}

#[inline]
fn encode_varint(value: u64) -> std::io::Result<Box<[u8]>> {
    if value <= 0b00111111 {
        Ok(Box::new([value as u8]))
    } else if value < (1 << 14) {
        let mut bytes = (value as u16).to_be_bytes();
        bytes[0] |= 0b01000000;
        Ok(Box::new(bytes))
    } else if value < (1 << 30) {
        let mut bytes = (value as u32).to_be_bytes();
        bytes[0] |= 0b10000000;
        Ok(Box::new(bytes))
    } else if value < (1 << 62) {
        let mut bytes = value.to_be_bytes();
        bytes[0] |= 0b11000000;
        Ok(Box::new(bytes))
    } else {
        Err(std::io::Error::other("value too large to encode as varint"))
    }
}

async fn read_varint(
    recv: &mut (impl tokio::io::AsyncRead + Unpin),
    stream_reader: &mut StreamReader,
) -> std::io::Result<u64> {
    let first_byte = stream_reader.read_u8(recv).await?;

    let length = first_byte >> 6;
    let mut value: u64 = (first_byte & 0b00111111) as u64;

    let num_bytes = match length {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        _ => {
            // impossible since we only have 2 bits
            panic!("invalid num bytes value");
        }
    };

    if num_bytes > 1 {
        let remaining_bytes = stream_reader.read_slice(recv, num_bytes - 1).await?;
        for byte in remaining_bytes {
            value <<= 8; // Shift left by 8 bits for each subsequent byte
            value |= *byte as u64; // Add the next byte
        }
    }

    Ok(value)
}

pub struct Hysteria2SessionConfig {
    pub(crate) authentication: Authentication,
    pub udp_enabled: bool,
}
pub async fn start_hysteria2_server(
    bind_address: SocketAddr,
    quic_server_config: Arc<dyn quinn::crypto::ServerConfig>,
    settings: Hysteria2SessionConfig,
    tcp_ingress: IngressService,
    open_udp: OpenUdpAssociation,
    num_endpoints: usize,
    factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let resources = factory.resources();
    let Hysteria2SessionConfig {
        authentication,
        udp_enabled,
    } = settings;
    let mut join_handles = vec![];
    let mut server_config = quinn::ServerConfig::with_crypto(quic_server_config);

    let memory_bytes = crate::resources::configure_quic_with_limits(
        &mut server_config,
        4096,
        1024,
        resources.limits(),
    );
    Arc::get_mut(&mut server_config.transport)
        .unwrap()
        // HTTP/3 control and QPACK streams are independent of application stream limits.
        .max_concurrent_uni_streams(1024u32.into())
        .max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()))
        .keep_alive_interval(Some(Duration::from_secs(10)))
        // MTU settings per official TUIC reference
        .initial_mtu(1200)
        .min_mtu(1200)
        // Enable MTU discovery for larger packets on capable networks
        .mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()))
        // Enable GSO (Generic Segmentation Offload) for better throughput
        .enable_segmentation_offload(true)
        // Lower initial RTT estimate for faster initial window growth
        .initial_rtt(Duration::from_millis(100));

    for endpoint in crate::listener_tasks::QuicListener::bind_all_with_egress(
        bind_address,
        server_config,
        num_endpoints,
        memory_bytes,
        resources,
        factory.egress(),
    )? {
        let tcp_ingress = tcp_ingress.clone();
        let open_udp = open_udp.clone();
        let resources = resources.clone();
        let join_handle = tokio::spawn(async move {
            let mut tasks = crate::listener_tasks::ListenerTasks::immediate();
            loop {
                let conn = tokio::select! {
                    _conn = endpoint.accept() => _conn,
                    _ = tasks.join_next(), if !tasks.is_empty() => continue,
                };
                let Some(conn) = conn else { break };
                let Some(permit) = resources.try_connection(Some(conn.remote_address().ip()))
                else {
                    conn.refuse();
                    continue;
                };
                let conn = match conn.accept() {
                    Ok(conn) => conn,
                    Err(e) => {
                        debug!("QUIC accept failed: {e}");
                        continue;
                    }
                };
                let tcp_ingress = tcp_ingress.clone();
                let open_udp = open_udp.clone();
                let resources = resources.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(e) = process_connection(
                        tcp_ingress,
                        open_udp,
                        authentication,
                        conn,
                        udp_enabled,
                        &resources,
                    )
                    .await
                    {
                        error!("Connection ended with error: {e}");
                    }
                });
            }
        });
        join_handles.push(join_handle);
    }

    Ok(join_handles)
}

#[cfg(test)]
mod datagram_tests {
    use super::*;

    #[test]
    fn truncated_varints_and_fragment_indices_never_panic() {
        for first in [0x00, 0x40, 0x80, 0xc0] {
            let mut packet = vec![0; 9];
            packet[7] = 1;
            packet[8] = first;
            assert!(parse_udp_packet(&packet).is_err());
        }
        let address = b"127.0.0.1:53";
        let mut packet = vec![0, 0, 0, 1, 0, 1, 0, 1, address.len() as u8];
        packet.extend_from_slice(address);
        packet.extend_from_slice(b"payload");
        assert_eq!(parse_udp_packet(&packet).unwrap().payload, b"payload");
        for len in 0..packet.len() {
            let _ = parse_udp_packet(&packet[..len]);
        }
        for count in [0, 1, 2, 255] {
            for id in 0..=255 {
                packet[6] = id;
                packet[7] = count;
                assert_eq!(parse_udp_packet(&packet).is_ok(), count != 0 && id < count);
            }
        }
    }
}

#[cfg(test)]
mod tcp_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn fake_dns_adapter_contract() {
        use crate::tcp::ingress::tests::FakeTcpCase;
        timeout(Duration::from_secs(10), async {
            for case in [
                FakeTcpCase::Dns,
                FakeTcpCase::Tls,
                FakeTcpCase::Http,
                FakeTcpCase::Plain,
                FakeTcpCase::Unknown,
            ] {
                let mut tasks = tokio::task::JoinSet::new();
                let resources = crate::resources::test_support::new_scope(Default::default());
                let (selector, resolver, target, payload) =
                    case.fixture(&mut tasks, &resources).await;
                let split = payload.len().min(5);
                let prefix = payload[..split].to_vec();
                let (server, mut peer) = tokio::io::duplex(8192);
                tasks.spawn(async move {
                    let ingress = IngressCapability::from(selector).bind(resolver);
                    let result = relay_tcp_stream(Box::new(server), target, prefix, ingress).await;
                    assert_eq!(result.is_err(), case == FakeTcpCase::Unknown);
                });
                assert_eq!(
                    peer.read_u8().await.unwrap(),
                    u8::from(case == FakeTcpCase::Unknown)
                );
                let message = peer.read_u8().await.unwrap() as usize;
                peer.read_exact(&mut vec![0; message]).await.unwrap();
                let padding = peer.read_u8().await.unwrap() as usize;
                peer.read_exact(&mut vec![0; padding]).await.unwrap();
                if case != FakeTcpCase::Unknown {
                    peer.write_all(&payload[split..]).await.unwrap();
                    peer.shutdown().await.unwrap();
                }
                let mut reply = Vec::new();
                peer.read_to_end(&mut reply).await.unwrap();
                if case == FakeTcpCase::Unknown {
                    assert!(reply.is_empty());
                } else {
                    case.assert_reply(&reply);
                }
                while let Some(result) = tasks.join_next().await {
                    result.unwrap();
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn sniff_reply_gates_payload_and_is_not_repeated() {
        timeout(Duration::from_secs(5), async {
            let mut tasks = tokio::task::JoinSet::new();
            let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
            let resources = crate::resources::test_support::new_scope(Default::default());
            let (selector, resolver) =
                crate::tcp::ingress::tests::socks_target(hello.clone(), &mut tasks, &resources)
                    .await;
            let target = NetLocation::from_str(crate::tcp::ingress::tests::TARGET, None).unwrap();
            let (server, mut peer) = tokio::io::duplex(8192);
            let prefix = hello[..5].to_vec();
            tasks.spawn(async move {
                let ingress = IngressCapability::from(selector).bind(resolver);
                relay_tcp_stream(Box::new(server), target, prefix, ingress)
                    .await
                    .unwrap();
            });
            assert_eq!(peer.read_u8().await.unwrap(), 0);
            assert_eq!(peer.read_u8().await.unwrap(), 0);
            let padding = peer.read_u8().await.unwrap() as usize;
            peer.read_exact(&mut vec![0; padding]).await.unwrap();
            peer.write_all(&hello[5..]).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut response = Vec::new();
            peer.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"greetinglater");
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn partial_optimistic_status_never_attempts_a_failure_frame() {
        use crate::tcp::ingress::tests::{TARGET, failure_selector};

        let target = NetLocation::from_str(TARGET, None).unwrap();
        let (server, mut peer) = tokio::io::duplex(1);
        let started = tokio::time::Instant::now();
        let error = relay_tcp_stream(
            Box::new(server),
            target,
            Vec::new(),
            IngressCapability::from(failure_selector(true, false))
                .bind(Arc::new(crate::resolver::NativeResolver::new())),
        )
        .await
        .unwrap_err();
        assert_eq!(started.elapsed(), crate::util::STREAM_SETUP_TIMEOUT);
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);

        let mut response = Vec::new();
        peer.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, [0]);
    }

    #[tokio::test]
    async fn optimistic_success_is_not_followed_by_a_failure_status() {
        for failure in [Ok(None), Err(std::io::ErrorKind::ConnectionRefused.into())] {
            let (server, mut peer) = tokio::io::duplex(512);
            let mut server: Box<dyn AsyncStream> = Box::new(server);
            server.write_all(&tcp_response(true, "")).await.unwrap();
            let _ = finish_tcp_setup(&mut server, failure, true).await;
            let mut response = Vec::new();
            peer.read_to_end(&mut response).await.unwrap();
            assert_eq!(&response[..2], &[0, 0]);
            assert_eq!(response.len(), 3 + response[2] as usize);
        }
    }

    #[tokio::test]
    async fn success_follows_dial_and_precedes_target_bytes() {
        let (server, mut peer) = tokio::io::duplex(512);
        let (target, _target_peer) = tokio::io::duplex(512);
        let (ready, dial) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut server: Box<dyn AsyncStream> = Box::new(server);
            let _target = complete_tcp_setup(&mut server, async {
                dial.await.unwrap();
                Ok(Some(TcpClientSetupResult {
                    client_stream: Box::new(target),
                    early_data: Some(b"greeting".to_vec()),
                }))
            })
            .await
            .unwrap();
            server.write_all(b"later").await.unwrap();
        });
        assert!(
            timeout(Duration::from_millis(10), peer.read_u8())
                .await
                .is_err()
        );
        ready.send(()).unwrap();
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        task.await.unwrap();
        assert_eq!(&wire[..2], &[0, 0]);
        assert_eq!(&wire[3 + wire[2] as usize..], b"greetinglater");
    }

    #[tokio::test(start_paused = true)]
    async fn failed_dials_report_failure_without_exposing_internal_errors() {
        for (kind, blocked) in [
            (std::io::ErrorKind::PermissionDenied, true),
            (std::io::ErrorKind::PermissionDenied, false),
            (std::io::ErrorKind::ConnectionRefused, false),
            (std::io::ErrorKind::TimedOut, false),
        ] {
            let (server, mut peer) = tokio::io::duplex(512);
            let mut server: Box<dyn AsyncStream> = Box::new(server);
            let result = complete_tcp_setup(&mut server, async {
                if blocked {
                    Ok(None)
                } else if kind == std::io::ErrorKind::TimedOut {
                    std::future::pending().await
                } else {
                    Err(std::io::Error::new(kind, "private target details"))
                }
            })
            .await;
            if blocked {
                assert!(result.unwrap().is_none());
            } else {
                assert_eq!(result.err().unwrap().kind(), kind);
            }
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.unwrap();
            assert_eq!(wire[0], 1);
            let message_len = wire[1] as usize;
            assert!(message_len > 0);
            assert!(!String::from_utf8_lossy(&wire).contains("private target details"));
            assert_eq!(wire.len(), 3 + message_len + wire[2 + message_len] as usize);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_success_response_has_a_deadline() {
        let (server, _peer) = tokio::io::duplex(1);
        let (target, _target_peer) = tokio::io::duplex(1);
        let mut server: Box<dyn AsyncStream> = Box::new(server);
        let result = complete_tcp_setup(&mut server, async {
            Ok(Some(TcpClientSetupResult {
                client_stream: Box::new(target),
                early_data: None,
            }))
        })
        .await;
        assert_eq!(result.err().unwrap().kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn ipv6_request_preserves_coalesced_payload() {
        let location = NetLocation::new(Address::Ipv6(std::net::Ipv6Addr::LOCALHOST), 443);
        let address = wire_address(&location);
        assert_eq!(address, "[::1]:443");
        let mut request = encode_varint(FRAME_TYPE_TCP_REQUEST).unwrap().to_vec();
        request.extend_from_slice(&encode_varint(address.len() as u64).unwrap());
        request.extend_from_slice(address.as_bytes());
        request.extend_from_slice(&[0]);
        request.extend_from_slice(b"request payload");
        let (parsed, reader) = handle_tcp_header(&mut request.as_slice()).await.unwrap();
        assert_eq!(parsed, location);
        assert_eq!(reader.unparsed_data(), b"request payload");
        let mut packet = vec![0, 0, 0, 1, 0, 0, 0, 1, address.len() as u8];
        packet.extend_from_slice(address.as_bytes());
        packet.extend_from_slice(b"udp");
        assert_eq!(parse_udp_packet(&packet).unwrap().location, location);
    }
}

#[cfg(test)]
mod auth_tests {
    use super::*;

    #[tokio::test]
    async fn refused_udp_association_can_be_retried() {
        timeout(Duration::from_secs(10), async {
            let (server, client) = crate::quic_endpoint::test_endpoints();
            let (peer, connection) = tokio::join!(
                client
                    .connect(server.local_addr().unwrap(), "localhost")
                    .unwrap(),
                async { server.accept().await.unwrap().await },
            );
            let peer = peer.unwrap();
            let connection = connection.unwrap();
            let source = connection.remote_address();
            let (attempts, mut observed) = tokio::sync::mpsc::channel(2);
            let open_udp: OpenUdpAssociation = Arc::new(move |address| {
                attempts.try_send(address).unwrap();
                Err(crate::resources::exhausted())
            });
            let token = CancellationToken::new();
            let session_cancel = token.clone();
            let resources = crate::resources::test_support::new_scope(Default::default());
            let task = tokio::spawn(async move {
                run_udp_local_to_remote_loop(connection, open_udp, session_cancel, &resources).await
            });

            let target = b"127.0.0.1:53";
            let mut packet = vec![0, 0, 0, 1, 0, 0, 0, 1, target.len() as u8];
            packet.extend_from_slice(target);
            packet.extend_from_slice(b"query");
            let packet = bytes::Bytes::from(packet);
            for _ in 0..2 {
                peer.send_datagram(packet.clone()).unwrap();
                assert_eq!(observed.recv().await, Some(source));
            }
            token.cancel();
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn hostname_first_association_routes_each_datagram_and_preserves_reply_sources() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        #[derive(Debug)]
        struct LocalResolver;
        impl Resolver for LocalResolver {
            fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
                let port = location.port();
                Box::pin(
                    async move { Ok(vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))]) },
                )
            }
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let resolver: Arc<dyn Resolver> = Arc::new(LocalResolver);
            let rules = crate::config::test_support::from_yaml(&format!(
                "- mask: blocked.test\n  action: block\n- mask: rewrite.test\n  action: allow\n  override_address: '{}'\n- mask: 0.0.0.0/0\n  action: allow\n",
                second.local_addr().unwrap())).unwrap();
            let selector = Arc::new(crate::tcp::tcp_client_handler_factory::create_test_selector(rules, resolver.clone(), &resources).unwrap());
            let (server, client) = crate::quic_endpoint::test_endpoints();
            let address = server.local_addr().unwrap();
            let token = CancellationToken::new();
            let cancel = token.clone();
            let task = tokio::spawn(async move {
                let connection = server.accept().await.unwrap().await.unwrap();
                let open_udp = routed_association_opener(selector, resolver, &resources);
                run_udp_local_to_remote_loop(connection, open_udp, cancel, &resources).await.unwrap();
            });
            let connection = client.connect(address, "localhost").unwrap().await.unwrap();
            let targets = [
                format!("first.test:{}", first.local_addr().unwrap().port()),
                second.local_addr().unwrap().to_string(),
                "rewrite.test:123".to_owned(),
            ];
            for id in [1u32, 2] {
                for (index, target) in targets.iter().enumerate() {
                    let mut packet = id.to_be_bytes().to_vec();
                    packet.extend_from_slice(&[0, index as u8, 0, 1, target.len() as u8]);
                    packet.extend_from_slice(target.as_bytes());
                    packet.extend_from_slice(b"query");
                    connection.send_datagram(packet.into()).unwrap();
                    let socket = if index == 0 { &first } else { &second };
                    let mut buf = [0; 64];
                    let (count, source) = socket.recv_from(&mut buf).await.unwrap();
                    assert_eq!(&buf[..count], b"query");
                    socket.send_to(b"reply", source).await.unwrap();
                    let reply = connection.read_datagram().await.unwrap();
                    let reply = parse_udp_packet(&reply).unwrap();
                    assert_eq!(reply.session_id, id);
                    assert_eq!(reply.payload, b"reply");
                    assert_eq!(reply.location.to_string(), socket.local_addr().unwrap().to_string());
                }
            }
            let target = format!("blocked.test:{}", first.local_addr().unwrap().port());
            let mut packet = vec![0, 0, 0, 1, 0, 99, 0, 1, target.len() as u8];
            packet.extend_from_slice(target.as_bytes());
            packet.extend_from_slice(b"blocked");
            connection.send_datagram(packet.into()).unwrap();
            let mut buf = [0; 32];
            assert!(tokio::time::timeout(Duration::from_millis(100), first.recv(&mut buf)).await.is_err());
            assert!(tokio::time::timeout(Duration::from_millis(100), second.recv(&mut buf)).await.is_err());
            token.cancel();
            task.await.unwrap();
            connection.close(0u32.into(), b"done");
        }).await.unwrap();
    }

    fn auth_request(uri: &str, method: &str, auth: Option<&[u8]>) -> http::Request<()> {
        let mut request = http::Request::builder().uri(uri).method(method);
        if let Some(auth) = auth {
            request = request.header(
                "hysteria-auth",
                http::HeaderValue::from_bytes(auth).unwrap(),
            );
        }
        request.body(()).unwrap()
    }

    #[test]
    fn auth_requires_the_auth_endpoint_post_and_the_exact_password() {
        let authentication = Authentication::from_config(Some("secret"), false).unwrap();
        let access = InboundAccess::default();
        let validate = |request| {
            auth_password(&request)
                .and_then(|password| authentication.authenticate(password, &access))
        };
        let valid = auth_request("https://hysteria/auth", "POST", Some(b"secret"));
        assert!(validate(valid).unwrap().is_none());
        for (uri, method, auth) in [
            ("https://hysteria/auth", "POST", Some(&b"wrong"[..])),
            ("https://hysteria/auth", "POST", Some(b"secre")),
            ("https://hysteria/auth", "POST", Some(b"secret2")),
            ("https://hysteria/auth", "POST", Some(b"")),
            ("https://hysteria/auth", "POST", Some(b"secr\xc3\xa9t")),
            ("https://hysteria/auth", "POST", None),
            ("https://hysteria/auth", "GET", Some(b"secret")),
            ("https://hysteria/other", "POST", Some(b"secret")),
            ("https://example.com/auth", "POST", Some(b"secret")),
        ] {
            let request = auth_request(uri, method, auth);
            assert!(validate(request).is_err(), "{method} {uri} {auth:?}");
        }
    }

    #[tokio::test]
    async fn rejected_auth_gets_404_and_a_corrected_retry_is_accepted() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        tokio::time::timeout(Duration::from_secs(10), async {
            let (server, client) = crate::quic_endpoint::test_endpoints();
            let address = server.local_addr().unwrap();
            let serving = tokio::spawn(async move {
                let incoming = server.accept().await.unwrap();
                let selector = Arc::new(ClientProxySelector::new(Vec::new()));
                let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
                let open_udp =
                    routed_association_opener(selector.clone(), resolver.clone(), &resources);
                process_connection(
                    IngressCapability::from(selector).bind(resolver),
                    open_udp,
                    Authentication::from_config(Some("secret"), false).unwrap(),
                    incoming.accept().unwrap(),
                    true,
                    &resources,
                )
                .await
            });
            let connection = client.connect(address, "localhost").unwrap().await.unwrap();
            let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(connection))
                .await
                .unwrap();
            let driving = tokio::spawn(async move {
                let _ = futures::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            for (password, status) in [("wrong", 404), ("secret", 233)] {
                let mut stream = sender
                    .send_request(auth_request(
                        "https://hysteria/auth",
                        "POST",
                        Some(password.as_bytes()),
                    ))
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
                let response = stream.recv_response().await.unwrap();
                assert_eq!(response.status().as_u16(), status, "{password}");
                if status == 233 {
                    assert_eq!(response.headers()["hysteria-udp"], "true");
                }
            }
            assert!(!serving.is_finished());
            driving.abort();
        })
        .await
        .unwrap();
    }
}
