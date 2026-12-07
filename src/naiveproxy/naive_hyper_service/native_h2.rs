//! HTTP/2 request framing and stream lifecycle for NaiveProxy.

use std::future::poll_fn;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h2::{Reason, RecvStream, SendStream, server::SendResponse};
use http::{Method, Request, Response, StatusCode, header::CONTENT_LENGTH};
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::body::Body;
use log::debug;
use rand::RngExt;
use tokio::task::JoinSet;

use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::http2::stream::H2MultiStream;
use crate::inbound_access::AccessSession;
use crate::resources::BudgetPermit;
use crate::tcp::ingress::PreparedTcp;
use crate::uot::{UOT_V1_MAGIC_ADDRESS, UOT_V2_MAGIC_ADDRESS};

use super::super::naive_padding_stream::{
    PaddingType, generate_padding_header, parse_padding_type_request,
};
use super::{NaiveFlowRoute, NaiveServiceConfig, fallback_service, run_naive_tunnel};

const DEFAULT_CONCURRENT_STREAMS: usize = 1024;
const FALLBACK_WRITE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) async fn serve(
    stream: impl AsyncStream + 'static,
    config: Arc<NaiveServiceConfig>,
) -> io::Result<()> {
    // Keep the settings used by the Hyper HTTP/2 adapter.
    const WINDOW_SIZE: u32 = 256 * 1024;
    let stream_limit = config
        .resources
        .limits()
        .max_streams_per_connection
        .unwrap_or(DEFAULT_CONCURRENT_STREAMS)
        .min(u32::MAX as usize);
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(WINDOW_SIZE)
        .initial_connection_window_size(WINDOW_SIZE)
        .max_frame_size(16 * 1024)
        .max_header_list_size(16 * 1024)
        .max_send_buffer_size(400 * 1024)
        .max_concurrent_streams(stream_limit as u32)
        .max_local_error_reset_streams(Some(1024));
    let mut connection = crate::util::timeout_stream_setup(async {
        builder
            .handshake::<_, Bytes>(stream)
            .await
            .map_err(io::Error::other)
    })
    .await?;
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = streams.join_next(), if !streams.is_empty() => {}
            _accepted = connection.accept() => {
                let Some(accepted) = _accepted else { return Ok(()) };
                let (request, mut respond) = accepted.map_err(io::Error::other)?;
                // A reset can close the transport stream before its task exits.
                if streams.len() >= stream_limit {
                    respond.send_reset(Reason::REFUSED_STREAM);
                    continue;
                }
                let config = config.clone();
                streams.spawn(async move {
                    if let Err(error) = serve_request(request, respond, config).await {
                        debug!("NaiveProxy HTTP/2 stream ended: {error}");
                    }
                });
            }
        }
    }
}

struct ConnectRequest {
    username: String,
    access: Option<AccessSession>,
    destination: NetLocation,
    padding: PaddingType,
    tcp: Option<PreparedTcp>,
    permits: (BudgetPermit, BudgetPermit),
}

impl ConnectRequest {
    fn prepare(
        request: &Request<RecvStream>,
        config: &NaiveServiceConfig,
    ) -> Result<Self, StatusCode> {
        let headers = request.headers();
        if config.padding_enabled && !headers.contains_key("padding") {
            debug!("NaiveProxy: missing padding header, returning 400");
            return Err(StatusCode::BAD_REQUEST);
        }
        let auth = headers.get("proxy-authorization").ok_or_else(|| {
            debug!("NaiveProxy: missing auth header, returning 400");
            StatusCode::BAD_REQUEST
        })?;
        let (username, access) = auth
            .to_str()
            .ok()
            .and_then(|value| {
                config
                    .users
                    .authenticate(value, config.resources.inbound_access())
            })
            .ok_or_else(|| {
                debug!("NaiveProxy: invalid credentials, returning 400");
                StatusCode::BAD_REQUEST
            })?;
        let destination = request
            .uri()
            .authority()
            .and_then(|authority| NetLocation::from_authority(authority.as_str(), None).ok())
            .ok_or_else(|| {
                log::warn!("NaiveProxy: invalid CONNECT destination");
                StatusCode::BAD_REQUEST
            })?;
        debug!("[{username}] NaiveProxy CONNECT to {destination}");

        let padding = if config.padding_enabled {
            headers
                .get("padding-type-request")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| {
                    parse_padding_type_request(value)
                        .into_iter()
                        .find(|&kind| kind == PaddingType::Variant1)
                })
                .unwrap_or(PaddingType::Variant1)
        } else {
            PaddingType::None
        };
        let permits = config
            .slots
            .acquire(1)
            .and_then(|local| config.resources.try_stream().map(|global| (local, global)))
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let tcp = match destination.address().hostname() {
            Some(UOT_V1_MAGIC_ADDRESS | UOT_V2_MAGIC_ADDRESS) => None,
            _ => Some(
                PreparedTcp::new(&config.proxy_selector, destination.clone(), Vec::new())
                    .map_err(|_| StatusCode::BAD_GATEWAY)?
                    .with_source(config.peer),
            ),
        };
        Ok(Self {
            username,
            access,
            destination,
            padding,
            tcp,
            permits,
        })
    }
}

async fn serve_request(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    config: Arc<NaiveServiceConfig>,
) -> io::Result<()> {
    if request.method() != Method::CONNECT {
        return serve_readonly(request, respond, config).await;
    }
    // h2 has already parsed every Content-Length and checked for conflicts.
    if request
        .headers()
        .get(CONTENT_LENGTH)
        .is_some_and(|length| length.as_bytes().iter().any(|&byte| byte != b'0'))
    {
        respond.send_reset(Reason::INTERNAL_ERROR);
        return Ok(());
    }

    let mut prepared = match ConnectRequest::prepare(&request, &config) {
        Ok(prepared) => prepared,
        Err(status) => {
            let response = Response::builder().status(status).body(()).unwrap();
            respond
                .send_response(response, true)
                .map_err(io::Error::other)?;
            return Ok(());
        }
    };
    // CONNECT is authenticated per HTTP/2 stream. The carrier may also carry
    // streams owned by other subjects or stateless HTTP fallback requests.
    let access = prepared.access.take();
    // Keep the tunnel state out of the request and access-control futures.
    let tunnel = Box::pin(serve_connect(
        request.into_body(),
        respond,
        prepared,
        config,
    ));
    match access {
        Some(access) => access.run(tunnel).await,
        None => tunnel.await,
    }
}

async fn serve_connect(
    recv: RecvStream,
    mut respond: SendResponse<Bytes>,
    prepared: ConnectRequest,
    config: Arc<NaiveServiceConfig>,
) -> io::Result<()> {
    let response = connect_response(prepared.padding);
    let send = respond
        .send_response(response, false)
        .map_err(io::Error::other)?;
    drop(respond);
    relay(recv, send, prepared, config).await
}

fn connect_response(padding: PaddingType) -> Response<()> {
    let mut response = Response::builder().status(StatusCode::OK);
    if padding != PaddingType::None {
        let length = rand::rng().random_range(30..=62);
        response = response
            .header("padding", generate_padding_header(length))
            .header("padding-type-reply", (padding as u8).to_string());
    }
    response.body(()).unwrap()
}

async fn relay(
    recv: RecvStream,
    send: SendStream<Bytes>,
    request: ConnectRequest,
    config: Arc<NaiveServiceConfig>,
) -> io::Result<()> {
    let stream = H2MultiStream::new(send, recv).with_peer_addr(config.peer);
    let reset = stream.reset();
    let finish = stream.finish_handle();
    let route = NaiveFlowRoute {
        resolver: config.resolver.clone(),
        proxy_selector: config.proxy_selector.clone(),
        udp_enabled: config.udp_enabled,
        resources: config.resources.clone(),
    };
    drop(config);
    let ConnectRequest {
        username,
        access: _,
        destination,
        padding,
        tcp,
        permits,
    } = request;
    blazecore_application::ingress::run_admitted(permits, reset, async move {
        let result = run_naive_tunnel(stream, destination, tcp, route, &username, padding).await;
        let finished = finish().map_err(io::Error::other);
        result.and(finished)
    })
    .await
    .unwrap_or(Ok(()))
}

async fn serve_readonly(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    config: Arc<NaiveServiceConfig>,
) -> io::Result<()> {
    let response = tokio::select! {
        biased;
        _ = poll_fn(|cx| respond.poll_reset(cx)) => return Ok(()),
        _response = fallback_service(request, config.fallback_path.clone(), &config.resources) => {
            _response.unwrap_or_else(|never| match never {})
        }
    };
    drop(config);
    let (parts, body) = response.into_parts();
    let end_stream = body.is_end_stream();
    let send = respond
        .send_response(Response::from_parts(parts, ()), end_stream)
        .map_err(io::Error::other)?;
    drop(respond);
    if end_stream {
        return Ok(());
    }
    send_body(send, body).await
}

async fn send_body(
    mut send: SendStream<Bytes>,
    mut body: BoxBody<Bytes, io::Error>,
) -> io::Result<()> {
    loop {
        let frame = tokio::select! {
            biased;
            _ = poll_fn(|cx| send.poll_reset(cx)) => return Ok(()),
            _frame = body.frame() => _frame,
        };
        let Some(frame) = frame else {
            return send.send_data(Bytes::new(), true).map_err(io::Error::other);
        };
        let frame = frame.inspect_err(|_| send.send_reset(Reason::INTERNAL_ERROR))?;
        if let Ok(bytes) = frame.into_data() {
            send_chunk(&mut send, bytes).await?;
        }
    }
}

async fn send_chunk(send: &mut SendStream<Bytes>, mut bytes: Bytes) -> io::Result<()> {
    while !bytes.is_empty() {
        send.reserve_capacity(bytes.len());
        let available = match send.capacity() {
            0 => wait_for_write_capacity(send).await?,
            available => available,
        };
        send.send_data(bytes.split_to(available.min(bytes.len())), false)
            .map_err(io::Error::other)?;
    }
    Ok(())
}

async fn wait_for_write_capacity(send: &mut SendStream<Bytes>) -> io::Result<usize> {
    // Start a fresh deadline on each wait after sending data.
    tokio::time::timeout(
        FALLBACK_WRITE_IDLE_TIMEOUT,
        poll_fn(|cx| send.poll_capacity(cx)),
    )
    .await
    .map_err(|error| {
        send.send_reset(Reason::CANCEL);
        io::Error::new(io::ErrorKind::TimedOut, error)
    })?
    .ok_or(io::ErrorKind::BrokenPipe)?
    .map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::super::fallback_file::FileBody;
    use super::*;
    use crate::client_proxy_selector::ClientProxySelector;
    use crate::config::GlobalLimits;
    use crate::resources::{Budget, test_support::new_scope};
    use tokio::sync::oneshot;
    use tokio_util::task::AbortOnDropHandle;

    fn test_config(max_streams_per_connection: Option<usize>) -> Arc<NaiveServiceConfig> {
        Arc::new(NaiveServiceConfig {
            peer: None,
            users: super::super::fixture_users(),
            fallback_path: None,
            resolver: Arc::new(crate::resolver::NativeResolver::new()),
            proxy_selector: Arc::new(ClientProxySelector::new(Vec::new())),
            udp_enabled: false,
            padding_enabled: false,
            slots: Arc::new(Budget::new(max_streams_per_connection)),
            resources: new_scope(GlobalLimits {
                max_streams_per_connection,
                ..Default::default()
            }),
        })
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_without_client_preface_times_out() {
        let (_client, server) = tokio::io::duplex(8192);
        let start = tokio::time::Instant::now();
        let error = serve(server, test_config(None)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= crate::util::STREAM_SETUP_TIMEOUT);
    }

    #[tokio::test]
    async fn advertises_default_and_configured_concurrent_stream_limits() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for (limit, expected) in [(None, 1024), (Some(2), 2), (Some(2048), 2048)] {
                let (client, server) = tokio::io::duplex(8192);
                let _server =
                    AbortOnDropHandle::new(tokio::spawn(serve(server, test_config(limit))));
                let (requests, driver) = h2::client::handshake(client).await.unwrap();
                let _client = AbortOnDropHandle::new(tokio::spawn(driver));
                let mut requests = requests.ready().await.unwrap();
                let (response, _) = requests
                    .send_request(
                        Request::options("https://localhost/").body(()).unwrap(),
                        true,
                    )
                    .unwrap();
                assert_eq!(response.await.unwrap().status(), StatusCode::OK);
                assert_eq!(requests.current_max_send_streams(), expected);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn truncated_fallback_body_resets_h2_with_internal_error() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let resources = crate::resources::test_support::new_scope(Default::default());
            // Make the file's captured size larger than its contents without racing a truncate.
            let file = tempfile::tempfile().unwrap();
            let length = 4;
            let body = FileBody::from_file(file, length, resources.try_stream().unwrap()).boxed();
            let (client, server) = tokio::io::duplex(8192);
            let (send_tx, send_rx) = oneshot::channel();
            let _server = AbortOnDropHandle::new(tokio::spawn(async move {
                let mut connection = h2::server::handshake(server).await.unwrap();
                let (_, mut respond) = connection.accept().await.unwrap().unwrap();
                let headers = Response::builder()
                    .header(CONTENT_LENGTH, length)
                    .body(())
                    .unwrap();
                let send = respond.send_response(headers, false).unwrap();
                assert!(send_tx.send(send).is_ok());
                let _ = connection.accept().await;
            }));
            let (requests, driver) = h2::client::handshake(client).await.unwrap();
            let _client = AbortOnDropHandle::new(tokio::spawn(driver));
            let request = Request::builder()
                .uri("https://localhost/file.txt")
                .body(())
                .unwrap();
            let (response, _upload) = requests
                .ready()
                .await
                .unwrap()
                .send_request(request, true)
                .unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let error = send_body(send_rx.await.unwrap(), body).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            let frame = response
                .into_body()
                .data()
                .await
                .expect("expected RST_STREAM");
            assert_eq!(frame.unwrap_err().reason(), Some(Reason::INTERNAL_ERROR));
        })
        .await
        .expect("Naive H2 fallback reset did not reach the client");
    }
}
