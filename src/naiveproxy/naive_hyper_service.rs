//! NaiveProxy server transports and shared flow handling.

mod fallback_file;
mod native_h2;

use crate::resources::ResourceScope;
use std::convert::Infallible;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper_util::rt::TokioIo;
use log::debug;

use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional_with_sizes;
use crate::crypto::CryptoTlsStream;
use crate::resolver::Resolver;
use crate::routing::{ServerStream, run_udp_routing};
use crate::socks_handler::read_location_direct;
use crate::tcp::ingress::{IngressCapability, implicit};
use crate::tcp::tcp_handler::TcpServerSetupResult;
use crate::tcp::tcp_server::run_udp_copy;
use crate::tls_server_handler::NaiveConfig;
use crate::uot::{UOT_V1_MAGIC_ADDRESS, UOT_V2_MAGIC_ADDRESS, UotV1ServerStream, UotV2Stream};

use tokio::io::AsyncReadExt;

use super::naive_padding_stream::{NaivePaddingStream, PaddingDirection, PaddingType};
use super::user_lookup::NaiveUsers;

#[cfg(test)]
fn fixture_users() -> NaiveUsers {
    NaiveUsers::Static(Arc::new(super::UserLookup::new(vec![(
        "test".into(),
        "user".into(),
        "pass".into(),
    )])))
}

#[cfg(test)]
mod h2_test_peer {
    use super::*;
    use tokio_util::task::AbortOnDropHandle;

    pub(super) struct Peer {
        requests: h2::client::SendRequest<Bytes>,
        _client: AbortOnDropHandle<Result<(), h2::Error>>,
        _server: AbortOnDropHandle<io::Result<()>>,
    }

    impl Peer {
        pub(super) async fn new(
            config: Arc<NaiveServiceConfig>,
            builder: &h2::client::Builder,
        ) -> Self {
            let (client, server) = tokio::io::duplex(8192);
            let server = AbortOnDropHandle::new(tokio::spawn(native_h2::serve(server, config)));
            let (requests, client) = builder.handshake(client).await.unwrap();
            Self {
                requests,
                _client: AbortOnDropHandle::new(tokio::spawn(client)),
                _server: server,
            }
        }

        pub(super) async fn request(
            &mut self,
            request: Request<()>,
            end_stream: bool,
        ) -> (Response<h2::RecvStream>, h2::SendStream<Bytes>) {
            std::future::poll_fn(|cx| self.requests.poll_ready(cx))
                .await
                .unwrap();
            let (response, send) = self.requests.send_request(request, end_stream).unwrap();
            (response.await.unwrap(), send)
        }
    }
}

#[cfg(test)]
mod fallback_tests {
    use super::*;
    use hyper::body::Body;

    async fn hold_blocking_worker() -> std::sync::mpsc::Sender<()> {
        let (started, running) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            let _ = wait.recv();
        });
        running.await.unwrap();
        release
    }

    async fn assert_stream_released(resources: &ResourceScope) {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while resources.snapshot().streams.active != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn fallback_cancellation_keeps_permit_until_file_io_completes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("page.txt"), b"page").unwrap();
            let root = Some(dir.path().to_path_buf());
            let resources =
                crate::resources::test_support::new_scope(crate::config::GlobalLimits {
                    max_streams: Some(1),
                    ..Default::default()
                });

            let release = hold_blocking_worker().await;
            let mut opening = Box::pin(serve_fallback("/page.txt", &root, false, &resources));
            assert!(futures::poll!(&mut opening).is_pending());
            drop(opening);
            assert!(resources.try_stream().is_none());
            drop(release);
            assert_stream_released(&resources).await;

            let mut response = serve_fallback("/page.txt", &root, false, &resources)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert!(resources.try_stream().is_none());
            let release = hold_blocking_worker().await;
            assert!(futures::poll!(response.body_mut().frame()).is_pending());
            drop(response);
            assert!(resources.try_stream().is_none());
            drop(release);
            assert_stream_released(&resources).await;
        });
    }

    #[tokio::test]
    async fn large_get_is_chunked_and_head_has_no_body() {
        let dir = tempfile::tempdir().unwrap();
        let file = std::fs::File::create(dir.path().join("large.bin")).unwrap();
        file.set_len(64 * 1024 * 1024).unwrap();
        let root = Some(dir.path().to_path_buf());
        let resources =
            crate::resources::test_support::new_scope(crate::config::GlobalLimits::default());
        let head = serve_fallback("/large.bin", &root, true, &resources)
            .await
            .unwrap();
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers()["content-length"], "67108864");
        assert!(
            head.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
        let mut get = serve_fallback("/large.bin", &root, false, &resources)
            .await
            .unwrap();
        let chunk = get
            .body_mut()
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(chunk.len(), 16 * 1024);
        assert_eq!(
            get.body().size_hint().exact(),
            Some(64 * 1024 * 1024 - 16 * 1024)
        );
    }

    #[tokio::test]
    async fn fallback_serves_regular_index_and_rejects_nonregular_index() {
        let dir = tempfile::tempdir().unwrap();
        let root = Some(dir.path().to_path_buf());
        let resources = crate::resources::test_support::new_scope(Default::default());
        let index = dir.path().join("index.html");
        std::fs::write(&index, b"index").unwrap();

        let response = serve_fallback("/", &root, false, &resources).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-length"], "5");
        assert_eq!(response.headers()["content-type"], "text/html");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"index")
        );

        std::fs::remove_file(&index).unwrap();
        std::fs::create_dir(&index).unwrap();
        let response = serve_fallback("/", &root, true, &resources).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fallback_serves_internal_symlink_from_the_open_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("article.txt"), b"article").unwrap();
        std::os::unix::fs::symlink(dir.path().join("article.txt"), dir.path().join("page.txt"))
            .unwrap();
        let root = Some(dir.path().to_path_buf());
        let resources = crate::resources::test_support::new_scope(Default::default());
        let response = serve_fallback("/page.txt", &root, false, &resources)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-length"], "7");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"article")
        );
    }

    #[tokio::test]
    async fn h2_fallback_head_and_get_preserve_body_contract_with_small_window() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let dir = tempfile::tempdir().unwrap();
            let content = b"file data across several H2 windows";
            std::fs::write(dir.path().join("file.txt"), content).unwrap();
            let config = Arc::new(NaiveServiceConfig {
                peer: None,
                users: fixture_users(),
                fallback_path: Some(dir.path().to_path_buf()),
                resolver: Arc::new(crate::resolver::NativeResolver::new()),
                proxy_selector: Arc::new(ClientProxySelector::new(Vec::new())),
                udp_enabled: false,
                padding_enabled: false,
                slots: Arc::new(crate::resources::Budget::new(None)),
                resources: crate::resources::test_support::new_scope(Default::default()),
            });
            let mut builder = h2::client::Builder::new();
            builder.initial_window_size(4);
            let mut peer = h2_test_peer::Peer::new(config, &builder).await;
            for method in [Method::HEAD, Method::GET] {
                let request = Request::builder()
                    .method(method.clone())
                    .uri("https://localhost/file.txt")
                    .version(http::Version::HTTP_2)
                    .body(())
                    .unwrap();
                let (response, _) = peer.request(request, true).await;
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    response.headers()["content-length"],
                    content.len().to_string()
                );
                let mut body = response.into_body();
                if method == Method::HEAD {
                    assert!(body.data().await.is_none());
                    continue;
                }
                let mut bytes = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    assert!(chunk.len() <= 4);
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                    bytes.extend_from_slice(&chunk);
                }
                assert_eq!(bytes, content);
            }
        })
        .await
        .expect("Naive H2 fallback stalled under stream flow control");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fallback_rejects_symlink_escape() {
        let dir = tempfile::tempdir_in(std::env::var_os("HOME").unwrap()).unwrap();
        let root = dir.path().join("public");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(dir.path().join("secret"), b"private").unwrap();
        std::os::unix::fs::symlink(dir.path().join("secret"), root.join("escape")).unwrap();
        let resources =
            crate::resources::test_support::new_scope(crate::config::GlobalLimits::default());
        let response = serve_fallback("/escape", &Some(root), false, &resources)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}

struct NaiveServiceConfig {
    resources: Arc<ResourceScope>,
    peer: Option<std::net::SocketAddr>,
    users: NaiveUsers,
    fallback_path: Option<PathBuf>,
    resolver: Arc<dyn Resolver>,
    proxy_selector: Arc<ClientProxySelector>,
    udp_enabled: bool,
    padding_enabled: bool,
    slots: Arc<crate::resources::Budget>,
}

fn empty_body() -> BoxBody<Bytes, io::Error> {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

/// Select the NaiveProxy transport after TLS or REALITY termination.
pub(super) async fn run_naive_service<IO: AsyncStream + 'static>(
    tls_stream: CryptoTlsStream<IO>,
    naive_cfg: &NaiveConfig,
    effective_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    use_h2: bool,
    resources: &Arc<ResourceScope>,
) -> io::Result<TcpServerSetupResult> {
    let resources = resources.clone();
    if use_h2 {
        let service_config = Arc::new(NaiveServiceConfig {
            peer: tls_stream.peer_addr(),
            users: naive_cfg.users.clone(),
            fallback_path: naive_cfg.fallback_path.clone(),
            resolver,
            proxy_selector: effective_selector,
            udp_enabled: naive_cfg.udp_enabled,
            padding_enabled: naive_cfg.padding_enabled,
            slots: Arc::new(crate::resources::Budget::new(
                resources.limits().max_streams_per_connection,
            )),
            resources,
        });
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(error) = native_h2::serve(tls_stream, service_config).await {
                debug!("Naive HTTP/2 connection error: {error}");
            }
        })))
    } else {
        let fallback_path = naive_cfg.fallback_path.clone();
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            let service = hyper::service::service_fn(move |req| {
                let path = fallback_path.clone();
                let resources = resources.clone();
                async move { fallback_service(req, path, &resources).await }
            });
            let result = hyper::server::conn::http1::Builder::new()
                .auto_date_header(false)
                .serve_connection(TokioIo::new(tls_stream), service)
                .await;

            if let Err(error) = result {
                debug!("Naive HTTP/1.1 fallback error: {error}");
            }
        })))
    }
}

/// Read-only HTTP fallback shared by both transports.
async fn fallback_service<B>(
    req: Request<B>,
    fallback_path: Option<PathBuf>,
    resources: &Arc<ResourceScope>,
) -> Result<Response<BoxBody<Bytes, io::Error>>, Infallible> {
    match *req.method() {
        Method::GET | Method::HEAD => {
            let path = req.uri().path();
            let is_head = req.method() == Method::HEAD;
            debug!(
                "NaiveProxy {:?}: serving fallback for {path}",
                req.version()
            );
            serve_fallback(path, &fallback_path, is_head, resources).await
        }
        Method::OPTIONS => Ok(Response::builder()
            .status(StatusCode::OK)
            .header("allow", "GET, HEAD, OPTIONS")
            .body(empty_body())
            .unwrap()),
        _ => Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(empty_body())
            .unwrap()),
    }
}

/// Serve static files or return 401 Unauthorized
async fn serve_fallback(
    uri_path: &str,
    fallback_path: &Option<PathBuf>,
    is_head: bool,
    resources: &Arc<ResourceScope>,
) -> Result<Response<BoxBody<Bytes, io::Error>>, Infallible> {
    let Some(base_path) = fallback_path else {
        // Return 401 instead of 407 to avoid revealing proxy
        return Ok(Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(empty_body())
            .unwrap());
    };
    let Some(permit) = resources.try_stream() else {
        return Ok(Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(empty_body())
            .unwrap());
    };

    let request_path = uri_path.trim_start_matches('/').to_owned();
    let root = base_path.clone();
    let open = fallback_file::open(root, request_path, permit).await;
    match open {
        Ok((file_body, file_path, length)) => {
            let mime = mime_guess::from_path(&file_path)
                .first_or_octet_stream()
                .to_string();

            let body = if is_head {
                empty_body()
            } else {
                file_body.boxed()
            };

            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", mime)
                .header("content-length", length)
                .body(body)
                .unwrap())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(empty_body())
            .unwrap()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(empty_body())
            .unwrap()),
        Err(_) => Ok(Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(empty_body())
            .unwrap()),
    }
}

#[cfg(test)]
mod sniff_tests {
    use super::*;
    use crate::http2::stream::H2MultiStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::task::JoinSet;

    async fn connect(
        config: Arc<NaiveServiceConfig>,
        destination: &str,
        padded: bool,
    ) -> (
        h2_test_peer::Peer,
        Response<h2::RecvStream>,
        h2::SendStream<Bytes>,
    ) {
        let mut peer = h2_test_peer::Peer::new(config, &h2::client::Builder::new()).await;
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(destination)
            .version(http::Version::HTTP_2)
            .header("proxy-authorization", "Basic dXNlcjpwYXNz");
        if padded {
            request = request
                .header("padding", "test")
                .header("padding-type-request", "1");
        }
        let (response, send) = peer.request(request.body(()).unwrap(), false).await;
        (peer, response, send)
    }

    #[tokio::test]
    async fn fake_dns_udp_modes() {
        use crate::routing::ingress::tests::{PacketMode, UdpCase, UdpFixture};
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            for fixed in [false, true] {
                for case in UdpCase::ALL {
                    let mut tasks = JoinSet::new();
                    let resources = crate::resources::test_support::new_scope(Default::default());
                    let fixture = UdpFixture::new(case, &mut tasks, &resources).await;
                    let mode = if fixed {
                        PacketMode::Fixed
                    } else {
                        PacketMode::Uot
                    };
                    let config = Arc::new(NaiveServiceConfig {
                        peer: None,
                        users: fixture_users(),
                        fallback_path: None,
                        resolver: fixture.resolver.clone(),
                        proxy_selector: fixture.selector.clone(),
                        udp_enabled: true,
                        padding_enabled: true,
                        slots: Arc::new(crate::resources::Budget::new(None)),
                        resources,
                    });
                    let (_carrier, response, send) =
                        connect(config, &format!("{UOT_V2_MAGIC_ADDRESS}:0"), true).await;
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(response.headers()["padding-type-reply"], "1");
                    let stream = H2MultiStream::new(send, response.into_body());
                    let mut peer = NaivePaddingStream::new(
                        stream,
                        PaddingDirection::Client,
                        PaddingType::Variant1,
                    );
                    peer.write_all(&fixture.uot_header(fixed)).await.unwrap();
                    peer.write_all(&fixture.request(mode)).await.unwrap();
                    peer.flush().await.unwrap();
                    fixture.read_reply(&mut peer, mode).await;
                    while let Some(result) = tasks.join_next().await {
                        result.unwrap();
                    }
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fake_dns_adapter_contract() {
        use crate::tcp::ingress::tests::FakeTcpCase;
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            for padded in [false, true] {
                for case in [
                    FakeTcpCase::Dns,
                    FakeTcpCase::Tls,
                    FakeTcpCase::Http,
                    FakeTcpCase::Plain,
                    FakeTcpCase::Unknown,
                ] {
                    let mut upstreams = JoinSet::new();
                    let resources = crate::resources::test_support::new_scope(Default::default());
                    let (selector, resolver, target, payload) =
                        case.fixture(&mut upstreams, &resources).await;
                    let config = Arc::new(NaiveServiceConfig {
                        peer: None,
                        users: fixture_users(),
                        fallback_path: None,
                        resolver,
                        proxy_selector: selector,
                        udp_enabled: true,
                        padding_enabled: padded,
                        slots: Arc::new(crate::resources::Budget::new(None)),
                        resources,
                    });
                    let (_carrier, response, send) =
                        connect(config, &target.to_string(), padded).await;
                    if case == FakeTcpCase::Unknown {
                        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
                        continue;
                    }
                    assert_eq!(response.status(), StatusCode::OK);
                    let stream = H2MultiStream::new(send, response.into_body());
                    let mut peer = NaivePaddingStream::new(
                        stream,
                        PaddingDirection::Client,
                        if padded {
                            PaddingType::Variant1
                        } else {
                            PaddingType::None
                        },
                    );
                    peer.write_all(&payload).await.unwrap();
                    peer.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    peer.read_to_end(&mut reply).await.unwrap();
                    case.assert_reply(&reply);
                    while let Some(result) = upstreams.join_next().await {
                        result.unwrap();
                    }
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn connect_validates_fake_destination_before_success() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
            let context = Arc::new(
                crate::dns::DnsContext::new(Default::default(), resolver.clone()).unwrap(),
            );
            let known = context.allocate("known.example", false).unwrap();
            let selector = Arc::new(
                ClientProxySelector::new(vec![])
                    .with_fake_dns_context(Some(context))
                    .unwrap(),
            );
            for (destination, status) in [
                ("198.18.0.1:443".to_string(), StatusCode::BAD_GATEWAY),
                (format!("{known}:443"), StatusCode::OK),
                ("198.18.0.1:53".into(), StatusCode::OK),
            ] {
                let config = Arc::new(NaiveServiceConfig {
                    peer: None,
                    users: fixture_users(),
                    fallback_path: None,
                    resolver: resolver.clone(),
                    proxy_selector: selector.clone(),
                    udp_enabled: false,
                    padding_enabled: false,
                    slots: Arc::new(crate::resources::Budget::new(None)),
                    resources: crate::resources::test_support::new_scope(Default::default()),
                });
                let (_carrier, response, _) = connect(config, &destination, false).await;
                assert_eq!(response.status(), status, "{destination}");
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn padding_is_removed_before_sniff_and_early_data_is_preserved() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut tasks = tokio::task::JoinSet::new();
            let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
            let resources = crate::resources::test_support::new_scope(Default::default());
            let (selector, resolver) =
                crate::tcp::ingress::tests::socks_target(hello.clone(), &mut tasks, &resources)
                    .await;
            let target = NetLocation::from_str(crate::tcp::ingress::tests::TARGET, None).unwrap();
            let prepared =
                crate::tcp::ingress::PreparedTcp::new(&selector, target.clone(), Vec::new())
                    .unwrap();
            let (server, peer) = tokio::io::duplex(8192);
            let server =
                NaivePaddingStream::new(server, PaddingDirection::Server, PaddingType::Variant1);
            let mut peer =
                NaivePaddingStream::new(peer, PaddingDirection::Client, PaddingType::Variant1);
            tasks.spawn(async move {
                handle_naive_stream(
                    server,
                    target,
                    Some(prepared),
                    NaiveFlowRoute {
                        resolver,
                        proxy_selector: selector,
                        udp_enabled: false,
                        resources,
                    },
                    "test",
                )
                .await
                .unwrap();
            });
            peer.write_all(&hello).await.unwrap();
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
}

/// Handle a single NaiveProxy stream after setup
///
/// This handles both TCP and UDP-over-TCP (UoT) connections.
struct NaiveFlowRoute {
    resolver: Arc<dyn Resolver>,
    proxy_selector: Arc<ClientProxySelector>,
    udp_enabled: bool,
    resources: Arc<ResourceScope>,
}
async fn run_naive_tunnel<S: AsyncStream + 'static>(
    stream: S,
    destination: NetLocation,
    prepared: Option<crate::tcp::ingress::PreparedTcp>,
    route: NaiveFlowRoute,
    username: &str,
    padding: PaddingType,
) -> io::Result<()> {
    if padding == PaddingType::None {
        handle_naive_stream(stream, destination, prepared, route, username).await
    } else {
        let stream = NaivePaddingStream::new(stream, PaddingDirection::Server, padding);
        handle_naive_stream(stream, destination, prepared, route, username).await
    }
}

async fn handle_naive_stream<S: AsyncStream + 'static>(
    stream: S,
    remote_location: NetLocation,
    prepared: Option<crate::tcp::ingress::PreparedTcp>,
    route: NaiveFlowRoute,
    user_name: &str,
) -> io::Result<()> {
    if let Address::Hostname(host) = remote_location.address() {
        match host.as_str() {
            UOT_V1_MAGIC_ADDRESS => return handle_naive_uot(stream, false, route, user_name).await,
            UOT_V2_MAGIC_ADDRESS => return handle_naive_uot(stream, true, route, user_name).await,
            _ => {}
        }
    }
    forward_naive_tcp(stream, remote_location, prepared, route, user_name).await
}

async fn forward_naive_tcp<S: AsyncStream + 'static>(
    mut stream: S,
    remote_location: NetLocation,
    prepared: Option<crate::tcp::ingress::PreparedTcp>,
    route: NaiveFlowRoute,
    user_name: &str,
) -> io::Result<()> {
    let NaiveFlowRoute {
        resolver,
        proxy_selector,
        ..
    } = route;

    debug!(
        "NaiveProxy stream (user: {}): TCP -> {}",
        user_name, remote_location
    );

    let prepared = prepared.expect("TCP destination must be prepared before upgrade");
    let service = IngressCapability::from(proxy_selector).bind(resolver);
    let connected = implicit::setup(&mut stream, service, |_| Ok(prepared), |_| {}).await?;
    let Some(routed) = connected else {
        debug!("NaiveProxy: connection blocked by rules");
        return Ok(());
    };
    let mut client_stream = routed
        .setup
        .expect("acquired routes have a stream")
        .client_stream;
    // Use larger buffers for better throughput (default 8KB is too small)
    const COPY_BUF_SIZE: usize = 32 * 1024;
    let result = copy_bidirectional_with_sizes(
        &mut stream,
        &mut client_stream,
        false,
        false,
        COPY_BUF_SIZE,
        COPY_BUF_SIZE,
    )
    .await;

    crate::util::shutdown_stream_pair(&mut stream, &mut client_stream).await;

    match result {
        Ok(()) => {
            debug!("NaiveProxy stream (user: {}): done", user_name);
            Ok(())
        }
        Err(e) => {
            debug!("NaiveProxy stream (user: {}): error: {}", user_name, e);
            Err(e)
        }
    }
}

async fn handle_naive_uot<S: AsyncStream + 'static>(
    stream: S,
    version_two: bool,
    route: NaiveFlowRoute,
    user_name: &str,
) -> io::Result<()> {
    if !route.udp_enabled {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP-over-TCP not enabled",
        ));
    }
    if version_two {
        return handle_naive_uot_v2(stream, route, user_name).await;
    }
    debug!("NaiveProxy stream (user: {}): UoT V1 mode", user_name);
    route_naive_datagrams(stream, route).await
}

async fn route_naive_datagrams<S: AsyncStream + 'static>(
    stream: S,
    route: NaiveFlowRoute,
) -> io::Result<()> {
    run_udp_routing(
        ServerStream::Targeted(Box::new(UotV1ServerStream::new_uot(stream))),
        route.proxy_selector,
        route.resolver,
        false,
        &route.resources,
    )
    .await
}

async fn handle_naive_uot_v2<S: AsyncStream + 'static>(
    mut stream: S,
    route: NaiveFlowRoute,
    user_name: &str,
) -> io::Result<()> {
    let (is_connect, destination) = crate::util::timeout_stream_setup(async {
        let is_connect = stream.read_u8().await?;
        let destination = read_location_direct(&mut stream).await?;
        Ok((is_connect, destination))
    })
    .await?;
    debug!(
        "NaiveProxy stream (user: {}): UoT V2 connect={} -> {}",
        user_name, is_connect, destination
    );
    if is_connect != 1 {
        return route_naive_datagrams(stream, route).await;
    }
    let NaiveFlowRoute {
        resolver,
        proxy_selector,
        ..
    } = route;
    let peer = stream.peer_addr();
    let mut stream = crate::routing::ingress::PeekMessageStream::new(UotV2Stream::new(stream));
    use crate::routing::ingress::fixed::{
        DeadlineProfile, EarlyAction, FixedRequest, SetupTimeout, into_io_error,
        route_permission_denial, setup_fixed,
    };

    let setup = setup_fixed(
        &mut stream,
        &proxy_selector,
        &resolver,
        SetupTimeout::STANDARD,
        FixedRequest {
            destination,
            source: peer,
            early_action: EarlyAction::None,
            deadlines: DeadlineProfile::RouteAndAcquire,
        },
    )
    .await
    .map_err(|failure| {
        if route_permission_denial(&failure) {
            io::Error::new(io::ErrorKind::ConnectionRefused, "UDP blocked by rules")
        } else {
            into_io_error(failure)
        }
    })?;
    run_udp_copy(stream, setup.outbound.stream, false, false).await
}

#[cfg(test)]
mod h2_lifecycle_tests {
    use std::{collections::VecDeque, time::Duration};

    use parking_lot::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::Notify;
    use tokio::time::timeout;
    use tokio_util::task::AbortOnDropHandle;

    use super::*;
    use crate::address::{NetLocationMask, ResolvedLocation};
    use crate::async_stream::AsyncMessageStream;
    use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
    use crate::client_proxy_selector::{ConnectAction, ConnectRule};
    use crate::config::GlobalLimits;
    use crate::crypto::{TlsConnection, TlsReadMode};
    use crate::naiveproxy::h2_multi_stream::H2MultiStream;
    use crate::naiveproxy::setup_naive_server_stream;
    use crate::resolver::ResolveFuture;
    use crate::tcp::socket_connector::SocketConnector;

    const PENDING_TARGET: &str = "192.0.2.1:443";
    const READY_TARGET: &str = "192.0.2.1:8443";

    #[derive(Debug)]
    struct NoDns;

    impl Resolver for NoDns {
        fn resolve_location(&self, target: &NetLocation) -> ResolveFuture {
            panic!("test with an IP literal unexpectedly requested DNS for {target}")
        }
    }

    #[derive(Debug)]
    struct TestConnector {
        entered: Notify,
        dropped: Notify,
        ready: Mutex<VecDeque<DuplexStream>>,
    }

    struct NotifyOnDrop<'a>(&'a Notify);

    impl Drop for NotifyOnDrop<'_> {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    #[async_trait::async_trait]
    impl SocketConnector for TestConnector {
        async fn connect(
            &self,
            _: &Arc<dyn Resolver>,
            target: &ResolvedLocation,
        ) -> io::Result<Box<dyn AsyncStream>> {
            if target.location() == &NetLocation::from_str(PENDING_TARGET, None).unwrap() {
                let _drop = NotifyOnDrop(&self.dropped);
                self.entered.notify_one();
                return std::future::pending().await;
            }

            assert_eq!(
                target.location(),
                &NetLocation::from_str(READY_TARGET, None).unwrap()
            );
            Ok(Box::new(
                self.ready.lock().pop_front().expect("available ready dial"),
            ))
        }

        async fn connect_udp_bidirectional(
            &self,
            _: &Arc<dyn Resolver>,
            _: ResolvedLocation,
        ) -> io::Result<Box<dyn AsyncMessageStream>> {
            unreachable!("test requests TCP CONNECT only")
        }

        fn bind_interface(&self) -> Option<&str> {
            None
        }
    }

    struct Peer {
        requests: h2::client::SendRequest<Bytes>,
        client: AbortOnDropHandle<Result<(), h2::Error>>,
        server: AbortOnDropHandle<()>,
    }

    impl Peer {
        async fn connect(
            &mut self,
            target: &str,
        ) -> (Response<h2::RecvStream>, h2::SendStream<Bytes>) {
            let request = Request::builder()
                .method(Method::CONNECT)
                .uri(target)
                .version(http::Version::HTTP_2)
                .header("proxy-authorization", "Basic dXNlcjpwYXNz")
                .body(())
                .unwrap();
            std::future::poll_fn(|cx| self.requests.poll_ready(cx))
                .await
                .unwrap();
            let (response, send) = self.requests.send_request(request, false).unwrap();
            (response.await.unwrap(), send)
        }
    }

    async fn peer(config: &NaiveConfig, selector: Arc<ClientProxySelector>) -> Peer {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();

        let mut client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h2".to_vec()];
        let client_tls = TlsConnection::new(
            rustls::ClientConnection::new(Arc::new(client_tls), "localhost".try_into().unwrap())
                .unwrap(),
        );

        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let server_tls =
            TlsConnection::new(rustls::ServerConnection::new(Arc::new(server_tls)).unwrap());

        let (client_io, server_io) = tokio::io::duplex(8192);
        let (client, server) = tokio::try_join!(
            CryptoTlsStream::handshake(client_io, client_tls, TlsReadMode::Stream, &[]),
            CryptoTlsStream::handshake(server_io, server_tls, TlsReadMode::Stream, &[]),
        )
        .unwrap();
        let TcpServerSetupResult::Session(session) =
            setup_naive_server_stream(server, config, selector, Arc::new(NoDns), &config.resources)
                .await
                .unwrap()
        else {
            panic!("Naive setup must return a connection session");
        };
        let server = AbortOnDropHandle::new(tokio::spawn(session));
        let (requests, connection) = h2::client::handshake(client).await.unwrap();
        let client = AbortOnDropHandle::new(tokio::spawn(connection));
        Peer {
            requests,
            client,
            server,
        }
    }

    fn lifecycle_config(max_streams: usize) -> NaiveConfig {
        let resources = crate::resources::test_support::new_scope(GlobalLimits {
            max_streams: Some(max_streams),
            max_streams_per_connection: Some(max_streams),
            ..Default::default()
        });
        NaiveConfig {
            resources,
            users: fixture_users(),
            fallback_path: None,
            udp_enabled: false,
            padding_enabled: false,
        }
    }

    fn connect_lifecycle_fixture(
        max_streams: usize,
        ready: impl IntoIterator<Item = DuplexStream>,
    ) -> (NaiveConfig, Arc<ClientProxySelector>, Arc<TestConnector>) {
        let config = lifecycle_config(max_streams);
        let connector = Arc::new(TestConnector {
            entered: Notify::new(),
            dropped: Notify::new(),
            ready: Mutex::new(ready.into_iter().collect()),
        });
        let selector = Arc::new(ClientProxySelector::new(vec![ConnectRule::new(
            vec![NetLocationMask::ANY],
            ConnectAction::new_allow(
                None,
                ClientChainGroup::new(vec![ClientProxyChain::new(
                    vec![InitialHopEntry::Direct(connector.clone())],
                    vec![],
                )]),
            ),
        )]));
        (config, selector, connector)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn carrier_disconnect_cancels_pending_connect_and_releases_stream_permit() {
        let (upstream, mut target) = tokio::io::duplex(64);
        let (config, selector, connector) = connect_lifecycle_fixture(1, [upstream]);
        let resources = &config.resources;

        timeout(Duration::from_secs(5), async {
            let mut closing = peer(&config, selector.clone()).await;
            let (pending, _pending_send) = closing.connect(PENDING_TARGET).await;
            assert_eq!(pending.status(), StatusCode::OK);
            connector.entered.notified().await;
            assert_eq!(resources.snapshot().streams.active, 1);

            let mut surviving = peer(&config, selector).await;
            let (refused, _) = surviving.connect(READY_TARGET).await;
            assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(!connector.ready.lock().is_empty());
            assert_eq!(resources.snapshot().streams.active, 1);

            closing.client.abort();
            assert!(closing.client.await.unwrap_err().is_cancelled());
            closing.server.await.unwrap();
            connector.dropped.notified().await;
            assert_eq!(resources.snapshot().streams.active, 0);

            let (accepted, accepted_send) = surviving.connect(READY_TARGET).await;
            assert_eq!(accepted.status(), StatusCode::OK);
            target.write_all(b"ready").await.unwrap();
            let mut tunnel = H2MultiStream::new(accepted_send, accepted.into_body());
            let mut banner = [0; 5];
            tunnel.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"ready");
            assert_eq!(resources.snapshot().streams.active, 1);
        })
        .await
        .expect("Naive CONNECT lifecycle did not finish before setup timeout");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn connect_early_return_finishes_response_while_upload_is_open() {
        timeout(Duration::from_secs(5), async {
            let config = lifecycle_config(1);
            let selector = Arc::new(ClientProxySelector::new(Vec::new()));
            let mut carrier = peer(&config, selector).await;
            let disabled_uot = format!("{UOT_V2_MAGIC_ADDRESS}:0");
            for target in [READY_TARGET, disabled_uot.as_str()] {
                let (response, mut upload) = carrier.connect(target).await;
                assert_eq!(response.status(), StatusCode::OK, "{target}");
                let mut body = response.into_body();
                while let Some(frame) = body.data().await {
                    assert!(
                        frame
                            .expect("response should finish without a reset")
                            .is_empty()
                    );
                }
                // After END_STREAM, h2 can stop the still-open request with NO_ERROR.
                let reason = std::future::poll_fn(|cx| upload.poll_reset(cx))
                    .await
                    .unwrap();
                assert_eq!(reason, h2::Reason::NO_ERROR, "{target}");
                assert_eq!(config.resources.snapshot().streams.active, 0);
            }
        })
        .await
        .expect("Naive CONNECT did not finish its response after the early return");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn resetting_pending_connect_releases_only_its_stream_permit() {
        let (sibling_upstream, mut sibling_target) = tokio::io::duplex(64);
        let (next_upstream, mut next_target) = tokio::io::duplex(64);
        let (config, selector, connector) =
            connect_lifecycle_fixture(2, [sibling_upstream, next_upstream]);
        let resources = &config.resources;

        timeout(Duration::from_secs(5), async {
            let mut carrier = peer(&config, selector).await;
            let (sibling, sibling_send) = carrier.connect(READY_TARGET).await;
            assert_eq!(sibling.status(), StatusCode::OK);
            let mut sibling = H2MultiStream::new(sibling_send, sibling.into_body());
            sibling_target.write_u8(b'L').await.unwrap();
            assert_eq!(sibling.read_u8().await.unwrap(), b'L');

            let (pending, mut pending_send) = carrier.connect(PENDING_TARGET).await;
            assert_eq!(pending.status(), StatusCode::OK);
            connector.entered.notified().await;
            assert_eq!(resources.snapshot().streams.active, 2);

            pending_send.send_reset(h2::Reason::CANCEL);
            connector.dropped.notified().await;
            while resources.snapshot().streams.active == 2 {
                tokio::task::yield_now().await;
            }
            assert_eq!(resources.snapshot().streams.active, 1);
            assert!(!carrier.client.is_finished());
            assert!(!carrier.server.is_finished());
            drop(pending);
            sibling_target.write_u8(b'R').await.unwrap();
            assert_eq!(sibling.read_u8().await.unwrap(), b'R');

            let (accepted, accepted_send) = carrier.connect(READY_TARGET).await;
            assert_eq!(accepted.status(), StatusCode::OK);
            assert_eq!(resources.snapshot().streams.active, 2);
            let mut tunnel = H2MultiStream::new(accepted_send, accepted.into_body());
            tunnel.write_all(b"request").await.unwrap();
            tunnel.shutdown().await.unwrap();

            let mut request = Vec::new();
            next_target.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            next_target.write_all(b"response").await.unwrap();
            next_target.shutdown().await.unwrap();

            let mut reply = Vec::new();
            tunnel.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"response");
        })
        .await
        .expect("stream reset should cancel its dial and leave the H2 carrier usable");
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_fallback_releases_only_its_permit_and_keeps_connect_alive() {
        timeout(Duration::from_secs(180), async {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("page.txt"), b"page").unwrap();
            let (upstream, mut target) = tokio::io::duplex(64);
            let (config, selector, _) = connect_lifecycle_fixture(2, [upstream]);
            let resources = config.resources.clone();
            let mut builder = h2::client::Builder::new();
            builder.initial_window_size(1);
            let mut peer = h2_test_peer::Peer::new(
                Arc::new(NaiveServiceConfig {
                    resources: resources.clone(),
                    peer: None,
                    users: config.users,
                    fallback_path: Some(dir.path().to_path_buf()),
                    resolver: Arc::new(NoDns),
                    proxy_selector: selector,
                    udp_enabled: false,
                    padding_enabled: false,
                    slots: Arc::new(crate::resources::Budget::new(Some(2))),
                }),
                &builder,
            )
            .await;

            let connect = Request::builder()
                .method(Method::CONNECT)
                .uri(READY_TARGET)
                .header("proxy-authorization", "Basic dXNlcjpwYXNz")
                .body(())
                .unwrap();
            let (connected, send) = peer.request(connect, false).await;
            assert_eq!(connected.status(), StatusCode::OK);
            let mut tunnel = H2MultiStream::new(send, connected.into_body());
            target.write_u8(b'L').await.unwrap();
            assert_eq!(tunnel.read_u8().await.unwrap(), b'L');

            let (response, _) = peer
                .request(
                    Request::get("https://localhost/page.txt").body(()).unwrap(),
                    true,
                )
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            let mut body = response.into_body();
            assert_eq!(body.data().await.unwrap().unwrap().as_ref(), b"p");
            assert_eq!(resources.snapshot().streams.active, 2);

            tokio::time::advance(Duration::from_secs(59)).await;
            assert!(futures::poll!(std::pin::pin!(body.data())).is_pending());
            body.flow_control().release_capacity(1).unwrap();
            assert_eq!(body.data().await.unwrap().unwrap().as_ref(), b"a");
            tokio::time::advance(Duration::from_secs(2)).await;
            assert!(futures::poll!(std::pin::pin!(body.data())).is_pending());
            tokio::time::advance(Duration::from_secs(59)).await;
            let error = body.data().await.unwrap().unwrap_err();
            assert_eq!(error.reason(), Some(h2::Reason::CANCEL));
            assert_eq!(resources.snapshot().streams.active, 1);

            target.write_u8(b'R').await.unwrap();
            assert_eq!(tunnel.read_u8().await.unwrap(), b'R');
        })
        .await
        .expect("stalled fallback timed out without closing its sibling CONNECT");
    }
}
