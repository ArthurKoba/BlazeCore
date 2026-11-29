use std::{
    collections::BTreeMap,
    convert::Infallible,
    io,
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_tungstenite::{WebSocketStream, tungstenite::Message};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use tokio::{
    net::TcpListener,
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc},
};

use super::{connector::Security, stream::Tasks};
use crate::config::xhttp::XhttpMode;

const MAX_WORKERS: usize = 256;
const MAX_FRAME: usize = 1024 * 1024;
type WebSocket = WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>;
type BrowserResponse = Response<Full<Bytes>>;

#[derive(Clone, Default)]
pub(crate) enum Dialer {
    #[default]
    Native,
    Check,
    Active(Arc<Bridge>),
}

impl std::fmt::Debug for Dialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Native => "Native",
            Self::Check => "Browser Dialer (check)",
            Self::Active(_) => "Browser Dialer",
        })
    }
}

impl Dialer {
    pub(crate) async fn from_environment(dry_run: bool) -> io::Result<Self> {
        let Some(address) = std::env::var_os("BLAZECORE_XHTTP_BROWSER_DIALER")
            .or_else(|| std::env::var_os("xray.browser.dialer"))
            .or_else(|| std::env::var_os("XRAY_BROWSER_DIALER"))
            .filter(|address| !address.is_empty())
        else {
            return Ok(Self::Native);
        };
        let address: SocketAddr = address
            .to_str()
            .ok_or(io::ErrorKind::InvalidInput)?
            .parse()
            .map_err(io::Error::other)?;
        if !address.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "XHTTP Browser Dialer requires a loopback address",
            ));
        }
        if dry_run {
            return Ok(Self::Check);
        }
        let (bridge, bound) = Bridge::listen(address).await?;
        log::info!("XHTTP Browser Dialer listening on http://{bound}/");
        Ok(Self::Active(bridge))
    }

    fn uses_browser(&self, security: &Security) -> bool {
        self.enabled() && !matches!(security, Security::Reality(_))
    }

    pub(crate) fn enabled(&self) -> bool {
        !matches!(self, Self::Native)
    }

    pub(super) fn select(&self, mode: XhttpMode, upload: &Security, download: &Security) -> Route {
        if !self.uses_browser(upload) && !self.uses_browser(download) {
            return Route::Native;
        }
        if mode == XhttpMode::PacketUp {
            Route::PacketUp(self.clone())
        } else {
            Route::UnsupportedMode
        }
    }

    pub(super) fn bridge(&self, security: &Security) -> Option<&Arc<Bridge>> {
        match self {
            Self::Active(bridge) if self.uses_browser(security) => Some(bridge),
            _ => None,
        }
    }

    pub(crate) fn first_hop_error() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "XHTTP Browser Dialer requires a first-hop proxy",
        )
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) enum Route {
    #[default]
    Native,
    PacketUp(Dialer),
    UnsupportedMode,
}

impl Route {
    pub(super) fn validate(&self, first: bool) -> io::Result<()> {
        match self {
            Self::UnsupportedMode => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "XHTTP Browser Dialer supports packet-up",
            )),
            Self::PacketUp(_) if !first => Err(Dialer::first_hop_error()),
            _ => Ok(()),
        }
    }

    pub(super) fn bridge(&self, security: &Security) -> Option<&Arc<Bridge>> {
        match self {
            Self::PacketUp(dialer) => dialer.bridge(security),
            _ => None,
        }
    }
}

pub(crate) struct Bridge {
    ready: Mutex<mpsc::Receiver<Worker>>,
    tasks: Tasks,
}

struct Listener {
    authority: String,
    origin: String,
    token: String,
    page: Bytes,
    workers: Arc<Semaphore>,
    ready: mpsc::Sender<Worker>,
    bridge: Weak<Bridge>,
}

pub(super) struct Worker {
    socket: WebSocket,
    _permit: OwnedSemaphorePermit,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Task<'a> {
    method: &'a str,
    url: String,
    extra: Extra<'a>,
    stream_response: bool,
}

#[derive(Default, Serialize)]
struct Extra<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    referrer: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    headers: BTreeMap<&'a str, &'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    cookies: BTreeMap<&'a str, &'a str>,
}

impl Bridge {
    async fn listen(address: SocketAddr) -> io::Result<(Arc<Self>, SocketAddr)> {
        let listener = TcpListener::bind(address).await?;
        let bound = listener.local_addr()?;
        let (sender, receiver) = mpsc::channel(MAX_WORKERS);
        let bridge = Arc::new(Self {
            ready: Mutex::new(receiver),
            tasks: Tasks::new(),
        });
        let token = crate::uuid_util::generate_uuid();
        let state = Arc::new(Listener {
            authority: bound.to_string(),
            origin: format!("http://{bound}"),
            page: Bytes::from(include_str!("browser.html").replace("__DIALER_TOKEN__", &token)),
            token,
            workers: Arc::new(Semaphore::new(MAX_WORKERS)),
            ready: sender,
            bridge: Arc::downgrade(&bridge),
        });
        bridge.tasks.spawn(serve(listener, state));
        Ok((bridge, bound))
    }

    pub(super) async fn dial(
        &self,
        request: &http::request::Parts,
        stream_response: bool,
    ) -> io::Result<Worker> {
        let task = Task {
            method: request.method.as_str(),
            url: request.uri.to_string(),
            extra: extra(&request.headers)?,
            stream_response,
        };
        let data = serde_json::to_string(&task)?;
        loop {
            let mut worker = self
                .ready
                .lock()
                .await
                .recv()
                .await
                .ok_or(io::ErrorKind::BrokenPipe)?;
            if worker
                .socket
                .send(Message::Text(data.clone().into()))
                .await
                .is_ok()
            {
                worker.expect_ok().await?;
                return Ok(worker);
            }
        }
    }
}

impl Worker {
    pub(super) async fn send_packet(&mut self, data: Bytes) -> io::Result<()> {
        self.socket
            .send(Message::Binary(data))
            .await
            .map_err(io::Error::other)
    }

    pub(super) async fn expect_ok(&mut self) -> io::Result<()> {
        match self.next().await? {
            Some(Message::Text(text)) if text == "ok" => Ok(()),
            _ => Err(io::Error::other("XHTTP browser rejected the request")),
        }
    }

    pub(super) async fn read(&mut self) -> io::Result<Option<Bytes>> {
        match self.next().await? {
            Some(Message::Binary(bytes)) => Ok(Some(bytes)),
            None => Ok(None),
            _ => Err(io::Error::other(
                "XHTTP browser failed to read the response",
            )),
        }
    }

    async fn next(&mut self) -> io::Result<Option<Message>> {
        while let Some(message) = self.socket.next().await {
            match message.map_err(io::Error::other)? {
                Message::Close(_) => return Ok(None),
                Message::Ping(_) | Message::Pong(_) => continue,
                data => return Ok(Some(data)),
            }
        }
        Ok(None)
    }
}

fn extra(headers: &http::HeaderMap) -> io::Result<Extra<'_>> {
    let mut extra = Extra::default();
    for (name, value) in headers {
        let value = value.to_str().map_err(io::Error::other)?;
        match *name {
            header::REFERER => extra.referrer = Some(value),
            header::COOKIE => extra.cookies.extend(
                value
                    .split(';')
                    .filter_map(|cookie| cookie.trim().split_once('=')),
            ),
            header::HOST | header::CONNECTION | header::CONTENT_LENGTH => {}
            _ => {
                extra.headers.insert(name.as_str(), value);
            }
        }
    }
    Ok(extra)
}

async fn serve(listener: TcpListener, state: Arc<Listener>) {
    while let Ok((stream, _)) = listener.accept().await {
        let Ok(permit) = state.workers.clone().try_acquire_owned() else {
            continue;
        };
        let Some(bridge) = state.bridge.upgrade() else {
            return;
        };
        let state = state.clone();
        bridge.tasks.spawn(async move {
            let permit = Mutex::new(Some(permit));
            let service = hyper::service::service_fn(|request| async {
                Ok::<_, Infallible>(state.route(request, &permit).await)
            });
            let mut http = hyper::server::conn::http1::Builder::new();
            http.keep_alive(false).max_buf_size(8192);
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                http.serve_connection(TokioIo::new(stream), service)
                    .with_upgrades(),
            )
            .await;
        });
    }
}

impl Listener {
    async fn route(
        &self,
        request: Request<Incoming>,
        permit: &Mutex<Option<OwnedSemaphorePermit>>,
    ) -> BrowserResponse {
        if request.method() != Method::GET
            || request
                .headers()
                .get(header::HOST)
                .and_then(|h| h.to_str().ok())
                != Some(&self.authority)
        {
            return response(StatusCode::BAD_REQUEST, Bytes::new());
        }
        match request.uri().path() {
            "/" => {
                let mut page = response(StatusCode::OK, self.page.clone());
                page.headers_mut().insert(
                    header::CONTENT_TYPE,
                    http::HeaderValue::from_static("text/html; charset=utf-8"),
                );
                page.headers_mut().insert(
                    header::CACHE_CONTROL,
                    http::HeaderValue::from_static("no-store"),
                );
                page
            }
            "/websocket" => self.upgrade(request, permit).await,
            _ => response(StatusCode::NOT_FOUND, Bytes::new()),
        }
    }

    async fn upgrade(
        &self,
        request: Request<Incoming>,
        permit: &Mutex<Option<OwnedSemaphorePermit>>,
    ) -> BrowserResponse {
        let valid_origin = request
            .headers()
            .get(header::ORIGIN)
            .and_then(|h| h.to_str().ok())
            == Some(&self.origin);
        let valid_token = request
            .uri()
            .query()
            .and_then(|query| query.strip_prefix("token="))
            == Some(&self.token);
        if !valid_origin || !valid_token {
            return response(StatusCode::FORBIDDEN, Bytes::new());
        }
        if !hyper_tungstenite::is_upgrade_request(&request) {
            return response(StatusCode::BAD_REQUEST, Bytes::new());
        }
        let mut config = hyper_tungstenite::tungstenite::protocol::WebSocketConfig::default();
        config.max_message_size = Some(MAX_FRAME);
        config.max_frame_size = Some(MAX_FRAME);
        let Ok((response, upgrade)) = hyper_tungstenite::upgrade(request, Some(config)) else {
            return self::response(StatusCode::BAD_REQUEST, Bytes::new());
        };
        let Some(permit) = permit.lock().await.take() else {
            return self::response(StatusCode::SERVICE_UNAVAILABLE, Bytes::new());
        };
        let Some(bridge) = self.bridge.upgrade() else {
            return self::response(StatusCode::SERVICE_UNAVAILABLE, Bytes::new());
        };
        let sender = self.ready.clone();
        bridge.tasks.spawn(async move {
            if let Ok(socket) = upgrade.await {
                let _ = sender.try_send(Worker {
                    socket,
                    _permit: permit,
                });
            }
        });
        response
    }
}

fn response(status: StatusCode, body: Bytes) -> BrowserResponse {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    response
}
