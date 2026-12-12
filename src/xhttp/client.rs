use std::{collections::BTreeMap, io, sync::Arc, time::Duration};

use http::{Request, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{OnceCell, OwnedSemaphorePermit, Semaphore},
};

use super::{
    carrier::{Carrier, ReceiveGuard, Reservation, Timeouts},
    connector::{DownloadCarrier, Security},
    stream::{Activity, Body, Event, Memory, Reader, Stream, Tasks, UploadSignal, Writer, pipe},
    wire::{self, Path, RequestTarget},
};
use crate::{
    address::NetLocation,
    config::xhttp::{
        MAX_PADDING_BYTES, ResolvedXhttpClientConfig, XhttpMode, XhttpVersion, XhttpXmux,
    },
    resources::Budget,
    tcp::{
        carrier_dialer::{CarrierDialer, RouteKey},
        socket_connector::SocketConnector,
    },
};

mod h1_pool;
mod packet_queue;
mod xmux;

use packet_queue::PacketQueue;

struct Slot {
    logical: Arc<xmux::Reuse>,
    _dialer: Arc<dyn CarrierDialer>,
    carrier: OnceCell<Arc<Carrier>>,
    requests: Arc<Semaphore>,
    limit: usize,
    last_used: parking_lot::Mutex<tokio::time::Instant>,
}

impl Slot {
    fn active(&self) -> usize {
        self.limit - self.requests.available_permits()
    }

    fn retain(&self, idle: Duration) -> bool {
        self.active() != 0
            || self.carrier.get().is_some_and(|carrier| !carrier.closed())
                && self.logical.keep_idle()
                && self.last_used.lock().elapsed() < idle
    }

    fn try_lease(self: &Arc<Self>, request_limit: usize, receive_admission: bool) -> Option<Lease> {
        let carrier = self.carrier.get()?;
        if self.active() >= carrier.capacity(request_limit) {
            return None;
        }
        let reservation = carrier.try_reserve().ok()??;
        let download_permit = if receive_admission {
            carrier.admit_download().ok()?
        } else {
            None
        };
        let permit = self.requests.clone().try_acquire_owned().ok()?;
        Some(Lease {
            logical: self.logical.clone(),
            carrier: carrier.clone(),
            reservation: Some(reservation),
            download_permit,
            slot_permit: Arc::new(SlotPermit {
                _permit: permit,
                slot: Some(self.clone()),
            }),
        })
    }
}

struct SlotPermit {
    _permit: OwnedSemaphorePermit,
    slot: Option<Arc<Slot>>,
}

impl Drop for SlotPermit {
    fn drop(&mut self) {
        if let Some(slot) = &self.slot {
            *slot.last_used.lock() = tokio::time::Instant::now();
        }
    }
}

struct Lease {
    logical: Arc<xmux::Reuse>,
    carrier: Arc<Carrier>,
    reservation: Option<Reservation>,
    download_permit: Option<OwnedSemaphorePermit>,
    slot_permit: Arc<SlotPermit>,
}

#[derive(Clone, Copy)]
enum LogicalClient<'a> {
    Initial(Option<&'a Arc<()>>),
    Selected(&'a Arc<xmux::Reuse>),
}

#[derive(Clone)]
struct Session {
    id: String,
    marker: Arc<()>,
}

struct SessionPipes<'a> {
    upload: Reader,
    download: &'a mut Writer,
}

#[derive(Default)]
struct PacketWindow {
    next: u64,
    completed: std::collections::BTreeSet<u64>,
}

impl PacketWindow {
    fn acknowledge(&mut self, (lane, sequence): (Lease, u64)) -> Lease {
        self.completed.insert(sequence);
        while self.completed.remove(&self.next) {
            self.next += 1;
        }
        lane
    }
}

impl Lease {
    async fn request(
        &mut self,
        client: &Client,
        mut request: Request<Body>,
        memory: Memory,
        tasks: &Tasks,
        packet: bool,
    ) -> io::Result<http::Response<Reader>> {
        let reservation = match self.reservation.take() {
            Some(reservation) => reservation,
            None => {
                tokio::time::timeout(
                    Duration::from_secs(client.config.limits.setup_timeout_secs),
                    self.carrier.reserve(),
                )
                .await??
            }
        };
        if self.slot_permit.slot.as_ref().is_some_and(|slot| {
            slot.active()
                > self.carrier.capacity(
                    client
                        .config
                        .limits
                        .request_limit_with(client.resources.limits()),
                )
        }) {
            return Err(crate::resources::exhausted());
        }
        let timeouts = if packet {
            Timeouts::packet(
                client.header_timeout(),
                Duration::from_secs(client.config.limits.packet_timeout_secs),
            )
        } else {
            Timeouts::headers(client.header_timeout())
        };
        if let Some(download) = self.download_permit.take() {
            request
                .extensions_mut()
                .insert(ReceiveGuard::new((download, self.slot_permit.clone())));
        }
        self.carrier
            .request_reserved(request, memory, tasks, timeouts, reservation)
            .await
    }
}

pub struct Client {
    config: ResolvedXhttpClientConfig,
    resources: Arc<crate::resources::ResourceScope>,
    endpoint: NetLocation,
    authority: String,
    path: Path,
    download: Option<Download>,
    version: XhttpVersion,
    mode: XhttpMode,
    security: Security,
    masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
    memory: Arc<Budget>,
    admission: Arc<Budget>,
    tasks: Tasks,
    reaper_started: std::sync::Once,
    slots: parking_lot::Mutex<Vec<Arc<Slot>>>,
    h1: h1_pool::Pool,
    allocation: parking_lot::Mutex<
        std::collections::HashMap<RouteKey, std::sync::Weak<tokio::sync::Mutex<()>>>,
    >,
    pending: Arc<Budget>,
    requests: Arc<Budget>,
    xmux: xmux::Pool<RouteKey>,
}

struct Download {
    address: NetLocation,
    authority: String,
    path: Path,
    headers: BTreeMap<String, String>,
    carrier: Option<DownloadCarrier>,
    xmux: xmux::Pool<RouteKey>,
}

struct PreparedDownload {
    address: NetLocation,
    authority: String,
    path: Path,
    headers: BTreeMap<String, String>,
    xmux: xmux::Policy,
}

impl PreparedDownload {
    fn new(config: &ResolvedXhttpClientConfig, authority: &str) -> io::Result<Option<Self>> {
        let Some(settings) = &config.download_settings else {
            return Ok(None);
        };
        let mut headers = config.headers.clone();
        for (name, value) in &settings.headers {
            headers.retain(|key, _| !key.eq_ignore_ascii_case(name));
            headers.insert(name.clone(), value.clone());
        }
        let path = Path::new(
            settings.path.as_deref().unwrap_or(&config.path),
            settings.metadata(config).uses_path(),
        )?;
        Ok(Some(Self {
            address: settings.address.clone(),
            authority: settings
                .host
                .as_deref()
                .filter(|host| !host.is_empty())
                .unwrap_or(authority)
                .to_owned(),
            path,
            headers,
            xmux: xmux::Policy::new(settings.xmux.as_ref(), config.pool.max_connections)?,
        }))
    }

    fn bind(self, carrier: Option<DownloadCarrier>) -> Download {
        let mut authority = self.authority;
        if let Some(carrier) = &carrier {
            authority.clone_from(&carrier.authority);
        }
        Download {
            address: self.address,
            authority,
            path: self.path,
            headers: self.headers,
            carrier,
            xmux: xmux::Pool::from_policy(self.xmux),
        }
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpClient")
            .field("version", &self.version)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

pub(super) struct PreparedClient {
    config: ResolvedXhttpClientConfig,
    endpoint: NetLocation,
    authority: String,
    path: Path,
    download: Option<PreparedDownload>,
    version: XhttpVersion,
    mode: XhttpMode,
    security: Security,
    xmux: xmux::Policy,
}

impl PreparedClient {
    pub(super) fn browser_route(
        &self,
        dialer: &super::browser::Dialer,
        download: Option<&Security>,
    ) -> super::browser::Route {
        dialer.select(
            self.mode,
            &self.security,
            download.unwrap_or(&self.security),
        )
    }

    pub(super) fn new(
        config: ResolvedXhttpClientConfig,
        endpoint: NetLocation,
        authority: String,
        version: XhttpVersion,
        mode: XhttpMode,
        security: Security,
    ) -> io::Result<Self> {
        let path = Path::new(&config.path, config.metadata().uses_path())?;
        let download = PreparedDownload::new(&config, &authority)?;
        let xmux = xmux::Policy::new(config.xmux.as_ref(), config.pool.max_connections)?;
        Ok(Self {
            config,
            endpoint,
            authority,
            path,
            download,
            version,
            mode,
            security,
            xmux,
        })
    }

    pub(super) fn bind(
        self,
        resources: &Arc<crate::resources::ResourceScope>,
        masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
        carrier: Option<DownloadCarrier>,
    ) -> Client {
        let Self {
            config,
            endpoint,
            authority,
            path,
            download,
            version,
            mode,
            security,
            xmux,
        } = self;
        Client {
            resources: resources.clone(),
            memory: Arc::new(Budget::new(config.limits.max_buffered_bytes)),
            admission: Arc::new(Budget::new(config.limits.max_sessions)),
            pending: Arc::new(Budget::new(config.limits.max_pending_sessions)),
            requests: Arc::new(Budget::new(config.limits.max_requests)),
            xmux: xmux::Pool::from_policy(xmux),
            allocation: parking_lot::Mutex::new(std::collections::HashMap::new()),
            tasks: Tasks::new(),
            reaper_started: std::sync::Once::new(),
            h1: h1_pool::Pool::new(
                config.pool.max_h1_connections,
                Duration::from_secs(config.pool.idle_timeout_secs),
            ),
            config,
            endpoint,
            authority,
            path,
            download: download.map(|download| download.bind(carrier)),
            version,
            mode,
            security,
            masks,
            slots: parking_lot::Mutex::new(Vec::new()),
        }
    }
}

impl Client {
    #[cfg(test)]
    pub fn new(
        config: ResolvedXhttpClientConfig,
        endpoint: NetLocation,
        authority: String,
        version: XhttpVersion,
        mode: XhttpMode,
        security: Security,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> io::Result<Self> {
        Ok(
            PreparedClient::new(config, endpoint, authority, version, mode, security)?.bind(
                resources,
                Vec::new(),
                None,
            ),
        )
    }

    pub fn start_reaper(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        self.tasks.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(client) = weak.upgrade() else {
                    break;
                };
                let idle = Duration::from_secs(client.config.pool.idle_timeout_secs);
                client.slots.lock().retain(|slot| slot.retain(idle));
                client.h1.prune();
                client.xmux.prune(idle);
                if let Some(download) = &client.download {
                    download.xmux.prune(idle);
                }
                log::debug!(
                    "XHTTP client resources: posts={:?} bytes={:?}",
                    client.requests.snapshot(),
                    client.memory.snapshot()
                );
            }
        });
    }

    fn download_version(&self) -> XhttpVersion {
        self.download
            .as_ref()
            .and_then(|download| download.carrier.as_ref())
            .map_or(self.version, |carrier| carrier.version)
    }

    async fn dial(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        separate_download: bool,
    ) -> io::Result<Arc<Carrier>> {
        let header_limit = 8192 + MAX_PADDING_BYTES as usize;
        let alternate = self.download.as_ref().filter(|_| separate_download);
        let version = alternate.map_or(self.version, |_| self.download_version());
        let alternate_security = alternate.and_then(|download| download.carrier.as_ref());
        let security = alternate_security.map_or(&self.security, |carrier| &carrier.security);
        if let Some(browser) = self.config.browser.bridge(security) {
            dialer
                .native_socket_resolver()
                .map_err(|_| super::browser::Dialer::first_hop_error())?;
            return Ok(Carrier::browser(browser.clone()));
        }
        tokio::time::timeout(
            Duration::from_secs(self.config.limits.setup_timeout_secs),
            async {
                if version == XhttpVersion::H3 {
                    return Carrier::quic(self.open_quic(dialer, alternate).await?, header_limit)
                        .await;
                }
                let stream = self.open_tcp(dialer, alternate, version).await?;
                let xmux = if separate_download {
                    self.config
                        .download_settings
                        .as_ref()
                        .and_then(|settings| settings.xmux.as_ref())
                } else {
                    self.config.xmux.as_ref()
                };
                let keep_alive = XhttpXmux::keep_alive(xmux, 45);
                Carrier::tcp_with_keep_alive(
                    stream,
                    version,
                    header_limit,
                    self.config.limits.h2_client_windows(),
                    keep_alive,
                )
                .await
            },
        )
        .await?
    }

    async fn open_quic(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        download: Option<&Download>,
    ) -> io::Result<crate::tcp::carrier_dialer::QuicCarrier> {
        let Some(download) = download else {
            return dialer.open_quic().await;
        };
        if let Some(socket) = download
            .carrier
            .as_ref()
            .and_then(|carrier| carrier.socket.as_ref())
        {
            let resolver = dialer.native_socket_resolver()?;
            return socket
                .get()
                .await?
                .connect_quic(resolver, &download.address.clone().into())
                .await;
        }
        dialer.open_quic_to(&download.address).await
    }

    async fn open_tcp(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        download: Option<&Download>,
        version: XhttpVersion,
    ) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        let endpoint = download.map_or(&self.endpoint, |download| &download.address);
        let alternate = download.and_then(|download| download.carrier.as_ref());
        let mut stream = match alternate.and_then(|carrier| carrier.socket.as_ref()) {
            Some(socket) => {
                let resolver = dialer.native_socket_resolver()?;
                socket
                    .get()
                    .await?
                    .connect(resolver, &endpoint.clone().into())
                    .await?
            }
            None if download.is_some() => dialer.open_stream_to(endpoint).await?,
            None => dialer.open_stream().await?,
        };
        let masks = alternate.map_or(&self.masks, |carrier| &carrier.masks);
        for config in masks {
            stream = Box::new(crate::sudoku_mask::SudokuStream::new(
                stream,
                config.clone(),
                crate::sudoku_mask::Role::Client,
            ));
        }
        let security = alternate.map_or(&self.security, |carrier| &carrier.security);
        security.wrap(stream, endpoint, version).await
    }

    #[cfg(test)]
    async fn lease(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        receive_admission: bool,
    ) -> io::Result<Lease> {
        self.lease_leg(
            dialer,
            receive_admission,
            false,
            LogicalClient::Initial(None),
        )
        .await
    }

    fn xmux(&self, separate_download: bool) -> &xmux::Pool<RouteKey> {
        if separate_download {
            &self.download.as_ref().unwrap().xmux
        } else {
            &self.xmux
        }
    }

    async fn lease_leg(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        receive_admission: bool,
        separate_download: bool,
        logical: LogicalClient<'_>,
    ) -> io::Result<Lease> {
        let (slot, permit) = {
            let mut slots = self.slots.lock();
            let idle = Duration::from_secs(self.config.pool.idle_timeout_secs);
            slots.retain(|slot| slot.retain(idle));
            let cap = self.config.pool.max_connections;
            let logical = match logical {
                LogicalClient::Initial(marker) => {
                    let may_grow = cap.is_none_or(|cap| {
                        slots.len() < cap || slots.iter().any(|slot| slot.active() == 0)
                    });
                    self.xmux(separate_download)
                        .select(dialer.route_key(), marker, may_grow)
                }
                LogicalClient::Selected(client) => client.clone(),
            };
            if let Some(lease) = slots
                .iter()
                .filter(|slot| Arc::ptr_eq(&slot.logical, &logical))
                .find_map(|slot| {
                    slot.try_lease(
                        self.config
                            .limits
                            .request_limit_with(self.resources.limits()),
                        receive_admission,
                    )
                })
            {
                return Ok(lease);
            }
            Self::make_room(&mut slots, cap)?;
            let limit = self.config.limits.max_requests_per_connection;
            let slot = Arc::new(Slot {
                logical,
                _dialer: dialer.clone(),
                carrier: OnceCell::new(),
                requests: Arc::new(Semaphore::new(limit)),
                limit,
                last_used: parking_lot::Mutex::new(tokio::time::Instant::now()),
            });
            let permit = Arc::new(SlotPermit {
                _permit: slot
                    .requests
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| crate::resources::exhausted())?,
                slot: Some(slot.clone()),
            });
            slots.push(slot.clone());
            (slot, permit)
        };
        let initialized = async {
            let carrier = self.dial(&slot._dialer, separate_download).await?;
            if carrier.capacity(
                self.config
                    .limits
                    .request_limit_with(self.resources.limits()),
            ) == 0
            {
                return Err(crate::resources::exhausted());
            }
            let reservation = carrier
                .try_reserve()?
                .ok_or_else(crate::resources::exhausted)?;
            let download_permit = if receive_admission {
                carrier.admit_download()?
            } else {
                None
            };
            // Publish only after the initializer owns its stream credit.
            assert!(slot.carrier.set(carrier.clone()).is_ok());
            Ok(Lease {
                logical: slot.logical.clone(),
                carrier,
                reservation: Some(reservation),
                download_permit,
                slot_permit: permit,
            })
        }
        .await;
        if initialized.is_err() {
            self.slots.lock().retain(|entry| !Arc::ptr_eq(entry, &slot));
        }
        initialized
    }

    fn make_room(slots: &mut Vec<Arc<Slot>>, cap: Option<usize>) -> io::Result<()> {
        if cap.is_none_or(|cap| slots.len() < cap) {
            return Ok(());
        }
        let oldest = slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.active() == 0)
            .min_by_key(|(_, slot)| *slot.last_used.lock())
            .map(|(index, _)| index)
            .ok_or_else(crate::resources::exhausted)?;
        slots.remove(oldest);
        Ok(())
    }

    fn route_gate(&self, key: &RouteKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut gates = self.allocation.lock();
        gates.retain(|_, gate| gate.strong_count() != 0);
        let entry = gates.entry(key.clone()).or_default();
        let gate = entry
            .upgrade()
            .unwrap_or_else(|| Arc::new(tokio::sync::Mutex::new(())));
        *entry = Arc::downgrade(&gate);
        gate
    }

    async fn allocate_lanes(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        marker: &Arc<()>,
    ) -> io::Result<(Lease, Option<Lease>)> {
        let split = self.mode != XhttpMode::StreamOne;
        let receive_h1 = self.download_version() == XhttpVersion::H1;
        let send_h1 = split && self.version == XhttpVersion::H1;
        let count = u32::from(receive_h1) + u32::from(send_h1);
        let upload_logical = (send_h1 && self.mode == XhttpMode::PacketUp)
            .then(|| self.xmux.select(dialer.route_key(), Some(marker), true));
        let (mut permits, cached_upload) = self.h1.reserve(
            count,
            upload_logical
                .as_ref()
                .map(|client| (dialer.route_key(), client)),
        )?;
        let first_permit = receive_h1.then(|| permits.split(1).unwrap());
        let second_permit = (send_h1 && cached_upload.is_none()).then(|| permits.split(1).unwrap());
        let _allocation = if count < 1 + u32::from(split) {
            Some(self.route_gate(dialer.route_key()).lock_owned().await)
        } else {
            None
        };
        let receive = self.initial_lease(
            dialer,
            self.download.is_some(),
            self.config.pool.h2_receive_admission,
            first_permit.map(|permit| (permit, None)),
            marker,
        );
        let send = async {
            if cached_upload.is_some() || !split {
                return Ok(cached_upload);
            }
            let h1 = second_permit.map(|permit| (permit, upload_logical));
            self.initial_lease(dialer, false, false, h1, marker)
                .await
                .map(Some)
        };
        let (download, mut upload) = if count == 2 {
            tokio::try_join!(receive, send)?
        } else {
            (receive.await?, send.await?)
        };
        if self.mode == XhttpMode::PacketUp {
            // Unsent QUIC stream IDs become visible when later requests open higher IDs.
            // Release the admission probe until an uplink request actually has data to send.
            upload.as_mut().unwrap().reservation.take();
        }
        Ok((download, upload))
    }

    async fn initial_lease(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        separate_download: bool,
        receive_admission: bool,
        h1: Option<(OwnedSemaphorePermit, Option<Arc<xmux::Reuse>>)>,
        marker: &Arc<()>,
    ) -> io::Result<Lease> {
        if let Some((permit, logical)) = h1 {
            let logical = logical.unwrap_or_else(|| {
                self.xmux(separate_download)
                    .select(dialer.route_key(), Some(marker), true)
            });
            return self
                .h1_lease(dialer, separate_download, permit, logical)
                .await;
        }
        self.lease_leg(
            dialer,
            receive_admission,
            separate_download,
            LogicalClient::Initial(Some(marker)),
        )
        .await
    }

    async fn h1_lease(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        separate_download: bool,
        permit: OwnedSemaphorePermit,
        logical: Arc<xmux::Reuse>,
    ) -> io::Result<Lease> {
        Ok(Lease {
            logical,
            carrier: self.dial(dialer, separate_download).await?,
            reservation: None,
            download_permit: None,
            slot_permit: Arc::new(SlotPermit {
                _permit: permit,
                slot: None,
            }),
        })
    }

    pub async fn open(self: &Arc<Self>, dialer: Arc<dyn CarrierDialer>) -> io::Result<Stream> {
        log::debug!("XHTTP opening {:?} over {:?}", self.mode, self.version);
        self.reaper_started.call_once(|| self.start_reaper());
        let admission = self
            .admission
            .acquire(1)
            .ok_or_else(crate::resources::exhausted)?;
        let pending = self
            .pending
            .acquire(1)
            .ok_or_else(crate::resources::exhausted)?;
        let session = Session {
            id: if self.mode == XhttpMode::StreamOne {
                String::new()
            } else {
                self.config.session_ids.generate()?
            },
            marker: Arc::new(()),
        };
        let lanes = tokio::time::timeout(
            Duration::from_secs(self.config.limits.setup_timeout_secs),
            self.allocate_lanes(&dialer, &session.marker),
        )
        .await??;
        drop(pending);
        let memory = Memory::new(self.memory.clone(), self.config.limits.session_byte_limit());
        let tasks = Arc::new(Tasks::new());
        let (mut write, upload_reader) = pipe(memory.clone());
        write.drain_before_shutdown = self.mode == XhttpMode::PacketUp;
        let (mut download_writer, mut read) = pipe(memory.clone());
        let download_activity = Arc::new(Activity::new());
        read.activity = Some(download_activity.clone());
        let client = self.clone();
        // The stream owns cancellation; workers must not retain the task owner.
        tasks.spawn(async move {
            let _admission = admission;
            let result = client
                .run_session(
                    lanes,
                    dialer,
                    session,
                    SessionPipes {
                        upload: upload_reader,
                        download: &mut download_writer,
                    },
                    memory,
                    download_activity,
                )
                .await;
            if let Err(error) = result {
                log::debug!("XHTTP session failed: {error}");
                download_writer.fail(error).await;
            }
        });
        Ok(Stream {
            peer: None,
            read,
            write,
            _tasks: tasks,
        })
    }

    async fn run_session(
        self: &Arc<Self>,
        lanes: (Lease, Option<Lease>),
        dialer: Arc<dyn CarrierDialer>,
        session: Session,
        SessionPipes {
            upload: upload_reader,
            download: download_writer,
        }: SessionPipes<'_>,
        memory: Memory,
        download_activity: Arc<Activity>,
    ) -> io::Result<()> {
        let (mut download, upload) = lanes;
        download.logical.used_request();
        let local = Tasks::new();
        let (errors, mut error_receiver) = tokio::sync::mpsc::channel(1);
        let upload_finished = tokio_util::sync::CancellationToken::new();
        let finished = upload_finished.clone();
        let body = if self.mode == XhttpMode::StreamOne {
            Body::stream(upload_reader)
        } else {
            let client = self.clone();
            let session = session.clone();
            let memory = memory.clone();
            local.spawn(async move {
                if let Err(error) = client
                    .upload(upload.unwrap(), dialer, upload_reader, &session, memory)
                    .await
                {
                    let _ = errors.send(error).await;
                } else {
                    finished.cancel();
                }
            });
            Body::Empty
        };
        // Packet-up has no upload FIN on the wire. Bound its idle download-only tail.
        let linger = async {
            if self.mode != XhttpMode::PacketUp {
                std::future::pending::<()>().await;
            }
            upload_finished.cancelled().await;
            download_activity
                .idle(
                    tokio::time::Instant::now(),
                    Duration::from_secs(self.config.download_idle_timeout_secs),
                    std::future::pending::<()>(),
                )
                .await
        };
        tokio::pin!(linger);
        let request = self.request(&session.id, None, self.mode == XhttpMode::StreamOne, body)?;
        let response = tokio::select! {
            Some(_error) = error_receiver.recv() => return Err(_error),
            _ = local.cancel.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
            _result = &mut linger => return _result,
            _result = download.request(self, request, memory, &local, false) => _result?,
        };
        if response.status() != StatusCode::OK {
            return Err(io::Error::other(format!(
                "XHTTP download status {}",
                response.status()
            )));
        }
        let mut body = response.into_body();
        body.activity = Some(download_activity.clone());
        tokio::select! {
            biased;
            _result = body.forward_to(download_writer) => _result?,
            _error = download.carrier.failed() => return Err(_error),
            Some(_error) = error_receiver.recv() => return Err(_error),
            _ = local.cancel.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
            _result = &mut linger => return _result,
        }
        download_writer.shutdown().await?;
        tokio::select! {
            biased;
            Some(_error) = error_receiver.recv() => Err(_error),
            _ = local.cancel.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
            _ = local.wait() => Ok(()),
        }
    }

    async fn upload(
        &self,
        lane: Lease,
        dialer: Arc<dyn CarrierDialer>,
        reader: Reader,
        session: &Session,
        memory: Memory,
    ) -> io::Result<()> {
        let tasks = Tasks::new();
        if self.mode == XhttpMode::PacketUp {
            return self
                .packets(lane, dialer, reader, session, memory, &tasks)
                .await;
        }
        let request = self.request(&session.id, None, true, Body::stream(reader))?;
        let mut upload = lane;
        upload.logical.used_request();
        let response = upload.request(self, request, memory, &tasks, false).await?;
        if response.status() != StatusCode::OK {
            return Err(io::Error::other(format!(
                "XHTTP upload status {}",
                response.status()
            )));
        }
        let mut body = response.into_body();
        let mut buffer = [0; 4096];
        while body.read(&mut buffer).await? != 0 {}
        tokio::select! {
            biased;
            _error = upload.carrier.failed() => Err(_error),
            _ = tasks.cancel.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
            _ = tasks.wait() => Ok(()),
        }
    }

    fn header_timeout(&self) -> Duration {
        Duration::from_secs(self.config.limits.response_header_timeout_secs)
    }

    fn request(
        &self,
        session: &str,
        sequence: Option<u64>,
        upload: bool,
        body: Body,
    ) -> io::Result<Request<Body>> {
        let download = self.download.as_ref().filter(|_| !upload);
        let target = match download {
            Some(download) => {
                let settings = self
                    .config
                    .download_settings
                    .as_ref()
                    .expect("configured XHTTP download");
                let (padding, padding_bytes) = settings.padding(&self.config);
                RequestTarget {
                    path: &download.path,
                    authority: &download.authority,
                    headers: &download.headers,
                    metadata: settings.metadata(&self.config),
                    padding,
                    padding_bytes,
                }
            }
            None => RequestTarget {
                path: &self.path,
                authority: &self.authority,
                headers: &self.config.headers,
                metadata: self.config.metadata(),
                padding: &self.config.padding,
                padding_bytes: &self.config.x_padding_bytes,
            },
        };
        let carrier = download.and_then(|download| download.carrier.as_ref());
        let version = carrier.map_or(self.version, |carrier| carrier.version);
        let security = carrier.map_or(&self.security, |carrier| &carrier.security);
        let mut request = wire::request(
            &self.config,
            target,
            version == XhttpVersion::H3 || !matches!(security, Security::Plain),
            session,
            sequence,
            upload,
        )?
        .map(|_| body);
        if version == XhttpVersion::H1 && sequence.is_none() {
            request
                .headers_mut()
                .insert("connection", http::HeaderValue::from_static("close"));
        }
        Ok(request)
    }

    fn packet_request(
        &self,
        session: &str,
        sequence: u64,
        chunks: Vec<super::stream::Allocation>,
        size: usize,
    ) -> io::Result<Request<Body>> {
        let uplink = &self.config.uplink;
        if !uplink.uplink_data_placement.includes_body() {
            let mut request = self.request(session, Some(sequence), true, Body::Empty)?;
            let mut data = Vec::with_capacity(size);
            for chunk in chunks {
                data.extend_from_slice(&chunk.into_bytes());
            }
            wire::uplink::write(uplink, request.headers_mut(), &data)?;
            return Ok(request);
        }
        let mut request = self.request(
            session,
            Some(sequence),
            true,
            Body::Chunks(chunks.into_iter().map(|chunk| chunk.into_bytes()).collect()),
        )?;
        request
            .headers_mut()
            .insert(http::header::CONTENT_LENGTH, size.into());
        Ok(request)
    }

    async fn packets(
        &self,
        lane: Lease,
        dialer: Arc<dyn CarrierDialer>,
        mut reader: Reader,
        session: &Session,
        memory: Memory,
        tasks: &Tasks,
    ) -> io::Result<()> {
        let mut max_packet_bytes = wire::sample(
            self.config
                .sc_max_each_post_bytes
                .bounds((1_000_000, 1_000_000), false)?,
        ) as usize;
        if !self.config.uplink.uplink_data_placement.includes_body() {
            // Leave room in the default 8 KiB header budget for metadata and base64 expansion.
            max_packet_bytes = max_packet_bytes.min(4096);
        }
        // With a shared byte cap, staging can consume space needed by a download before its ACK.
        let h1_lookahead =
            self.version == XhttpVersion::H1 && self.config.limits.session_byte_limit().is_none();
        let concurrency = if self.version == XhttpVersion::H1 {
            1
        } else {
            // The download leg retains one request slot for the logical session.
            self.config
                .limits
                .session_request_limit()
                .map_or(usize::MAX, |limit| limit - 1)
        };
        let mut logical = lane.logical.clone();
        let mut queue = PacketQueue::new(lane, h1_lookahead);
        let unacknowledged = Arc::new(Budget::new(self.config.limits.session_byte_limit()));
        let mut sequence = 0u64;
        let pipeline = self.config.packet_pipeline_depth as u64;
        loop {
            let event = queue
                .event(&mut reader, sequence, concurrency, pipeline)
                .await?;
            match event {
                Event::Allocated(data) => {
                    let (chunks, size) = queue.stage(&mut reader, data, max_packet_bytes).await?;
                    if self.version == XhttpVersion::H1 {
                        queue.drain().await?;
                    }
                    queue.pace().await?;
                    let request_permit = queue.request_credit(&self.requests).await?;
                    // Logical credits bound peer backlog without retaining sent allocations.
                    let byte_permit = queue.byte_credit(&unacknowledged, size).await?;
                    logical = self.xmux.packet_client(dialer.route_key(), &logical);
                    let upload = queue.take_lane(self.packet_lane(&dialer, &logical)).await?;
                    let mut request = self.packet_request(&session.id, sequence, chunks, size)?;
                    let (written, uploaded) = UploadSignal::channel();
                    request.extensions_mut().insert(written);
                    let interval = Duration::from_millis(wire::sample(
                        self.config
                            .sc_min_posts_interval_ms
                            .bounds((30, 30), false)?,
                    ) as u64);
                    let memory = memory.clone();
                    let dialer = dialer.clone();
                    let packet_client = logical.clone();
                    queue
                        .send(
                            async move {
                                let _request_permit = request_permit;
                                let _byte_permit = byte_permit;
                                let lane = self
                                    .send_packet(
                                        upload,
                                        &dialer,
                                        &packet_client,
                                        request,
                                        memory,
                                        tasks,
                                    )
                                    .await?;
                                Ok((lane, sequence))
                            },
                            interval,
                            uploaded,
                        )
                        .await?;
                    sequence = sequence
                        .checked_add(1)
                        .ok_or_else(|| io::Error::other("XHTTP sequence exhausted"))?;
                }
                Event::Flush(ack) => {
                    let _ = ack.send(());
                }
                Event::Drain(ack) => {
                    queue.drain().await?;
                    self.return_h1_upload(&mut queue, &dialer);
                    let _ = ack.send(());
                }
                Event::Finish => {
                    queue.drain().await?;
                    self.return_h1_upload(&mut queue, &dialer);
                    return Ok(());
                }
                Event::Error(error) => return Err(error),
                Event::Data(_) => unreachable!("the public upload writer emits owned allocations"),
            }
        }
    }

    fn return_h1_upload(
        &self,
        queue: &mut PacketQueue<impl Future<Output = io::Result<(Lease, u64)>>>,
        dialer: &Arc<dyn CarrierDialer>,
    ) {
        if self.version == XhttpVersion::H1
            && let Some(lane) = queue.take_idle()
        {
            self.h1.put(dialer.clone(), lane);
        }
    }

    async fn send_packet(
        &self,
        lane: Lease,
        dialer: &Arc<dyn CarrierDialer>,
        logical: &Arc<xmux::Reuse>,
        request: Request<Body>,
        memory: Memory,
        tasks: &Tasks,
    ) -> io::Result<Lease> {
        let mut lane = self.packet_send_lane(lane, dialer, logical).await?;
        let response = lane.request(self, request, memory, tasks, true).await?;
        if response.into_body().read(&mut [0; 1]).await? != 0 {
            return Err(io::Error::other("nonempty XHTTP packet acknowledgement"));
        }
        Ok(lane)
    }

    async fn packet_send_lane(
        &self,
        mut lane: Lease,
        dialer: &Arc<dyn CarrierDialer>,
        logical: &Arc<xmux::Reuse>,
    ) -> io::Result<Lease> {
        let rotate = !Arc::ptr_eq(&lane.logical, logical);
        if self.version == XhttpVersion::H1 {
            if rotate {
                lane.logical = logical.clone();
                if let Some(cached) = self.h1.take(dialer.route_key(), logical) {
                    return Ok(cached);
                }
            }
            if rotate || lane.carrier.closed() {
                drop(lane.carrier);
                lane.carrier = self.dial(dialer, false).await?;
            }
            return Ok(lane);
        }
        if rotate {
            drop(lane);
            lane = self.packet_lane(dialer, logical).await?;
        }
        if lane.reservation.is_some() && !lane.carrier.closed() {
            return Ok(lane);
        }
        if let Ok(Some(reservation)) = lane.carrier.try_reserve() {
            lane.reservation = Some(reservation);
            return Ok(lane);
        }
        let gate = self.route_gate(dialer.route_key());
        let _allocation = gate.lock().await;
        if lane.carrier.closed() {
            drop(lane);
            return self
                .lease_leg(dialer, false, false, LogicalClient::Selected(logical))
                .await;
        }
        // Another session may own this carrier's credit. The request is still unsent.
        Ok(self
            .lease_leg(dialer, false, false, LogicalClient::Selected(logical))
            .await
            .unwrap_or(lane))
    }

    async fn packet_lane(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        logical: &Arc<xmux::Reuse>,
    ) -> io::Result<Lease> {
        if self.version == XhttpVersion::H1 {
            let (permit, cached) = self.h1.reserve(1, Some((dialer.route_key(), logical)))?;
            if let Some(cached) = cached {
                return Ok(cached);
            }
            return self.h1_lease(dialer, false, permit, logical.clone()).await;
        }
        let gate = self.route_gate(dialer.route_key());
        let _allocation = gate.lock().await;
        self.lease_leg(dialer, false, false, LogicalClient::Selected(logical))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_can_override_padding_and_session_placement() {
        let config = crate::config::test_support::from_json(serde_json::json!({
            "path":"/x", "mode":"packet-up", "protocol":{"type":"socks"},
            "download_settings": {
                "address":"127.0.0.1:9001", "sessionIDPlacement":"header", "sessionIDKey":"down-session",
                "seqPlacement":"query", "xPaddingBytes":128,
                "padding":{"xPaddingObfsMode":true,"xPaddingPlacement":"cookie","xPaddingKey":"down-pad"}
            }
        })).unwrap();
        let client = Client::new(
            config,
            NetLocation::from_str("127.0.0.1:9000", None).unwrap(),
            "localhost".into(),
            XhttpVersion::H1,
            XhttpMode::PacketUp,
            Security::Plain,
            &crate::resources::test_support::new_scope(Default::default()),
        )
        .unwrap();
        let receive = client.request("session", None, false, Body::Empty).unwrap();
        assert_eq!(receive.uri().path(), "/x");
        assert_eq!(receive.headers()["down-session"], "session");
        assert_eq!(
            receive.headers()["cookie"],
            format!("down-pad={}", "X".repeat(128))
        );
        let send = client
            .request("session", Some(1), true, Body::Empty)
            .unwrap();
        assert_eq!(send.uri().path(), "/x/session/1");
        assert!(send.headers().contains_key("referer"));
    }
    use rustls::NamedGroup;
    use serde_json::json;

    #[test]
    fn sudoku_mask_carriers_preserve_security_scheme_and_disabled_sni() {
        let resolver: Arc<dyn crate::resolver::Resolver> =
            Arc::new(crate::resolver::NativeResolver::new());
        let xhttp = json!({"type":"xhttp","protocol":{"type":"socks"}});
        let mask = |protocol| json!({"type":"sudoku_mask","protocol":protocol});
        for (protocol, secure, count) in [
            (mask(xhttp.clone()), false, 1),
            (mask(mask(xhttp.clone())), false, 2),
            (mask(json!({"type":"tls","protocol":xhttp})), true, 1),
            (mask(mask(json!({"type":"tls","protocol":xhttp}))), true, 2),
        ] {
            let config = crate::config::test_support::from_json(
                json!({"address":"origin.example:443","protocol":protocol}),
            )
            .unwrap();
            let (client, _) = super::super::connector::build(
                &config,
                resolver.clone(),
                &crate::resources::test_support::new_scope(Default::default()),
            )
            .unwrap()
            .unwrap();
            assert_eq!(client.masks.len(), count);
            let request = client.request("session", None, false, Body::Empty).unwrap();
            assert_eq!(
                request.uri().scheme_str(),
                Some(if secure { "https" } else { "http" })
            );
            if let Security::Tls { name, .. } = &client.security {
                assert_eq!(name.to_str(), "origin.example");
            }
        }
        let config = crate::config::test_support::from_json(
            json!({"address":"origin.example:443","protocol":mask(json!({
            "type":"tls","sni_hostname":null,"protocol":xhttp}))}),
        )
        .unwrap();
        let (client, _) = super::super::connector::build(
            &config,
            resolver,
            &crate::resources::test_support::new_scope(Default::default()),
        )
        .unwrap()
        .unwrap();
        let Security::Tls { config, .. } = &client.security else {
            panic!("expected TLS")
        };
        assert!(!config.enable_sni);
    }

    #[test]
    fn default_client_admission_is_uncapped() {
        let config =
            crate::config::test_support::from_json(json!({"protocol": {"type": "socks"}})).unwrap();
        let client = Client::new(
            config,
            NetLocation::from_str("localhost:443", None).unwrap(),
            "localhost".into(),
            XhttpVersion::H2,
            XhttpMode::PacketUp,
            Security::Plain,
            &crate::resources::test_support::new_scope(Default::default()),
        )
        .unwrap();
        for (budget, count) in [
            (&client.admission, 1025),
            (&client.pending, 257),
            (&client.requests, 4097),
            (&client.memory, 64 * 1024 * 1024 + 1),
        ] {
            assert_eq!(budget.limit(), None);
            let permit = budget.acquire(count).unwrap();
            assert_eq!(budget.snapshot().active, count);
            drop(permit);
            assert_eq!(budget.snapshot().active, 0);
        }
    }

    struct QuicDialer {
        carriers:
            parking_lot::Mutex<std::collections::VecDeque<crate::tcp::carrier_dialer::QuicCarrier>>,
        key: RouteKey,
        opens: std::sync::atomic::AtomicUsize,
    }
    impl std::fmt::Debug for QuicDialer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("QuicDialer").finish_non_exhaustive()
        }
    }
    #[async_trait::async_trait]
    impl CarrierDialer for QuicDialer {
        fn route_key(&self) -> &RouteKey {
            &self.key
        }
        async fn open_stream(&self) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
            unreachable!()
        }
        async fn open_quic(&self) -> io::Result<crate::tcp::carrier_dialer::QuicCarrier> {
            self.opens
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(self
                .carriers
                .lock()
                .pop_front()
                .expect("unexpected additional dial"))
        }
    }

    #[tokio::test]
    async fn one_xmux_client_can_use_multiple_saturated_quic_carriers() {
        let peers = Tasks::new();
        let mut outgoing = std::collections::VecDeque::new();
        let mut endpoints = Vec::new();
        for _ in 0..3 {
            let (client, server, endpoint) = super::super::lifecycle_tests::quic_pair(1).await;
            outgoing.push_back(client);
            endpoints.push(endpoint);
            peers.spawn(async move {
                let mut driver: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
                    .build(h3_quinn::Connection::new(server))
                    .await
                    .unwrap();
                while let Ok(Some(_)) = driver.accept().await {}
            });
        }
        let config = crate::config::test_support::from_json(json!({
            "xmux": {"maxConnections": 1, "cMaxReuseTimes": 1},
            "protocol": {"type": "socks"}
        }))
        .unwrap();
        let client = Client::new(
            config,
            NetLocation::from_str("localhost:443", None).unwrap(),
            "localhost".into(),
            XhttpVersion::H3,
            XhttpMode::PacketUp,
            Security::Plain,
            &crate::resources::test_support::new_scope(Default::default()),
        )
        .unwrap();
        let route: Arc<dyn CarrierDialer> = Arc::new(QuicDialer {
            carriers: parking_lot::Mutex::new(outgoing),
            key: RouteKey(vec![1]),
            opens: std::sync::atomic::AtomicUsize::new(0),
        });
        let marker = Arc::new(());
        tokio::time::timeout(Duration::from_secs(5), async {
            let receive = client
                .lease_leg(&route, false, false, LogicalClient::Initial(Some(&marker)))
                .await
                .unwrap();
            let send = client
                .lease_leg(&route, false, false, LogicalClient::Initial(Some(&marker)))
                .await
                .unwrap();
            assert!(Arc::ptr_eq(&receive.logical, &send.logical));
            assert!(!Arc::ptr_eq(&receive.carrier, &send.carrier));
            let replacement = client
                .lease_leg(
                    &route,
                    false,
                    false,
                    LogicalClient::Initial(Some(&Arc::new(()))),
                )
                .await
                .unwrap();
            assert!(!Arc::ptr_eq(&receive.logical, &replacement.logical));
            assert!(!receive.carrier.closed());
            assert!(!send.carrier.closed());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h3_initial_reservation_is_counted_before_pool_reuse() {
        for exhausted in [false, true] {
            let (outgoing, incoming, _endpoint) = super::super::lifecycle_tests::quic_pair(1).await;
            let occupied = if exhausted {
                Some(outgoing.connection.open_bi().await.unwrap())
            } else {
                None
            };
            let peer = Tasks::new();
            peer.spawn(async move {
                let mut driver: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
                    .build(h3_quinn::Connection::new(incoming))
                    .await
                    .unwrap();
                while let Ok(Some(_)) = driver.accept().await {}
            });
            let config = crate::config::test_support::from_json(json!({
                "pool":{"max_connections":1},"protocol":{"type":"socks"}
            }))
            .unwrap();
            let client = Client::new(
                config,
                NetLocation::from_str("localhost:443", None).unwrap(),
                "localhost".into(),
                XhttpVersion::H3,
                XhttpMode::StreamOne,
                Security::Plain,
                &crate::resources::test_support::new_scope(Default::default()),
            )
            .unwrap();
            let dialer: Arc<dyn CarrierDialer> = Arc::new(QuicDialer {
                carriers: parking_lot::Mutex::new([outgoing].into()),
                key: RouteKey(vec![1]),
                opens: std::sync::atomic::AtomicUsize::new(0),
            });
            let initialized = client.lease(&dialer, true).await;
            if exhausted {
                assert!(initialized.is_err());
                assert!(client.slots.lock().is_empty());
            } else {
                let lane = initialized.unwrap();
                assert!(lane.reservation.is_some());
                assert!(client.lease(&dialer, true).await.is_err());
                let slots = client.slots.lock();
                assert_eq!(slots.len(), 1);
                assert_eq!(slots[0].active(), 1);
                assert!(Arc::ptr_eq(slots[0].carrier.get().unwrap(), &lane.carrier));
            }
            drop(occupied);
        }
    }

    #[tokio::test]
    async fn h3_retired_packet_lane_releases_its_slot_before_replacement() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut endpoints = Vec::new();
            let mut carriers = std::collections::VecDeque::new();
            let peer = Tasks::new();
            let (seen, mut received) = tokio::sync::mpsc::channel(2);
            for index in 0..3 {
                let (outgoing, incoming, endpoint) =
                    super::super::lifecycle_tests::quic_pair(1).await;
                carriers.push_back(outgoing);
                endpoints.push(endpoint);
                let seen = seen.clone();
                peer.spawn(async move {
                    let mut driver: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
                        .build(h3_quinn::Connection::new(incoming))
                        .await
                        .unwrap();
                    while let Ok(Some(resolver)) = driver.accept().await {
                        let (request, mut stream) = resolver.resolve_request().await.unwrap();
                        let mut body = Vec::new();
                        while let Some(mut data) = stream.recv_data().await.unwrap() {
                            use bytes::Buf;
                            while data.has_remaining() {
                                body.extend_from_slice(data.chunk());
                                let len = data.chunk().len();
                                data.advance(len);
                            }
                        }
                        stream.send_response(http::Response::new(())).await.unwrap();
                        stream.finish().await.unwrap();
                        drop(stream);
                        seen.send((index, request.uri().path().to_owned(), body))
                            .await
                            .unwrap();
                        if index == 1 {
                            driver.shutdown(0).await.unwrap();
                        }
                    }
                    std::future::pending::<()>().await;
                });
            }
            let dialer = Arc::new(QuicDialer {
                carriers: parking_lot::Mutex::new(carriers),
                key: RouteKey(vec![1]),
                opens: std::sync::atomic::AtomicUsize::new(0),
            });
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let config = crate::config::test_support::from_json(json!({
                "sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                "pool":{"max_connections":2},"protocol":{"type":"socks"}
            }))
            .unwrap();
            let client = Arc::new(
                Client::new(
                    config,
                    NetLocation::from_str("localhost:443", None).unwrap(),
                    "localhost".into(),
                    XhttpVersion::H3,
                    XhttpMode::PacketUp,
                    Security::Plain,
                    &crate::resources::test_support::new_scope(Default::default()),
                )
                .unwrap(),
            );
            let download = client.lease(&route, true).await.unwrap();
            let upload = client.lease(&route, false).await.unwrap();
            let retired = Arc::downgrade(&upload.carrier);
            let memory = Memory::new(client.memory.clone(), Some(65536));
            let (mut writer, reader) = pipe(memory.clone());
            let tasks = Tasks::new();
            let session = Session {
                id: "session".into(),
                marker: Arc::new(()),
            };
            let (result, ()) = tokio::join!(
                client.packets(upload, route, reader, &session, memory, &tasks),
                async {
                    writer.write_all(b"a").await.unwrap();
                    assert_eq!(
                        received.recv().await.unwrap(),
                        (1, "/session/0".into(), b"a".to_vec())
                    );
                    while retired.upgrade().is_some_and(|carrier| !carrier.closed()) {
                        tokio::task::yield_now().await;
                    }
                    writer.write_all(b"b").await.unwrap();
                    writer.shutdown().await.unwrap();
                    assert_eq!(
                        received.recv().await.unwrap(),
                        (2, "/session/1".into(), b"b".to_vec())
                    );
                }
            );
            result.unwrap();
            assert_eq!(dialer.opens.load(std::sync::atomic::Ordering::Relaxed), 3);
            assert_eq!(client.slots.lock().len(), 2);
            assert!(!download.carrier.closed());
        })
        .await
        .unwrap();
    }

    #[derive(Debug)]
    enum OutboundTlsTestCarrier {
        Ordinary(crate::tcp::proxy_connector_impl::ProxyConnectorImpl),
        Xhttp(Arc<Client>),
    }

    impl OutboundTlsTestCarrier {
        fn build(
            xhttp: bool,
            endpoint: &str,
            verify: bool,
            fingerprint: &str,
            factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
        ) -> io::Result<Self> {
            let mut protocol = json!({
                "type": "tls",
                "sni_hostname": null,
                "verify": verify,
                "server_fingerprints": [fingerprint],
                "protocol": {"type": "noop"}
            });
            if xhttp {
                protocol["protocol"] = json!({
                    "type": "xhttp", "http_version": "h2", "mode": "stream-one",
                    "protocol": {"type": "socks"}
                });
            } else {
                protocol["alpn_protocols"] = json!(["http/1.1"]);
            }
            let config = crate::config::test_support::from_json(json!({
                "address": endpoint,
                "protocol": protocol
            }))
            .unwrap();
            let resolver = Arc::new(crate::resolver::NativeResolver::new());
            if xhttp {
                super::super::connector::build_for_workers(&config, resolver, factory)
                    .map(|carrier| Self::Xhttp(carrier.expect("XHTTP transport").0))
            } else {
                crate::tcp::proxy_connector_impl::ProxyConnectorImpl::from_config_for_workers(
                    config, resolver, factory,
                )
                .map(|carrier| Self::Ordinary(carrier.expect("ordinary TLS transport")))
            }
        }

        async fn open(
            &self,
            stream: tokio::io::DuplexStream,
        ) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
            use crate::tcp::proxy_connector::ProxyConnector;

            match self {
                Self::Ordinary(connector) => {
                    let target = NetLocation::from_str("target.test:80", None)
                        .unwrap()
                        .into();
                    connector
                        .setup_tcp_stream(Box::new(stream), &target)
                        .await
                        .map(|setup| setup.client_stream)
                }
                Self::Xhttp(client) => {
                    let dialer: Arc<dyn CarrierDialer> = Arc::new(OneShotTlsCarrier {
                        route: RouteKey(vec![]),
                        stream: parking_lot::Mutex::new(Some(stream)),
                    });
                    assert_eq!(client.version, XhttpVersion::H2);
                    client.open_tcp(&dialer, None, client.version).await
                }
            }
        }
    }

    #[derive(Debug)]
    struct OneShotTlsCarrier {
        route: RouteKey,
        stream: parking_lot::Mutex<Option<tokio::io::DuplexStream>>,
    }

    #[async_trait::async_trait]
    impl CarrierDialer for OneShotTlsCarrier {
        fn route_key(&self) -> &RouteKey {
            &self.route
        }

        async fn open_stream(&self) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
            Ok(Box::new(
                self.stream.lock().take().expect("single TLS dial"),
            ))
        }
    }

    #[tokio::test]
    async fn outbound_tls_factory_preserves_scoped_roots_pins_name_and_carrier_alpn() {
        use crate::{
            clock::RuntimeClock, rustls_config_util::ClientTls, socket_util::EgressSockets,
            tcp::chain_builder::ClientTransportFactory, thread_util::WorkerCount,
        };

        let certificate = rcgen::generate_simple_self_signed(vec!["peer.test".into()]).unwrap();
        let mut unrelated = rcgen::CertificateParams::new(vec!["unrelated.test".into()]).unwrap();
        unrelated
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Unrelated runtime root");
        let unrelated = unrelated
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        let roots = |cert: &rustls::pki_types::CertificateDer<'_>| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.clone()).unwrap();
            Arc::new(roots)
        };
        let trusted = roots(certificate.cert.der());
        let untrusted = roots(unrelated.der());
        let digest =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, certificate.cert.der().as_ref());
        let pin: String = digest
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let wrong_pin = "00".repeat(32);
        assert_ne!(pin, wrong_pin);

        let mut server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(
                    certificate.signing_key.serialize_der(),
                )
                .into(),
            )
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let resources = crate::resources::test_support::new_scope(Default::default());
        let clock = Arc::new(RuntimeClock::default());
        let cases = [
            ("peer.test:443", &trusted, pin.as_str(), None),
            (
                "peer.test:443",
                &untrusted,
                pin.as_str(),
                Some("UnknownIssuer"),
            ),
            (
                "peer.test:443",
                &trusted,
                wrong_pin.as_str(),
                Some("unknown server fingerprint"),
            ),
            (
                "wrong.test:443",
                &trusted,
                pin.as_str(),
                Some("NotValidForName"),
            ),
        ];

        tokio::time::timeout(Duration::from_secs(5), async {
            for (xhttp, expected_alpn) in [(false, b"http/1.1".as_slice()), (true, b"h2")] {
                // Construct all trust contexts before opening a connection.
                let carriers = cases.map(|(endpoint, roots, pin, cause)| {
                    let factory = ClientTransportFactory::with_client_tls(
                        &resources,
                        WorkerCount::STANDALONE,
                        ClientTls::new(&clock, Some(roots)),
                        &EgressSockets::Standalone,
                    );
                    let carrier =
                        OutboundTlsTestCarrier::build(xhttp, endpoint, true, pin, &factory)
                            .unwrap();
                    (carrier, cause)
                });

                for (carrier, cause) in carriers {
                    let (client, peer) = tokio::io::duplex(16384);
                    let (client, peer) = tokio::join!(carrier.open(client), acceptor.accept(peer));
                    if let Some(cause) = cause {
                        let error = client
                            .err()
                            .unwrap_or_else(|| panic!("xhttp={xhttp}: accepted despite {cause}"));
                        assert_eq!(
                            error.kind(),
                            io::ErrorKind::InvalidData,
                            "xhttp={xhttp}: {error}"
                        );
                        assert!(error.to_string().contains(cause), "xhttp={xhttp}: {error}");
                        assert!(peer.is_err());
                    } else {
                        let _client =
                            client.unwrap_or_else(|error| panic!("xhttp={xhttp}: {error}"));
                        let peer = peer.unwrap();
                        let (_, tls) = peer.get_ref();
                        assert_eq!(tls.server_name(), None, "xhttp={xhttp}");
                        assert_eq!(tls.alpn_protocol(), Some(expected_alpn), "xhttp={xhttp}");
                    }
                }
            }
        })
        .await
        .expect("local outbound TLS handshake did not finish");
    }

    #[test]
    fn outbound_tls_factory_rejects_empty_webpki_roots_but_allows_pin_only() {
        use crate::{
            clock::RuntimeClock, rustls_config_util::ClientTls, socket_util::EgressSockets,
            tcp::chain_builder::ClientTransportFactory, thread_util::WorkerCount,
        };

        let resources = crate::resources::test_support::new_scope(Default::default());
        let clock = Arc::new(RuntimeClock::default());
        let roots = Arc::new(rustls::RootCertStore::empty());
        let factory = ClientTransportFactory::with_client_tls(
            &resources,
            WorkerCount::STANDALONE,
            ClientTls::new(&clock, Some(&roots)),
            &EgressSockets::Standalone,
        );
        let pin = "01".repeat(32);
        for xhttp in [false, true] {
            let error = OutboundTlsTestCarrier::build(xhttp, "peer.test:443", true, &pin, &factory)
                .expect_err("WebPKI needs a trust anchor");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "xhttp={xhttp}");
            OutboundTlsTestCarrier::build(xhttp, "peer.test:443", false, &pin, &factory)
                .unwrap_or_else(|error| panic!("xhttp={xhttp}: pin-only setup failed: {error}"));
        }
    }

    #[test]
    fn tls_connector_preserves_key_exchange_policy() {
        let resolver = Arc::new(crate::resolver::NativeResolver::new());
        for (groups, expected) in [
            (json!(["X25519"]), vec![NamedGroup::X25519]),
            (json!(["X25519MLKEM768"]), vec![NamedGroup::X25519MLKEM768]),
            (
                json!(["SecP256r1MLKEM768", "X25519"]),
                vec![NamedGroup::secp256r1MLKEM768, NamedGroup::X25519],
            ),
        ] {
            for (version, alpn) in [("h1", b"http/1.1".as_slice()), ("h2", b"h2")] {
                let config = crate::config::test_support::from_json(json!({
                    "address":"localhost:443", "protocol":{
                        "type":"tls", "verify":false, "key_exchange_groups":groups,
                        "protocol":{"type":"xhttp", "http_version":version,
                            "protocol":{"type":"socks"}}
                    }
                }))
                .unwrap();
                let (client, _) = super::super::connector::build(
                    &config,
                    resolver.clone(),
                    &crate::resources::test_support::new_scope(Default::default()),
                )
                .unwrap()
                .unwrap();
                let Security::Tls { config, .. } = &client.security else {
                    panic!("expected TLS carrier");
                };
                assert_eq!(
                    config
                        .crypto_provider()
                        .kx_groups
                        .iter()
                        .map(|g| g.name())
                        .collect::<Vec<_>>(),
                    expected
                );
                assert_eq!(config.alpn_protocols, [alpn]);
            }
        }
    }
}
