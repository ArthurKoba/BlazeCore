use std::future::{Future, poll_fn};
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Instant;

use parking_lot::Mutex;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio_util::sync::{CancellationToken, ReusableBoxFuture};

use super::socks_udp::{associate, control_failure, packet_header};
use super::traffic::TrafficCounter;
use super::{Phase, ProbeProgress};
use crate::address::NetLocation;
use crate::control::probes::{BodySampling, HttpSample, HttpSampleEvent};
use crate::sniff::QuicVersion;
use crate::socks5_udp_relay::parse_socks5_udp_packet;

const MAX_QUIC_PAYLOAD: u16 = 1452;
const MAX_SOCKS_HEADER: usize = 262;

pub(super) async fn sample(
    proxy: SocketAddr,
    target: &NetLocation,
    url: &url::Url,
    tls: &rustls::ClientConfig,
    sampling: BodySampling<'_>,
    progress: &mut ProbeProgress,
) -> io::Result<HttpSample> {
    let (mut control, udp, bind_ip) = associate(proxy, &progress.traffic, || {
        progress.phase = Phase::SocksHandshake;
    })
    .await?;
    // Quinn sends to one logical peer. Only the SOCKS header selects the real destination.
    let socket = SocksSocket {
        udp: Arc::new(udp),
        header: packet_header(target)?,
        peer: SocketAddr::new(bind_ip, target.port()),
        traffic: progress.traffic.clone(),
    };
    progress.phase = Phase::QuicHandshake;
    let peer = socket.peer;
    // Drop the driver scope before the control socket can release the SOCKS relay.
    let drivers = SocksDriverScope::default();
    let endpoint = probe_endpoint(
        Arc::new(socket),
        QuicVersion::V1,
        Arc::new(drivers.0.clone()),
    )?;
    let exchange = sample_with_endpoint(
        endpoint,
        peer,
        url,
        tls,
        QuicVersion::V1,
        sampling,
        |event| match event {
            HttpSampleEvent::Request => progress.phase = Phase::HttpHeaders,
            HttpSampleEvent::Response(status) => progress.status = Some(status),
            HttpSampleEvent::Body => progress.phase = Phase::HttpBody,
            HttpSampleEvent::TlsHandshake => unreachable!("HTTP/3 handles TLS within QUIC"),
        },
    );
    tokio::select! {
        biased;
        // Prefer an already completed attempt when both futures are ready.
        _result = exchange => _result,
        _error = control_failure(&mut control) => Err(_error),
    }
}

pub(crate) async fn sample_quic_socket(
    socket: Arc<dyn AsyncUdpSocket>,
    peer: SocketAddr,
    url: &url::Url,
    tls: &rustls::ClientConfig,
    version: QuicVersion,
    sampling: BodySampling<'_>,
    observe: impl FnMut(HttpSampleEvent),
) -> io::Result<HttpSample> {
    let endpoint = probe_endpoint(socket, version, Arc::new(quinn::TokioRuntime))?;
    sample_with_endpoint(endpoint, peer, url, tls, version, sampling, observe).await
}

fn probe_endpoint(
    socket: Arc<dyn AsyncUdpSocket>,
    version: QuicVersion,
    runtime: Arc<dyn Runtime>,
) -> io::Result<ProbeEndpoint> {
    let mut config = quinn::EndpointConfig::default();
    config
        .max_udp_payload_size(MAX_QUIC_PAYLOAD)
        .map_err(io::Error::other)?;
    if version == QuicVersion::V2 {
        config.supported_versions(vec![version.wire()]);
    }
    quinn::Endpoint::new_with_abstract_socket(config, None, socket, runtime).map(ProbeEndpoint)
}

async fn sample_with_endpoint(
    endpoint: ProbeEndpoint,
    peer: SocketAddr,
    url: &url::Url,
    tls: &rustls::ClientConfig,
    version: QuicVersion,
    sampling: BodySampling<'_>,
    observe: impl FnMut(HttpSampleEvent),
) -> io::Result<HttpSample> {
    let mut tls = tls.clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(io::Error::other)?,
    ));
    config.version(version.wire());
    let mut transport = quinn::TransportConfig::default();
    transport.mtu_discovery_config(None);
    config.transport_config(Arc::new(transport));
    let host = url
        .host_str()
        .expect("validated HTTPS host")
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    let connection = endpoint
        .0
        .connect_with(config, peer, host)
        .map_err(io::Error::other)?
        .await
        .map_err(io::Error::other)?;
    request_sample(connection, url, sampling, observe).await
}

struct ProbeEndpoint(quinn::Endpoint);

impl Drop for ProbeEndpoint {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"");
    }
}

#[derive(Default)]
struct SocksDriverScope(SocksRuntime);

impl Drop for SocksDriverScope {
    fn drop(&mut self) {
        // Cancellation wakes idle drivers. The gate also fences any driver already
        // polling so the caller can immediately drop the TCP association afterward.
        let _poll = self.0.poll_gate.lock();
        self.0.stopped.cancel();
    }
}

#[derive(Clone, Debug, Default)]
struct SocksRuntime {
    poll_gate: Arc<Mutex<()>>,
    stopped: CancellationToken,
}

impl Runtime for SocksRuntime {
    fn new_timer(&self, deadline: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::TokioRuntime.new_timer(deadline)
    }

    fn spawn(&self, mut driver: Pin<Box<dyn Future<Output = ()> + Send>>) {
        let runtime = self.clone();
        tokio::spawn(async move {
            let drive = poll_fn(|cx| {
                let _poll = runtime.poll_gate.lock();
                if runtime.stopped.is_cancelled() {
                    Poll::Ready(())
                } else {
                    driver.as_mut().poll(cx)
                }
            });
            tokio::select! {
                biased;
                () = runtime.stopped.cancelled() => {},
                () = drive => {},
            }
        });
    }

    fn wrap_udp_socket(&self, socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        quinn::TokioRuntime.wrap_udp_socket(socket)
    }

    fn now(&self) -> Instant {
        quinn::TokioRuntime.now()
    }
}

async fn request_sample(
    connection: quinn::Connection,
    url: &url::Url,
    sampling: BodySampling<'_>,
    mut observe: impl FnMut(HttpSampleEvent),
) -> io::Result<HttpSample> {
    observe(HttpSampleEvent::Request);
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .map_err(io::Error::other)?;
    let request = http::Request::builder()
        .method(sampling.method())
        .uri(url.as_str());
    let request = sampling
        .request_headers(request)
        .body(())
        .map_err(io::Error::other)?;
    let response = async {
        let mut stream = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        stream.finish().await.map_err(io::Error::other)?;
        let response = loop {
            let response = stream.recv_response().await.map_err(io::Error::other)?;
            if !response.status().is_informational() {
                break response;
            }
            // Let the driver and attempt timeout run even when more headers are buffered.
            tokio::task::yield_now().await;
        };
        let status = response.status().as_u16();
        observe(HttpSampleEvent::Response(status));
        sampling.validate_response(response.status(), response.headers())?;
        let body_bytes = if let Some(mut sampler) = sampling.sampler() {
            observe(HttpSampleEvent::Body);
            Some(loop {
                let Some(data) = stream.recv_data().await.map_err(io::Error::other)? else {
                    break sampler.finish()?;
                };
                if let Some(count) = sampler.observe(data)? {
                    break count;
                }
            })
        } else {
            None
        };
        Ok(HttpSample { status, body_bytes })
    };
    tokio::pin!(response);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(result) = response.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        driver
            .poll_close(cx)
            .map(|error| Err(io::Error::other(error)))
    })
    .await
}

#[derive(Debug)]
struct SocksSocket {
    udp: Arc<UdpSocket>,
    header: Vec<u8>,
    peer: SocketAddr,
    traffic: TrafficCounter,
}

impl AsyncUdpSocket for SocksSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SendPoller {
            udp: self.udp.clone(),
            pending: ReusableBoxFuture::new(writable(self.udp.clone())),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.peer || transmit.segment_size.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected QUIC destination or segmentation",
            ));
        }
        let mut packet = Vec::with_capacity(self.header.len() + transmit.contents.len());
        packet.extend_from_slice(&self.header);
        packet.extend_from_slice(transmit.contents);
        self.traffic.try_udp_send(&self.udp, &packet)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut scratch = [0; MAX_QUIC_PAYLOAD as usize + MAX_SOCKS_HEADER + 1];
        for _ in 0..8 {
            let mut input = ReadBuf::new(&mut scratch);
            ready!(self.traffic.poll_udp_recv(&self.udp, cx, &mut input))?;
            let Ok((_, packet)) = parse_socks5_udp_packet(input.filled()) else {
                continue;
            };
            if packet.is_empty() || packet.len() > bufs[0].len() {
                continue;
            }
            bufs[0][..packet.len()].copy_from_slice(packet);
            meta[0] = RecvMeta {
                addr: self.peer,
                len: packet.len(),
                stride: packet.len(),
                ecn: None,
                dst_ip: Some(self.peer.ip()),
            };
            return Poll::Ready(Ok(1));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }
}

#[derive(Debug)]
struct SendPoller {
    udp: Arc<UdpSocket>,
    pending: ReusableBoxFuture<'static, io::Result<()>>,
}

async fn writable(udp: Arc<UdpSocket>) -> io::Result<()> {
    udp.writable().await
}

impl UdpPoller for SendPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The endpoint and its connection can wait on the shared socket independently.
        let result = self.pending.poll(cx);
        if result.is_ready() {
            let udp = self.udp.clone();
            self.pending.set(writable(udp));
        }
        result
    }
}
