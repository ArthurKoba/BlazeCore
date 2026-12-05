use std::future::poll_fn;
use std::io;
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use blazecore_domain::anti_dpi::{TcpInspectionLimit, TcpProtocol};
use rustls::server::Acceptor;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::{Instant, timeout_at};

use crate::rules::Protocol;

mod http;
pub(crate) use http::HttpHeadFields;
mod quic;
pub(crate) use quic::QuicVersion;
mod tls;
#[cfg(test)]
pub(crate) use tls::client_hello_sni;
pub(crate) use tls::{
    ClientHelloSni, HandshakeRecordPosition, TLS_RECORD_HEADER, TlsDnsLabelPositions,
    TlsExtensionPositions, client_hello_end, client_hello_layout, client_hello_record_cuts,
    client_hello_server_name, coalesce_client_hello, handshake_record_at, handshake_wire_offset,
    rewrite_client_hello_record_version,
};
pub(crate) mod udp;

pub(crate) const SNIFF_TIMEOUT: Duration = Duration::from_millis(300);
const MAX_INSPECTED_BYTES: usize = TcpInspectionLimit::MAX_BYTES as usize;
const INSPECTION_READ_SIZE: usize = 4096;
const TLS_RECORD_VERSION_END: usize = 3;

pub(crate) fn tcp_protocol(protocol: Option<Protocol>) -> Option<TcpProtocol> {
    match protocol {
        Some(Protocol::Tls) => Some(TcpProtocol::Tls),
        Some(Protocol::Http) => Some(TcpProtocol::Http),
        _ => None,
    }
}

pub(crate) struct SniffResult {
    pub hostname: Option<String>,
    pub protocol: Option<Protocol>,
    pub prefix: Vec<u8>,
    pub http_head_fields: Option<HttpHeadFields>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ValidatedTls {
    WithSni,
    WithoutSni,
}

impl SniffResult {
    pub(crate) fn validated_tls(&self) -> Option<ValidatedTls> {
        (self.protocol == Some(Protocol::Tls)).then_some(if self.hostname.is_some() {
            ValidatedTls::WithSni
        } else {
            ValidatedTls::WithoutSni
        })
    }
}

pub(crate) struct StreamProbe {
    prefix: Vec<u8>,
    max_bytes: usize,
    acceptor: Option<Box<Acceptor>>,
    fed: usize,
    finished: bool,
    hostname: Option<String>,
    protocol: Option<Protocol>,
    http_head_fields: Option<HttpHeadFields>,
    http: http::HttpProbe,
}

impl StreamProbe {
    pub fn from_prefix(prefix: Vec<u8>) -> Self {
        Self::from_prefix_with_limit(prefix, TcpInspectionLimit::default())
    }

    pub fn from_prefix_with_limit(prefix: Vec<u8>, limit: TcpInspectionLimit) -> Self {
        let mut probe = Self {
            prefix,
            max_bytes: limit.as_bytes() as usize,
            acceptor: None,
            fed: 0,
            finished: false,
            hostname: None,
            protocol: None,
            http_head_fields: None,
            http: http::HttpProbe::default(),
        };
        probe.inspect();
        probe
    }

    pub fn needs_more(&self) -> bool {
        !self.finished
    }

    fn inspect(&mut self) {
        if self.finished || self.prefix.is_empty() {
            return;
        }
        let limit = self.prefix.len().min(self.max_bytes);
        if self.prefix[0] != 0x16 {
            self.inspect_http(limit);
            return;
        }
        if limit < TLS_RECORD_VERSION_END || (limit < TLS_RECORD_HEADER && limit == self.max_bytes)
        {
            self.finished = limit == self.max_bytes;
            self.acceptor = None;
            return;
        }
        let acceptor = self.acceptor.get_or_insert_with(Box::default);
        while self.fed < limit {
            // An exhausted slice signals EOF to rustls, not a temporary read boundary.
            match acceptor.read_tls(&mut &self.prefix[self.fed..limit]) {
                Ok(0) | Err(_) => {
                    self.finished = true;
                    break;
                }
                Ok(read) => self.fed += read,
            }
            match acceptor.accept() {
                Ok(None) => {}
                Ok(Some(accepted)) => {
                    self.protocol = Some(Protocol::Tls);
                    self.hostname = visible_hostname(accepted.client_hello());
                    self.finished = true;
                    break;
                }
                Err(_) => {
                    // This is passive inspection: never send the returned TLS alert.
                    self.finished = true;
                    break;
                }
            }
        }
        self.finished |= limit == self.max_bytes;
        if self.finished {
            self.acceptor = None;
        }
    }

    fn inspect_http(&mut self, limit: usize) {
        if let http::Inspection::Finished(head) = self.http.inspect(&self.prefix[..limit]) {
            if let Some(head) = head {
                self.protocol = Some(Protocol::Http);
                self.hostname = head.hostname;
                self.http_head_fields = Some(head.fields);
            }
            self.finished = true;
        }
        self.finished |= limit == self.max_bytes;
    }

    pub async fn finish<R: AsyncRead + Unpin + ?Sized>(
        mut self,
        reader: &mut R,
        budget: Duration,
    ) -> io::Result<SniffResult> {
        let deadline = Instant::now() + budget;
        while self.needs_more() && Instant::now() < deadline {
            let read = poll_fn(|cx| self.poll_read_prefix(reader, cx));
            match timeout_at(deadline, read).await {
                Err(_) | Ok(Ok(0)) => break,
                Ok(Err(error)) => return Err(error),
                Ok(Ok(_)) => self.inspect(),
            }
        }
        Ok(SniffResult {
            hostname: self.hostname,
            protocol: self.protocol,
            prefix: self.prefix,
            http_head_fields: self.http_head_fields,
        })
    }

    fn poll_read_prefix<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        let capacity = (self.max_bytes - self.prefix.len()).min(INSPECTION_READ_SIZE);
        // Scratch storage is needed for this poll only. A pending probe owns no buffer here.
        let mut scratch = [MaybeUninit::uninit(); INSPECTION_READ_SIZE];
        let mut buf = ReadBuf::uninit(&mut scratch[..capacity]);
        ready!(Pin::new(reader).poll_read(cx, &mut buf))?;
        let bytes = buf.filled();
        self.append_prefix(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn append_prefix(&mut self, bytes: &[u8]) {
        let required = self.prefix.len() + bytes.len();
        if required > self.prefix.capacity() {
            let capacity = self
                .prefix
                .capacity()
                .saturating_mul(2)
                .max(8)
                .max(required)
                .min(self.max_bytes);
            self.prefix.reserve_exact(capacity - self.prefix.len());
        }
        self.prefix.extend_from_slice(bytes);
    }
}

fn visible_hostname(hello: rustls::server::ClientHello<'_>) -> Option<String> {
    hello
        .server_name()
        .filter(|name| name.trim_end_matches('.').parse::<IpAddr>().is_err())
        .map(str::to_owned)
}

#[cfg(test)]
pub(crate) mod tests;
