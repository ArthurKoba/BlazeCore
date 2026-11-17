use std::{io, net::IpAddr, time::Duration};

use bytes::{Bytes, BytesMut};
use futures::{Sink, SinkExt, Stream, StreamExt};
use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

use crate::tun::WindowsDeviceConfig;

use super::super::spec::Spec;

pub(super) const OPEN: u8 = 1;
pub(super) const OPENED: u8 = 2;
pub(super) const ACTIVATE: u8 = 3;
pub(super) const VERIFY: u8 = 4;
pub(super) const DEACTIVATE: u8 = 5;
pub(super) const PACKET: u8 = 6;
pub(super) const OK: u8 = 7;

pub(super) const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_FRAME: usize = u16::MAX as usize;
const MAX_ROUTES: usize = 1024;

pub(super) type Transport<T> = Framed<T, LengthDelimitedCodec>;

pub(super) fn framed<T>(pipe: T) -> Transport<T>
where
    T: AsyncRead + AsyncWrite,
{
    LengthDelimitedCodec::builder()
        .little_endian()
        .length_field_length(2)
        .max_frame_length(MAX_FRAME)
        .new_framed(pipe)
}

pub(super) fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

pub(super) async fn read(
    pipe: &mut (impl Stream<Item = io::Result<BytesMut>> + Unpin),
) -> io::Result<BytesMut> {
    pipe.next()
        .await
        .transpose()?
        .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

pub(super) async fn send(
    pipe: &mut (impl Sink<Bytes, Error = io::Error> + Unpin),
    kind: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut bytes = BytesMut::with_capacity(1 + payload.len());
    bytes.extend_from_slice(&[kind]);
    bytes.extend_from_slice(payload);
    timeout(IO_TIMEOUT, pipe.send(bytes.freeze())).await
}

pub(super) async fn timeout<T>(
    deadline: Duration,
    task: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(deadline, task).await.map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "BlazeCore TUN service request timed out",
        )
    })?
}

pub(super) fn parse(frame: BytesMut) -> io::Result<(u8, Bytes)> {
    let frame = frame.freeze();
    let kind = *frame
        .first()
        .ok_or_else(|| invalid("Empty TUN service frame"))?;
    Ok((kind, frame.slice(1..)))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Open {
    pub(super) networks: Vec<IpNetwork>,
    pub(super) mtu: u16,
    pub(super) routes: Vec<IpNetwork>,
    pub(super) dns: Vec<IpAddr>,
}

impl From<&Spec> for Open {
    fn from(spec: &Spec) -> Self {
        Self {
            networks: spec.device.networks.clone(),
            mtu: spec.device.mtu(),
            routes: spec.routes.clone(),
            dns: spec.dns.clone(),
        }
    }
}

impl Open {
    pub(super) fn validate(&self) -> io::Result<WindowsDeviceConfig> {
        let config = WindowsDeviceConfig::for_service(self.networks.clone(), self.mtu)?;
        if self.routes.len() > MAX_ROUTES || self.dns.len() > 2 {
            return Err(invalid("Windows capture exceeds the route or DNS limit"));
        }
        if self.routes.iter().any(|route| {
            route.ip() != route.ip().to_canonical()
                || !self
                    .networks
                    .iter()
                    .any(|net| net.ip().is_ipv4() == route.ip().is_ipv4())
        }) {
            return Err(invalid(
                "Windows capture route requires an adapter address of the same family",
            ));
        }
        for (index, dns) in self.dns.iter().enumerate() {
            let adjacent = self.networks.iter().any(|network| {
                network.contains(*dns)
                    && crate::config::tun::next_ip_address(network.ip()) == Some(*dns)
            });
            if !adjacent
                || self.dns[..index].contains(dns)
                || !self.routes.contains(&IpNetwork::from(*dns))
            {
                return Err(invalid(
                    "Windows capture DNS requires a unique routed peer inside the adapter",
                ));
            }
        }
        Ok(config)
    }
}

pub(super) fn valid_packet(packet: &[u8], mtu: u16) -> bool {
    if packet.len() > usize::from(mtu) {
        return false;
    }
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.len() >= 20,
        Some(6) => packet.len() >= 40,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_request_checks_route_families_dns_peers_and_packet_lengths() {
        let mut request = Open {
            networks: vec!["192.0.2.1/24".parse().unwrap()],
            mtu: 1400,
            routes: vec![
                "0.0.0.0/1".parse().unwrap(),
                "192.0.2.2/32".parse().unwrap(),
            ],
            dns: vec!["192.0.2.2".parse().unwrap()],
        };
        assert!(request.validate().is_ok());
        request.dns.push(request.dns[0]);
        assert!(request.validate().is_err());
        request.dns.pop();
        request.routes.pop();
        assert!(request.validate().is_err());
        request.dns.clear();
        request.routes.push("::/0".parse().unwrap());
        assert!(request.validate().is_err());

        let mut packet = [0; 40];
        packet[0] = 0x60;
        assert!(valid_packet(&packet, 40));
        assert!(!valid_packet(&packet[..39], 40));
        assert!(!valid_packet(&packet, 39));
    }
}
