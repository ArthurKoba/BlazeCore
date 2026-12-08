//! Bounded ICMP control replies for the IP router, without transport-flow state.

use super::packet::{self, Family, Header};
use crate::ip_stack::packet::PacketBuffer;
use std::net::IpAddr;

#[derive(Clone, Copy)]
pub(super) enum Error {
    Unreachable,
    HopLimit,
    Mtu(u16),
}

pub(super) fn echo(bytes: &[u8], header: Header, source: IpAddr) -> Option<PacketBuffer> {
    if !packet::plain_control(bytes, header) {
        return None;
    }
    let (protocol, offset) = packet::upper_layer(bytes, header)?;
    let body = bytes.get(offset..)?;
    if body.len() < 8 {
        return None;
    }
    let (request, response) = match header.family {
        Family::V4 { .. } if protocol == 1 => (8, 0),
        Family::V6 if protocol == 58 => (128, 129),
        _ => return None,
    };
    if body[0] != request || body[1] != 0 || !valid_control(body, header) {
        return None;
    }
    let mut reply = body.to_vec();
    reply[0] = response;
    encode(reply, source, header.source)
}

pub(super) fn error(
    bytes: &[u8],
    header: Header,
    source: IpAddr,
    error: Error,
) -> Option<PacketBuffer> {
    let (protocol, offset) = packet::upper_layer(bytes, header)?;
    let control = matches!(
        (header.family, protocol),
        (Family::V4 { .. }, 1) | (Family::V6, 58)
    );
    let kind = if control {
        Some(*bytes.get(offset)?)
    } else {
        None
    };
    if matches!(header.family, Family::V4 { .. })
        && protocol == 1
        && kind.is_some_and(|kind| [3, 4, 5, 11, 12].contains(&kind))
    {
        return None;
    }
    if header.family == Family::V6 && protocol == 58 && kind.is_some_and(|kind| kind < 128) {
        return None;
    }
    let mut body = vec![0; 8];
    let quote_limit = match header.family {
        Family::V4 { .. } => {
            match error {
                Error::Unreachable => body[..2].copy_from_slice(&[3, 0]),
                Error::HopLimit => body[..2].copy_from_slice(&[11, 0]),
                Error::Mtu(mtu) => {
                    body[..2].copy_from_slice(&[3, 4]);
                    body[6..8].copy_from_slice(&mtu.to_be_bytes());
                }
            }
            548
        }
        Family::V6 => {
            match error {
                Error::Unreachable => body[..2].copy_from_slice(&[1, 0]),
                Error::HopLimit => body[..2].copy_from_slice(&[3, 0]),
                Error::Mtu(mtu) => {
                    body[0] = 2;
                    body[4..8].copy_from_slice(&u32::from(mtu).to_be_bytes());
                }
            }
            1232
        }
    };
    body.extend_from_slice(&bytes[..bytes.len().min(quote_limit)]);
    encode(body, source, header.source)
}

fn valid_control(body: &[u8], header: Header) -> bool {
    match header.family {
        Family::V4 { .. } => packet::checksum(body) == 0,
        Family::V6 => ipv6_checksum(body, header.source, header.destination) == Some(0),
    }
}

fn encode(mut body: Vec<u8>, source: IpAddr, destination: IpAddr) -> Option<PacketBuffer> {
    body[2..4].fill(0);
    let mut bytes = Vec::new();
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let checksum = packet::checksum(&body);
            body[2..4].copy_from_slice(&checksum.to_be_bytes());
            bytes.resize(20, 0);
            bytes[0] = 0x45;
            bytes[2..4].copy_from_slice(&((20 + body.len()) as u16).to_be_bytes());
            bytes[8] = 64;
            bytes[9] = 1;
            bytes[12..16].copy_from_slice(&source.octets());
            bytes[16..20].copy_from_slice(&destination.octets());
            packet::update_v4_checksum(&mut bytes);
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let checksum = ipv6_checksum(&body, source.into(), destination.into())?;
            body[2..4].copy_from_slice(&checksum.to_be_bytes());
            bytes.resize(40, 0);
            bytes[0] = 0x60;
            bytes[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
            bytes[6] = 58;
            bytes[7] = 64;
            bytes[8..24].copy_from_slice(&source.octets());
            bytes[24..40].copy_from_slice(&destination.octets());
        }
        _ => return None,
    }
    bytes.extend_from_slice(&body);
    Some(PacketBuffer::copy_from_slice(&bytes))
}

fn ipv6_checksum(body: &[u8], source: IpAddr, destination: IpAddr) -> Option<u16> {
    let (IpAddr::V6(source), IpAddr::V6(destination)) = (source, destination) else {
        return None;
    };
    let mut data = Vec::with_capacity(40 + body.len());
    data.extend_from_slice(&source.octets());
    data.extend_from_slice(&destination.octets());
    data.extend_from_slice(&(body.len() as u32).to_be_bytes());
    data.extend_from_slice(&[0, 0, 0, 58]);
    data.extend_from_slice(body);
    Some(packet::checksum(&data))
}
