//! IP forwarding codecs. Transport payloads, addresses and fragment identities stay intact.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ip_stack::packet::PacketBuffer;

// Even a full-size IPv4 datagram with copied options fits a minimum-MTU batch.
const MAX_FRAGMENTS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Family {
    V4 { header: usize, fragment: u16 },
    V6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Header {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub hop: u8,
    pub family: Family,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    Malformed,
    HopLimit,
    Mtu(u16),
}

pub(super) fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) fn valid_address(ip: IpAddr) -> bool {
    ip.to_canonical() == ip
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
}

pub(super) fn parse(bytes: &[u8]) -> Result<Header, Failure> {
    let header = match bytes.first().map(|value| value >> 4) {
        Some(4) => ipv4(bytes)?,
        Some(6) => ipv6(bytes)?,
        _ => return Err(Failure::Malformed),
    };
    if !valid_address(header.source) || !valid_address(header.destination) {
        return Err(Failure::Malformed);
    }
    Ok(header)
}

fn ipv4(bytes: &[u8]) -> Result<Header, Failure> {
    if bytes.len() < 20 {
        return Err(Failure::Malformed);
    }
    let header = usize::from(bytes[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if header < 20
        || header > bytes.len()
        || total != bytes.len()
        || bytes[6] & 0x80 != 0
        || checksum(&bytes[..header]) != 0
    {
        return Err(Failure::Malformed);
    }
    let fragment = u16::from_be_bytes([bytes[6], bytes[7]]);
    if fragment & 0x4000 != 0 && fragment & 0x3fff != 0 {
        return Err(Failure::Malformed);
    }
    if fragment & 0x2000 != 0 && !(bytes.len() - header).is_multiple_of(8) {
        return Err(Failure::Malformed);
    }
    if usize::from(fragment & 0x1fff) * 8 + bytes.len() - header > 65535 {
        return Err(Failure::Malformed);
    }
    fragment_options(&bytes[20..header])?;
    Ok(Header {
        source: Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]).into(),
        destination: Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]).into(),
        hop: bytes[8],
        family: Family::V4 { header, fragment },
    })
}

fn ipv6(bytes: &[u8]) -> Result<Header, Failure> {
    if bytes.len() < 40 || 40 + usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) != bytes.len()
    {
        return Err(Failure::Malformed);
    }
    Ok(Header {
        source: Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).unwrap()).into(),
        destination: Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).unwrap()).into(),
        hop: bytes[7],
        family: Family::V6,
    })
}

/// Only copied IPv4 options appear in subsequent fragments (RFC 791).
fn fragment_options(mut options: &[u8]) -> Result<Vec<u8>, Failure> {
    let mut copied = Vec::new();
    while let Some(&kind) = options.first() {
        match kind {
            0 => break,
            1 => options = &options[1..],
            _ => {
                let length = usize::from(*options.get(1).ok_or(Failure::Malformed)?);
                if length < 2 || length > options.len() {
                    return Err(Failure::Malformed);
                }
                if kind & 0x80 != 0 {
                    copied.extend_from_slice(&options[..length]);
                }
                options = &options[length..];
            }
        }
    }
    while !copied.len().is_multiple_of(4) {
        copied.push(0);
    }
    Ok(copied)
}

pub(super) fn forward(
    mut packet: PacketBuffer,
    header: Header,
    mtu: u16,
    decrement_hop: bool,
) -> Result<Vec<PacketBuffer>, (Failure, PacketBuffer)> {
    if decrement_hop && header.hop <= 1 {
        return Err((Failure::HopLimit, packet));
    }
    if packet.len() > usize::from(mtu)
        && matches!(
            header.family,
            Family::V6
                | Family::V4 {
                    fragment: 0x4000..=0x5fff,
                    ..
                }
        )
    {
        return Err((Failure::Mtu(mtu), packet));
    }
    if decrement_hop {
        match header.family {
            Family::V4 { header, .. } => {
                packet[8] -= 1;
                update_v4_checksum(&mut packet[..header]);
            }
            Family::V6 => packet[7] -= 1,
        }
    }
    if packet.len() <= usize::from(mtu) {
        return Ok(vec![packet]);
    }
    match header.family {
        Family::V4 { header, fragment } if fragment & 0x4000 == 0 => {
            fragment_v4(&packet, header, fragment, usize::from(mtu))
                .map_err(|error| (error, packet))
        }
        _ => Err((Failure::Mtu(mtu), packet)),
    }
}

fn fragment_v4(
    packet: &[u8],
    header: usize,
    original: u16,
    mtu: usize,
) -> Result<Vec<PacketBuffer>, Failure> {
    let copied = fragment_options(&packet[20..header])?;
    let payload = &packet[header..];
    let mut offset = 0usize;
    let mut fragments = Vec::new();
    while offset < payload.len() {
        if fragments.len() >= MAX_FRAGMENTS {
            return Err(Failure::Malformed);
        }
        let options = if offset == 0 {
            &packet[20..header]
        } else {
            copied.as_slice()
        };
        let length = 20 + options.len();
        let capacity = mtu.checked_sub(length).ok_or(Failure::Malformed)?;
        let remaining = payload.len() - offset;
        let size = if remaining > capacity {
            capacity / 8 * 8
        } else {
            remaining
        };
        if size == 0 {
            return Err(Failure::Malformed);
        }
        let more = offset + size < payload.len() || original & 0x2000 != 0;
        let position = usize::from(original & 0x1fff) + offset / 8;
        let mut bytes = Vec::with_capacity(length + size);
        bytes.extend_from_slice(&packet[..20]);
        bytes.extend_from_slice(options);
        bytes.extend_from_slice(&payload[offset..offset + size]);
        bytes[0] = 0x40 | (length / 4) as u8;
        bytes[2..4].copy_from_slice(&((length + size) as u16).to_be_bytes());
        bytes[6..8]
            .copy_from_slice(&((position as u16) | if more { 0x2000 } else { 0 }).to_be_bytes());
        update_v4_checksum(&mut bytes[..length]);
        fragments.push(PacketBuffer::copy_from_slice(&bytes));
        offset += size;
    }
    Ok(fragments)
}

pub(super) fn update_v4_checksum(header: &mut [u8]) {
    header[10..12].fill(0);
    let value = checksum(header);
    header[10..12].copy_from_slice(&value.to_be_bytes());
}

/// Locate the upper-layer header for control replies, without interpreting forwarded payloads.
pub(super) fn upper_layer(bytes: &[u8], header: Header) -> Option<(u8, usize)> {
    if let Family::V4 { header, fragment } = header.family {
        return (fragment & 0x1fff == 0).then_some((bytes[9], header));
    }
    let mut next = bytes[6];
    let mut offset = 40usize;
    for _ in 0..16 {
        let length = match next {
            0 | 43 | 60 => (usize::from(*bytes.get(offset + 1)?) + 1) * 8,
            51 => (usize::from(*bytes.get(offset + 1)?) + 2) * 4,
            44 => {
                let fragment =
                    u16::from_be_bytes([*bytes.get(offset + 2)?, *bytes.get(offset + 3)?]);
                if fragment & 0xfff8 != 0 {
                    return None;
                }
                8
            }
            _ => return Some((next, offset)),
        };
        next = *bytes.get(offset)?;
        offset = offset.checked_add(length)?;
        if offset > bytes.len() {
            return None;
        }
    }
    None
}

pub(super) fn plain_control(bytes: &[u8], header: Header) -> bool {
    match header.family {
        Family::V4 { header, fragment } => header == 20 && fragment & 0x3fff == 0,
        Family::V6 => bytes[6] == 58,
    }
}

pub(super) fn link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}
