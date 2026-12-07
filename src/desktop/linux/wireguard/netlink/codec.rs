//! Native-endian Generic Netlink framing from linux/netlink.h and genetlink.h.

use std::{io, mem};
use zeroize::Zeroizing;

use crate::config::linux_wireguard::Protocol;

use super::{awg, wg};

pub(super) const MAX_DATAGRAM: usize = 64 * 1024;
const HEADER_LEN: usize = 16;
const ATTRIBUTE_LEN: usize = 4;
const GENERIC_HEADER_LEN: usize = 4;
const TYPE_MASK: u16 = 0x3fff;
pub(super) const NESTED: u16 = 0x8000;

pub(super) const CONTROL: u16 = 0x10;
pub(super) const GET_FAMILY: u8 = 3;
const NEW_FAMILY: u8 = 1;
const FAMILY_ID: u16 = 1;
const FAMILY_NAME: u16 = 2;
const FAMILY_VERSION: u16 = 3;
const FAMILY_HEADER_SIZE: u16 = 4;
const FAMILY_MAX_ATTRIBUTE: u16 = 5;

pub(super) struct Message<'a> {
    pub(super) kind: u16,
    pub(super) flags: u16,
    pub(super) sequence: u32,
    pub(super) port: u32,
    pub(super) payload: &'a [u8],
}

pub(super) struct Messages<'a>(&'a [u8]);

impl<'a> Messages<'a> {
    pub(super) fn new(datagram: &'a [u8]) -> io::Result<Self> {
        if datagram.is_empty() || datagram.len() > MAX_DATAGRAM {
            return Err(invalid("invalid netlink datagram size"));
        }
        Ok(Self(datagram))
    }
}

impl<'a> Iterator for Messages<'a> {
    type Item = io::Result<Message<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let remaining = mem::take(&mut self.0);
        if remaining.is_empty() {
            return None;
        }
        Some(decode_message(remaining).map(|(message, rest)| {
            self.0 = rest;
            message
        }))
    }
}

fn decode_message(bytes: &[u8]) -> io::Result<(Message<'_>, &[u8])> {
    let header = bytes
        .get(..HEADER_LEN)
        .ok_or_else(|| invalid("truncated netlink header"))?;
    let size = u32::from_ne_bytes(header[..4].try_into().unwrap()) as usize;
    let (frame, remaining) = split_record(bytes, size, HEADER_LEN)?;
    Ok((
        Message {
            kind: u16::from_ne_bytes(header[4..6].try_into().unwrap()),
            flags: u16::from_ne_bytes(header[6..8].try_into().unwrap()),
            sequence: u32::from_ne_bytes(header[8..12].try_into().unwrap()),
            port: u32::from_ne_bytes(header[12..16].try_into().unwrap()),
            payload: &frame[HEADER_LEN..],
        },
        remaining,
    ))
}

pub(super) struct Attribute<'a> {
    pub(super) kind: u16,
    pub(super) flags: u16,
    pub(super) data: &'a [u8],
}

impl<'a> Attribute<'a> {
    pub(super) fn nested(&self) -> io::Result<Attributes<'a>> {
        // WireGuard reports nested attributes without setting NLA_F_NESTED.
        if self.flags & !NESTED != 0 {
            return Err(invalid("invalid nested netlink attribute flags"));
        }
        Ok(Attributes(self.data))
    }

    pub(super) fn scalar<const N: usize>(&self) -> io::Result<[u8; N]> {
        if self.flags != 0 {
            return Err(invalid("unexpected scalar netlink attribute flags"));
        }
        self.data
            .try_into()
            .map_err(|_| invalid("invalid scalar netlink attribute length"))
    }
}

pub(super) struct Attributes<'a>(&'a [u8]);

impl<'a> Iterator for Attributes<'a> {
    type Item = io::Result<Attribute<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let remaining = mem::take(&mut self.0);
        if remaining.is_empty() {
            return None;
        }
        Some(decode_attribute(remaining).map(|(attribute, rest)| {
            self.0 = rest;
            attribute
        }))
    }
}

fn decode_attribute(bytes: &[u8]) -> io::Result<(Attribute<'_>, &[u8])> {
    let header = bytes
        .get(..ATTRIBUTE_LEN)
        .ok_or_else(|| invalid("truncated netlink attribute"))?;
    let size = u16::from_ne_bytes(header[..2].try_into().unwrap()) as usize;
    let (record, remaining) = split_record(bytes, size, ATTRIBUTE_LEN)?;
    let kind = u16::from_ne_bytes(header[2..4].try_into().unwrap());
    Ok((
        Attribute {
            kind: kind & TYPE_MASK,
            flags: kind & !TYPE_MASK,
            data: &record[ATTRIBUTE_LEN..],
        },
        remaining,
    ))
}

fn split_record(bytes: &[u8], size: usize, minimum: usize) -> io::Result<(&[u8], &[u8])> {
    if size < minimum || size > bytes.len() {
        return Err(invalid("invalid netlink record length"));
    }
    let aligned = if size == bytes.len() {
        size
    } else {
        size.next_multiple_of(4)
    };
    let remaining = bytes
        .get(aligned..)
        .ok_or_else(|| invalid("truncated netlink padding"))?;
    Ok((&bytes[..size], remaining))
}

impl<'a> Message<'a> {
    pub(super) fn generic(&self, command: u8, version: u8) -> io::Result<Attributes<'a>> {
        if !self.payload.starts_with(&[command, version, 0, 0]) {
            return Err(invalid("unexpected Generic Netlink command or version"));
        }
        Ok(Attributes(&self.payload[GENERIC_HEADER_LEN..]))
    }

    pub(super) fn done(&self) -> io::Result<()> {
        status(self.payload)
    }

    pub(super) fn ack(&self, request: &Request) -> io::Result<()> {
        let echoed_header = self
            .payload
            .get(4..4 + HEADER_LEN)
            .ok_or_else(|| invalid("truncated netlink acknowledgement"))?;
        if echoed_header != &request.bytes[..HEADER_LEN] {
            return Err(invalid(
                "netlink acknowledgement has a different request header",
            ));
        }
        status(self.payload)
    }
}

fn status(bytes: &[u8]) -> io::Result<()> {
    let code = bytes
        .get(..4)
        .ok_or_else(|| invalid("truncated netlink status"))?;
    let code = i32::from_ne_bytes(code.try_into().unwrap());
    match code {
        0 => Ok(()),
        i32::MIN | 1..=i32::MAX => Err(invalid("invalid netlink status")),
        errno => Err(io::Error::from_raw_os_error(-errno)),
    }
}

/// Requests never reallocate or expose packet contents in their formatting.
pub(super) struct Request {
    bytes: Zeroizing<Vec<u8>>,
}

impl Request {
    pub(super) fn new(
        kind: u16,
        flags: u16,
        sequence: u32,
        port: u32,
        command: u8,
        version: u8,
    ) -> Self {
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_DATAGRAM));
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&sequence.to_ne_bytes());
        bytes.extend_from_slice(&port.to_ne_bytes());
        bytes.extend_from_slice(&[command, version, 0, 0]);
        Self { bytes }
    }

    pub(super) fn attribute(&mut self, kind: u16, data: &[u8]) -> io::Result<()> {
        let size = ATTRIBUTE_LEN.checked_add(data.len()).ok_or_else(oversize)?;
        let encoded_size = u16::try_from(size).map_err(|_| oversize())?;
        let aligned = size.next_multiple_of(4);
        let end = self.bounded_end(aligned)?;
        self.bytes.extend_from_slice(&encoded_size.to_ne_bytes());
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        self.bytes.extend_from_slice(data);
        self.bytes.resize(end, 0);
        Ok(())
    }

    pub(super) fn nested(
        &mut self,
        kind: u16,
        encode: impl FnOnce(&mut Self) -> io::Result<()>,
    ) -> io::Result<()> {
        let start = self.bytes.len();
        let end = self.bounded_end(ATTRIBUTE_LEN)?;
        self.bytes.resize(end, 0);
        encode(self)?;
        let size = u16::try_from(self.bytes.len() - start).map_err(|_| oversize())?;
        self.bytes[start..start + 2].copy_from_slice(&size.to_ne_bytes());
        self.bytes[start + 2..end].copy_from_slice(&(kind | NESTED).to_ne_bytes());
        Ok(())
    }

    fn bounded_end(&self, size: usize) -> io::Result<usize> {
        self.bytes
            .len()
            .checked_add(size)
            .filter(|end| *end <= MAX_DATAGRAM)
            .ok_or_else(oversize)
    }

    pub(super) fn finish(&mut self) -> &[u8] {
        let size = self.bytes.len() as u32;
        self.bytes[..4].copy_from_slice(&size.to_ne_bytes());
        &self.bytes
    }
}

pub(super) fn tunnel_family(message: &Message<'_>, protocol: Protocol) -> io::Result<Option<u16>> {
    if message.kind != CONTROL {
        return Err(invalid("unexpected Generic Netlink controller reply type"));
    }
    let mut name = None;
    let mut id = None;
    let mut version = None;
    let mut header_size = None;
    let mut max_attribute = None;
    for attribute in message.generic(NEW_FAMILY, 2)? {
        let attribute = attribute?;
        match attribute.kind {
            FAMILY_NAME if attribute.flags == 0 => unique(&mut name, attribute.data)?,
            FAMILY_ID => unique(&mut id, u16::from_ne_bytes(attribute.scalar()?))?,
            FAMILY_VERSION => unique(&mut version, u32::from_ne_bytes(attribute.scalar()?))?,
            FAMILY_HEADER_SIZE => {
                unique(&mut header_size, u32::from_ne_bytes(attribute.scalar()?))?
            }
            FAMILY_MAX_ATTRIBUTE => {
                unique(&mut max_attribute, u32::from_ne_bytes(attribute.scalar()?))?
            }
            _ => {}
        }
    }
    let name_matches =
        name.and_then(|name| name.strip_suffix(&[0])) == Some(protocol.family().as_bytes());
    if !name_matches {
        return Ok(None);
    }
    let id = id
        .filter(|id| (0x13..=1023).contains(id))
        .ok_or_else(|| invalid("invalid WireGuard family identifier"))?;
    let expected_version = match protocol {
        Protocol::Wireguard => wg::VERSION,
        Protocol::Amneziawg => awg::VERSION,
    };
    if version != Some(u32::from(expected_version))
        || header_size != Some(0)
        || (protocol == Protocol::Amneziawg && max_attribute != Some(awg::MAX_ATTRIBUTE))
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported {} netlink ABI", protocol.label()),
        ));
    }
    Ok(Some(id))
}

pub(super) fn unique<T>(field: &mut Option<T>, value: T) -> io::Result<()> {
    if field.is_some() {
        return Err(invalid("duplicate netlink attribute"));
    }
    *field = Some(value);
    Ok(())
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn oversize() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "netlink request exceeds its size limit",
    )
}

#[cfg(test)]
mod tests;
