use super::*;
use blazecore_domain::endpoint::MaskError;
use serde::Serialize;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

pub fn parse_address(text: &str) -> std::io::Result<Address> {
    if let Some(bracketed) = text.strip_prefix('[') {
        return parse_bracketed_address(text, bracketed);
    }
    let (dots, ipv4, ipv6, hostname) = address_candidates(text);
    if ipv4
        && dots == 3
        && let Ok(address) = text.parse::<Ipv4Addr>()
    {
        return Ok(Address::Ipv4(address));
    }
    if ipv6 && let Ok(address) = text.parse::<Ipv6Addr>() {
        return Ok(Address::Ipv6(address));
    }
    if hostname {
        return Ok(Address::Hostname(text.to_owned()));
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("Failed to parse address: {text}"),
    ))
}

fn parse_bracketed_address(text: &str, bracketed: &str) -> std::io::Result<Address> {
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Invalid bracketed IPv6 address: {text}"),
        )
    };
    let address = bracketed.strip_suffix(']').ok_or_else(invalid)?;
    if let Ok(ip) = address.parse::<Ipv6Addr>() {
        return Ok(Address::Ipv6(ip));
    }
    // Scoped binds keep their spelling because Ipv6Addr has no scope id.
    if format!("{text}:0").parse::<SocketAddrV6>().is_ok() {
        return Ok(Address::Hostname(text.to_owned()));
    }
    Err(invalid())
}

fn address_candidates(text: &str) -> (usize, bool, bool, bool) {
    let (mut dots, mut ipv4, mut ipv6, mut hostname) = (0, true, true, true);
    for byte in text.bytes() {
        match byte {
            b':' => {
                ipv4 = false;
                hostname = false;
                break;
            }
            b'.' => {
                ipv6 = false;
                dots += 1;
                if dots > 3 {
                    break;
                }
            }
            b'A'..=b'F' | b'a'..=b'f' => ipv4 = false,
            b'0'..=b'9' => {}
            _ => {
                ipv4 = false;
                ipv6 = false;
                break;
            }
        }
    }
    (dots, ipv4, ipv6, hostname)
}

impl NetLocation {
    pub fn from_str(text: &str, default_port: Option<u16>) -> std::io::Result<Self> {
        let (address, port, expect_ipv6) = match text.rfind(':') {
            Some(index) => match text[index + 1..].parse::<u16>() {
                Ok(port) => (&text[..index], Some(port), false),
                Err(_) => (text, default_port, true),
            },
            None => (text, default_port, false),
        };
        let address = parse_address(address)?;
        if expect_ipv6 && !address.is_ipv6() {
            return Err(std::io::Error::other("Invalid location"));
        }
        let port = port.ok_or_else(|| std::io::Error::other("No port"))?;
        Ok(Self(Endpoint::new(address, port)))
    }

    pub fn from_authority(text: &str, default_port: Option<u16>) -> std::io::Result<Self> {
        let (address, port) = split_authority(text)?;
        let address = parse_address(address)?;
        if text.starts_with('[') && !address.is_ipv6() {
            return Err(invalid_authority());
        }
        let port = match port {
            Some(port) => port.parse::<u16>().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid port")
            })?,
            None => default_port.ok_or_else(invalid_authority)?,
        };
        Ok(Self(Endpoint::new(address, port)))
    }
}

fn invalid_authority() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid HTTP authority")
}

fn split_authority(text: &str) -> std::io::Result<(&str, Option<&str>)> {
    if let Some(bracketed) = text.strip_prefix('[') {
        let close = bracketed.find(']').ok_or_else(invalid_authority)?;
        let address = &bracketed[..close];
        let suffix = &bracketed[close + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or_else(invalid_authority)?)
        };
        if address.is_empty() || port.is_some_and(str::is_empty) {
            return Err(invalid_authority());
        }
        return Ok((address, port));
    }
    split_unbracketed_authority(text)
}

fn split_unbracketed_authority(text: &str) -> std::io::Result<(&str, Option<&str>)> {
    if text.contains(['[', ']']) {
        return Err(invalid_authority());
    }
    match text.rsplit_once(':') {
        Some((address, port)) => {
            if address.is_empty() || address.contains(':') || port.is_empty() {
                return Err(invalid_authority());
            }
            Ok((address, Some(port)))
        }
        None if !text.is_empty() => Ok((text, None)),
        None => Err(invalid_authority()),
    }
}

impl NetLocationPortRange {
    pub fn from_str(text: &str) -> std::io::Result<Self> {
        let (address, ports) = text.rsplit_once(':').ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Missing port specification",
            )
        })?;
        let address = parse_address(address)?;
        let mut parsed = Vec::new();
        for segment in ports.split(',') {
            append_port_segment(segment, &mut parsed)?;
        }
        Self::new(address, parsed)
    }
}

fn parse_port(text: &str) -> std::io::Result<u16> {
    text.parse().map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid port number: {error}"),
        )
    })
}

fn append_port_segment(segment: &str, ports: &mut Vec<u16>) -> std::io::Result<()> {
    if !segment.contains('-') {
        ports.push(parse_port(segment)?);
        return Ok(());
    }
    let mut parts = segment.split('-');
    let start = parts.next().unwrap();
    let end = parts.next().unwrap();
    if parts.next().is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid port range format: {segment}"),
        ));
    }
    let start = parse_port(start)?;
    let end = parse_port(end)?;
    if start > end {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid port range (start > end): {start}-{end}"),
        ));
    }
    ports.extend(start..=end);
    Ok(())
}

pub fn parse_address_mask(text: &str) -> std::io::Result<AddressMask> {
    let (address, bits) = match text.rfind('/') {
        Some(index) => {
            let bits = text[index + 1..].parse::<u8>().map_err(|error| {
                std::io::Error::other(format!("Failed to parse netmask: {error}"))
            })?;
            (&text[..index], Some(bits))
        }
        None => (text, None),
    };
    let address = parse_address(address)?;
    let error = match AddressMask::new(address, bits) {
        Ok(mask) => return Ok(mask),
        Err(error) => error,
    };
    let message = match error {
        MaskError::Ipv4Prefix(bits) | MaskError::Ipv6Prefix(bits) => {
            format!("Invalid number of bits for ipv4 address: {bits}")
        }
        MaskError::HostnamePrefix => {
            let hostname = text.rsplit_once('/').map_or(text, |(host, _)| host);
            format!("Cannot specify number of number of netmask bits for hostnames: {hostname}")
        }
    };
    Err(std::io::Error::other(message))
}

impl NetLocationMask {
    pub fn from(text: &str) -> std::io::Result<Self> {
        if text.starts_with('[')
            && let Some(close) = text.find(']')
        {
            let address = &text[1..close];
            let port = if text.len() > close + 1 && text.as_bytes()[close + 1] == b':' {
                parse_mask_port(&text[close + 2..])?
            } else {
                0
            };
            return Ok(Self(EndpointMask {
                address_mask: parse_address_mask(address)?,
                port,
            }));
        }
        let (address, port) = split_mask_port(text)?;
        Ok(Self(EndpointMask {
            address_mask: parse_address_mask(address)?,
            port,
        }))
    }
}

fn parse_mask_port(text: &str) -> std::io::Result<u16> {
    text.parse()
        .map_err(|error| std::io::Error::other(format!("Failed to parse port: {error}")))
}

fn split_mask_port(text: &str) -> std::io::Result<(&str, u16)> {
    if let Some(slash) = text.rfind('/') {
        let suffix = &text[slash + 1..];
        if let Some(colon) = suffix.find(':') {
            suffix[..colon].parse::<u8>().map_err(|error| {
                std::io::Error::other(format!("Failed to parse netmask bits: {error}"))
            })?;
            return Ok((
                &text[..slash + 1 + colon],
                parse_mask_port(&suffix[colon + 1..])?,
            ));
        }
        return Ok((text, 0));
    }
    if text.bytes().filter(|&byte| byte == b':').count() == 1 {
        let colon = text.find(':').unwrap();
        return Ok((&text[..colon], parse_mask_port(&text[colon + 1..])?));
    }
    Ok((text, 0))
}

macro_rules! serialize_text {
    ($value:ty) => {
        impl Serialize for $value {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_string())
            }
        }
    };
}
serialize_text!(NetLocation);
serialize_text!(NetLocationPortRange);
serialize_text!(NetLocationMask);
