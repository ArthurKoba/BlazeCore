use core::fmt;
use core::net::{IpAddr, Ipv6Addr};

use crate::predicate::contains_sorted;

const MAPPED_START: u128 = 0xffff_0000_0000;
const MAPPED_END: u128 = MAPPED_START + u32::MAX as u128;

#[derive(Debug)]
pub enum IpRangeError {
    ReversedV4,
    ReversedV6,
    ExplicitMappedV6,
    InvalidCidr {
        cidr: String,
        cause: ipnetwork::IpNetworkError,
    },
    MixedFamilies,
    InvalidEndpointLength,
}

impl fmt::Display for IpRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReversedV4 => f.write_str("reversed IPv4 range"),
            Self::ReversedV6 => f.write_str("reversed IPv6 range"),
            Self::ExplicitMappedV6 => {
                f.write_str("explicit mapped IPv6 predicate: use its IPv4 spelling")
            }
            Self::InvalidCidr { cidr, cause } => write!(f, "invalid CIDR {cidr:?}: {cause}"),
            Self::MixedFamilies => f.write_str("mixed-family range endpoints"),
            Self::InvalidEndpointLength => {
                f.write_str("IP range endpoints must have equal length, 4 or 16 bytes")
            }
        }
    }
}

impl core::error::Error for IpRangeError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyIpNotice {
    MappedV6NormalizedToV4,
    V6Only,
}

#[derive(Clone, Debug, Default)]
pub struct IpRanges {
    pub(crate) v4: Vec<(u32, u32)>,
    pub(crate) v6: Vec<(u128, u128)>,
}

impl IpRanges {
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn add_v4(&mut self, start: u32, end: u32) -> Result<(), IpRangeError> {
        if start > end {
            return Err(IpRangeError::ReversedV4);
        }
        self.v4.push((start, end));
        Ok(())
    }

    pub fn add_v6(&mut self, start: u128, end: u128) -> Result<(), IpRangeError> {
        if start > end {
            return Err(IpRangeError::ReversedV6);
        }
        if start >= MAPPED_START && end <= MAPPED_END {
            return Err(IpRangeError::ExplicitMappedV6);
        }
        self.v6.push((start, end));
        Ok(())
    }

    pub fn add_cidr(&mut self, cidr: &str) -> Result<(), IpRangeError> {
        let network: ipnetwork::IpNetwork =
            cidr.parse().map_err(|cause| IpRangeError::InvalidCidr {
                cidr: cidr.to_owned(),
                cause,
            })?;
        match network {
            ipnetwork::IpNetwork::V4(n) => self.add_v4(n.network().into(), n.broadcast().into()),
            ipnetwork::IpNetwork::V6(n) => self.add_v6(n.network().into(), n.broadcast().into()),
        }
    }

    pub fn add_legacy(&mut self, ip: IpAddr, netmask: u128) -> Option<LegacyIpNotice> {
        match ip {
            IpAddr::V4(ip) => {
                let bits = netmask as u32;
                let start = u32::from(ip) & bits;
                self.v4.push((start, start | !bits));
                None
            }
            IpAddr::V6(ip) => {
                let start = u128::from(ip) & netmask;
                let end = start | !netmask;
                if start >= MAPPED_START && end <= MAPPED_END {
                    self.v4.push((start as u32, end as u32));
                    Some(LegacyIpNotice::MappedV6NormalizedToV4)
                } else {
                    self.v6.push((start, end));
                    (start <= MAPPED_START && end >= MAPPED_END).then_some(LegacyIpNotice::V6Only)
                }
            }
        }
    }

    pub fn append(&mut self, mut other: Self) {
        self.v4.append(&mut other.v4);
        self.v6.append(&mut other.v6);
    }

    pub fn finish(mut self) -> Self {
        macro_rules! merge {
            ($ranges:expr) => {{
                $ranges.sort_unstable();
                let mut len = 0;
                for i in 0..$ranges.len() {
                    let (start, end) = $ranges[i];
                    if len > 0 && start <= $ranges[len - 1].1.saturating_add(1) {
                        $ranges[len - 1].1 = $ranges[len - 1].1.max(end);
                    } else {
                        $ranges[len] = (start, end);
                        len += 1;
                    }
                }
                $ranges.truncate(len);
                $ranges.shrink_to_fit();
            }};
        }
        merge!(self.v4);
        merge!(self.v6);
        self
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => contains_sorted(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => contains_sorted(&self.v6, u128::from(ip)),
        }
    }

    pub fn add_encoded(
        &mut self,
        from: &[u8],
        to: &[u8],
        mapped_encoding: bool,
    ) -> Result<(), IpRangeError> {
        match (from.len(), to.len()) {
            (4, 4) => self.add_v4(
                u32::from_be_bytes(from.try_into().unwrap()),
                u32::from_be_bytes(to.try_into().unwrap()),
            ),
            (16, 16) => {
                let from = Ipv6Addr::from(<[u8; 16]>::try_from(from).unwrap());
                let to = Ipv6Addr::from(<[u8; 16]>::try_from(to).unwrap());
                if mapped_encoding {
                    match (from.to_ipv4_mapped(), to.to_ipv4_mapped()) {
                        (Some(a), Some(b)) => return self.add_v4(a.into(), b.into()),
                        (None, None) => {}
                        _ => return Err(IpRangeError::MixedFamilies),
                    }
                }
                self.add_v6(from.into(), to.into())
            }
            _ => Err(IpRangeError::InvalidEndpointLength),
        }
    }
}
