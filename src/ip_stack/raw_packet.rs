//! Header validation for the standalone raw-IP tunnel path.

use std::net::IpAddr;

use etherparse::{IpNumber, Ipv4HeaderSlice, Ipv6HeaderSlice, checksum::Sum16BitWords};

use crate::address::is_unicast_ip;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PacketAddresses {
    pub(crate) source: IpAddr,
    pub(crate) destination: IpAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketRejection {
    Malformed,
    TooLarge,
    Unsupported,
    InvalidAddress,
}

pub(crate) fn addresses(bytes: &[u8], mtu: u16) -> Result<PacketAddresses, PacketRejection> {
    if bytes.len() > usize::from(mtu) {
        return Err(PacketRejection::TooLarge);
    }
    let packet = match bytes.first().map(|byte| byte >> 4) {
        Some(4) => ipv4_addresses(bytes),
        Some(6) => ipv6_addresses(bytes),
        _ => Err(PacketRejection::Malformed),
    }?;
    if !is_unicast(packet.source) || !is_unicast(packet.destination) {
        return Err(PacketRejection::InvalidAddress);
    }
    Ok(packet)
}

pub(crate) fn is_unicast(address: IpAddr) -> bool {
    address.to_canonical() == address && !address.is_loopback() && is_unicast_ip(address)
}

fn ipv4_addresses(bytes: &[u8]) -> Result<PacketAddresses, PacketRejection> {
    let packet = Ipv4HeaderSlice::from_slice(bytes).map_err(|_| PacketRejection::Malformed)?;
    if usize::from(packet.total_len()) != bytes.len()
        || bytes[6] & 0x80 != 0
        || Sum16BitWords::new()
            .add_slice(packet.slice())
            .ones_complement()
            != 0
    {
        return Err(PacketRejection::Malformed);
    }
    if !packet.options().is_empty() || packet.is_fragmenting_payload() {
        return Err(PacketRejection::Unsupported);
    }
    Ok(PacketAddresses {
        source: packet.source_addr().into(),
        destination: packet.destination_addr().into(),
    })
}

fn ipv6_addresses(bytes: &[u8]) -> Result<PacketAddresses, PacketRejection> {
    let packet = Ipv6HeaderSlice::from_slice(bytes).map_err(|_| PacketRejection::Malformed)?;
    let payload_len = usize::from(packet.payload_length());
    if packet.header_len() + payload_len != bytes.len() || payload_len == 0 {
        return Err(PacketRejection::Malformed);
    }
    // Extension and unknown headers may change the effective destination.
    if !matches!(
        packet.next_header(),
        IpNumber::TCP | IpNumber::UDP | IpNumber::IPV6_ICMP
    ) {
        return Err(PacketRejection::Unsupported);
    }
    Ok(PacketAddresses {
        source: packet.source_addr().into(),
        destination: packet.destination_addr().into(),
    })
}

#[cfg(test)]
mod tests;
