//! Parsing and construction of IPv4 and IPv6 UDP packets.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    ops::Range,
};

use etherparse::{
    IpNumber, Ipv4HeaderSlice, Ipv6HeaderSlice, PacketBuilder, UdpHeader, UdpHeaderSlice,
};

use super::packet::PacketBuffer;

/// UDP payload with source and destination addresses in wire order.
pub(crate) type UdpMessage = (PacketBuffer, SocketAddr, SocketAddr);

/// Parse a raw IP packet containing UDP data.
pub(crate) fn parse_udp_packet(mut packet: PacketBuffer) -> Option<UdpMessage> {
    let (range, src, dst) = match packet.first()? >> 4 {
        4 => parse_ipv4_udp(&packet),
        6 => parse_ipv6_udp(&packet),
        _ => None,
    }?;
    packet.retain_range(range);
    Some((packet, src, dst))
}

fn parse_ipv4_udp(packet: &[u8]) -> Option<(Range<usize>, SocketAddr, SocketAddr)> {
    let header = Ipv4HeaderSlice::from_slice(packet).ok()?;
    if header.protocol() != IpNumber::UDP || header.is_fragmenting_payload() {
        return None;
    }
    let header_len = header.slice().len();
    parse_udp_payload(
        packet.get(header_len..usize::from(header.total_len()))?,
        header_len,
        header.source_addr().into(),
        header.destination_addr().into(),
    )
}

fn parse_ipv6_udp(packet: &[u8]) -> Option<(Range<usize>, SocketAddr, SocketAddr)> {
    let header = Ipv6HeaderSlice::from_slice(packet).ok()?;
    if header.next_header() != IpNumber::UDP {
        return None;
    }
    let header_len = header.header_len();
    let total_len = header_len + usize::from(header.payload_length());
    parse_udp_payload(
        packet.get(header_len..total_len)?,
        header_len,
        header.source_addr().into(),
        header.destination_addr().into(),
    )
}

fn parse_udp_payload(
    ip_payload: &[u8],
    ip_header_len: usize,
    source: IpAddr,
    destination: IpAddr,
) -> Option<(Range<usize>, SocketAddr, SocketAddr)> {
    let udp = UdpHeaderSlice::from_slice(ip_payload).ok()?;
    let udp_len = usize::from(udp.length());
    if !(UdpHeader::LEN..=ip_payload.len()).contains(&udp_len) {
        return None;
    }
    Some((
        ip_header_len + UdpHeader::LEN..ip_header_len + udp_len,
        SocketAddr::new(source, udp.source_port()),
        SocketAddr::new(destination, udp.destination_port()),
    ))
}

/// Build a raw IP packet containing UDP data.
pub(crate) fn build_udp_packet(
    payload: &[u8],
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
) -> io::Result<PacketBuffer> {
    let builder = match (src_addr, dst_addr) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            PacketBuilder::ipv4(
                src.ip().octets(),
                dst.ip().octets(),
                64, // TTL matches the TCP stack for traffic routed beyond a tunnel peer.
            )
            .udp(src.port(), dst.port())
        }
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            PacketBuilder::ipv6(src.ip().octets(), dst.ip().octets(), 64)
                .udp(src.port(), dst.port())
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IP version mismatch between source and destination",
            ));
        }
    };
    let packet_len = builder.size(payload.len());
    let mut packet = PacketBuffer::with_capacity(packet_len);
    packet.resize(packet_len);
    builder
        .write(&mut &mut packet[..], payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_udp_fragments_are_not_standalone_datagrams() {
        for (more, offset, accepted) in [(false, 0, true), (true, 0, false), (false, 1, false)] {
            let mut packet = build_udp_packet(
                b"payload",
                "192.0.2.1:1234".parse().unwrap(),
                "198.51.100.1:53".parse().unwrap(),
            )
            .unwrap();
            packet[6] = u8::from(more) << 5;
            packet[7] = offset;
            assert_eq!(parse_udp_packet(packet).is_some(), accepted);
        }
    }

    #[test]
    fn udp_packets_allow_routed_internet_paths() {
        for (source, target) in [
            ("10.77.0.2:1234", "198.18.0.1:53"),
            ("[fd77::2]:1234", "[fd77::1]:53"),
        ] {
            let packet =
                build_udp_packet(b"data", source.parse().unwrap(), target.parse().unwrap())
                    .unwrap();
            let hop_limit = if packet[0] >> 4 == 4 {
                Ipv4HeaderSlice::from_slice(&packet).unwrap().ttl()
            } else {
                Ipv6HeaderSlice::from_slice(&packet).unwrap().hop_limit()
            };
            assert_eq!(hop_limit, 64);
        }
    }

    #[test]
    fn payload_ranges_preserve_ipv4_options_and_ignore_padding() {
        let src = "192.0.2.1:1234".parse().unwrap();
        let dst = "198.51.100.1:53".parse().unwrap();
        let mut bytes = build_udp_packet(b"payload", src, dst).unwrap().to_vec();
        bytes.splice(20..20, [0; 4]);
        bytes.extend_from_slice(b"padding");
        let length = bytes.len();
        bytes[0] = 0x46;
        bytes[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        let packet = PacketBuffer::copy_from_slice(&bytes);
        let pointer = packet.as_ptr();
        let (payload, actual_src, actual_dst) = parse_udp_packet(packet).unwrap();
        assert_eq!(payload.as_ptr(), pointer.wrapping_add(32));
        assert_eq!(&*payload, b"payload");
        assert_eq!((actual_src, actual_dst), (src, dst));
    }

    #[test]
    fn empty_udp_payloads_keep_addresses_for_both_families() {
        for (src, dst) in [
            ("192.0.2.1:1234", "198.51.100.1:53"),
            ("[2001:db8::1]:1234", "[2001:db8::2]:53"),
        ] {
            let (src, dst) = (src.parse().unwrap(), dst.parse().unwrap());
            let packet = build_udp_packet(b"", src, dst).unwrap();
            let (payload, actual_src, actual_dst) = parse_udp_packet(packet).unwrap();
            assert!(payload.is_empty());
            assert_eq!((actual_src, actual_dst), (src, dst));
        }
    }

    #[test]
    fn udp_lengths_are_bounded_by_the_ip_payload() {
        for (src, dst, ip_header_len) in [
            ("192.0.2.1:1234", "198.51.100.1:53", 20),
            ("[2001:db8::1]:1234", "[2001:db8::2]:53", 40),
        ] {
            let (src, dst) = (src.parse().unwrap(), dst.parse().unwrap());
            for length in [0u16, 7, 12] {
                let mut packet = build_udp_packet(b"abc", src, dst).unwrap();
                packet[ip_header_len + 4..ip_header_len + 6].copy_from_slice(&length.to_be_bytes());
                assert!(parse_udp_packet(packet).is_none());
            }
            let mut bytes = build_udp_packet(b"abc", src, dst).unwrap().to_vec();
            bytes.extend_from_slice(b"trailer");
            let (payload, _, _) = parse_udp_packet(PacketBuffer::copy_from_slice(&bytes)).unwrap();
            assert_eq!(&*payload, b"abc");
            bytes[ip_header_len + 4..ip_header_len + 6].copy_from_slice(&12u16.to_be_bytes());
            let packet = PacketBuffer::copy_from_slice(&bytes);
            assert!(parse_udp_packet(packet).is_none());
        }
    }

    #[test]
    fn ipv6_udp_requires_udp_in_the_base_header() {
        let src = "[2001:db8::1]:1234".parse().unwrap();
        let dst = "[2001:db8::2]:53".parse().unwrap();
        let mut bytes = build_udp_packet(b"data", src, dst).unwrap().to_vec();
        bytes.splice(40..40, [IpNumber::UDP.0, 0, 0, 0, 0, 0, 0, 0]);
        let payload_len = (bytes.len() - 40) as u16;
        bytes[4..6].copy_from_slice(&payload_len.to_be_bytes());
        bytes[6] = 0; // Hop-by-Hop Options header.
        assert!(parse_udp_packet(PacketBuffer::copy_from_slice(&bytes)).is_none());
    }

    #[test]
    fn test_build_and_parse_ipv4_udp() {
        let payload = b"hello world";
        let src = "192.168.1.1:12345".parse().unwrap();
        let dst = "10.0.0.1:80".parse().unwrap();

        let packet = build_udp_packet(payload, src, dst).unwrap();
        let (parsed_payload, parsed_src, parsed_dst) = parse_udp_packet(packet).unwrap();

        assert_eq!(&*parsed_payload, payload);
        assert_eq!(parsed_src, src);
        assert_eq!(parsed_dst, dst);
    }

    #[test]
    fn test_build_and_parse_ipv6_udp() {
        let payload = b"hello ipv6";
        let src: SocketAddr = "[2001:db8::1]:12345".parse().unwrap();
        let dst: SocketAddr = "[2001:db8::2]:80".parse().unwrap();

        let packet = build_udp_packet(payload, src, dst).unwrap();
        let (parsed_payload, parsed_src, parsed_dst) = parse_udp_packet(packet).unwrap();

        assert_eq!(&*parsed_payload, payload);
        assert_eq!(parsed_src, src);
        assert_eq!(parsed_dst, dst);
    }
}
