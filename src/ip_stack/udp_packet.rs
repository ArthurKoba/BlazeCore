//! Parsing and construction of IPv4 and IPv6 UDP packets.

use std::{io, net::SocketAddr, ops::Range};

use etherparse::PacketBuilder;
use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet, UdpPacket};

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
    let ip_packet = Ipv4Packet::new_checked(packet).ok()?;

    if ip_packet.next_header() != IpProtocol::Udp
        || ip_packet.more_frags()
        || ip_packet.frag_offset() != 0
    {
        return None;
    }

    let src_ip = ip_packet.src_addr();
    let dst_ip = ip_packet.dst_addr();
    let payload = ip_packet.payload();

    let udp_packet = UdpPacket::new_checked(payload).ok()?;
    let src_port = udp_packet.src_port();
    let dst_port = udp_packet.dst_port();

    let src_addr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            src_ip.octets()[0],
            src_ip.octets()[1],
            src_ip.octets()[2],
            src_ip.octets()[3],
        )),
        src_port,
    );
    let dst_addr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            dst_ip.octets()[0],
            dst_ip.octets()[1],
            dst_ip.octets()[2],
            dst_ip.octets()[3],
        )),
        dst_port,
    );

    let start = usize::from(ip_packet.header_len()) + 8;
    Some((
        start..start + udp_packet.payload().len(),
        src_addr,
        dst_addr,
    ))
}

fn parse_ipv6_udp(packet: &[u8]) -> Option<(Range<usize>, SocketAddr, SocketAddr)> {
    let ip_packet = Ipv6Packet::new_checked(packet).ok()?;

    if ip_packet.next_header() != IpProtocol::Udp {
        return None;
    }

    let src_ip = ip_packet.src_addr();
    let dst_ip = ip_packet.dst_addr();
    let payload = ip_packet.payload();

    let udp_packet = UdpPacket::new_checked(payload).ok()?;
    let src_port = udp_packet.src_port();
    let dst_port = udp_packet.dst_port();

    let src_addr = SocketAddr::new(
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(src_ip.octets())),
        src_port,
    );
    let dst_addr = SocketAddr::new(
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(dst_ip.octets())),
        dst_port,
    );

    let start = 40 + 8;
    Some((
        start..start + udp_packet.payload().len(),
        src_addr,
        dst_addr,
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
        for (more, offset, accepted) in [(false, 0, true), (true, 0, false), (false, 8, false)] {
            let mut packet = build_udp_packet(
                b"payload",
                "192.0.2.1:1234".parse().unwrap(),
                "198.51.100.1:53".parse().unwrap(),
            )
            .unwrap();
            let mut ip = Ipv4Packet::new_unchecked(&mut *packet);
            ip.set_dont_frag(false);
            ip.set_more_frags(more);
            ip.set_frag_offset(offset);
            ip.fill_checksum();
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
                Ipv4Packet::new_checked(&*packet).unwrap().hop_limit()
            } else {
                Ipv6Packet::new_checked(&*packet).unwrap().hop_limit()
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
        let mut ip = Ipv4Packet::new_unchecked(&mut bytes);
        ip.set_header_len(24);
        ip.set_total_len(length as u16);
        ip.fill_checksum();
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
    fn malformed_udp_lengths_do_not_create_payload_views() {
        let src = "192.0.2.1:1234".parse().unwrap();
        let dst = "198.51.100.1:53".parse().unwrap();
        for length in [7, 12] {
            let mut packet = build_udp_packet(b"abc", src, dst).unwrap();
            UdpPacket::new_unchecked(&mut packet[20..]).set_len(length);
            assert!(parse_udp_packet(packet).is_none());
        }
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
