use super::*;

fn fill_ipv4_checksum(bytes: &mut [u8]) {
    bytes[10..12].fill(0);
    let header_len = usize::from(bytes[0] & 0x0f) * 4;
    let (words, _) = bytes[..header_len].as_chunks::<2>();
    let sum: u32 = words
        .iter()
        .map(|word| u32::from(u16::from_be_bytes(*word)))
        .sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    let checksum = !(((folded & 0xffff) + (folded >> 16)) as u16);
    bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
}

fn ipv4() -> Vec<u8> {
    let mut bytes = vec![0; 28];
    bytes[0] = 0x45;
    bytes[3] = 28;
    bytes[8] = 64;
    bytes[9] = 1; // ICMP
    bytes[12..20].copy_from_slice(&[192, 0, 2, 1, 198, 51, 100, 4]);
    fill_ipv4_checksum(&mut bytes);
    bytes
}

fn ipv6() -> Vec<u8> {
    let mut bytes = vec![0; 48];
    bytes[0] = 0x60;
    bytes[5] = 8;
    bytes[6] = 58; // ICMPv6
    bytes[7] = 64;
    for (offset, address) in [(8, "2001:db8::1"), (24, "2001:db8::2")] {
        let address: std::net::Ipv6Addr = address.parse().unwrap();
        bytes[offset..offset + 16].copy_from_slice(&address.octets());
    }
    bytes
}

#[test]
fn raw_packet_extracts_only_the_ip_addresses_for_both_families() {
    for (bytes, source, destination) in [
        (ipv4(), "192.0.2.1", "198.51.100.4"),
        (ipv6(), "2001:db8::1", "2001:db8::2"),
    ] {
        let mtu = bytes.len() as u16;
        assert_eq!(
            addresses(&bytes, mtu),
            Ok(PacketAddresses {
                source: source.parse().unwrap(),
                destination: destination.parse().unwrap(),
            })
        );
        assert_eq!(addresses(&bytes, mtu - 1), Err(PacketRejection::TooLarge));
    }
}

#[test]
fn raw_packet_rejects_trailing_or_truncated_ip_bytes() {
    for mut bytes in [ipv4(), ipv6()] {
        let size = bytes.len();
        assert_eq!(
            addresses(&bytes[..size - 1], 1280),
            Err(PacketRejection::Malformed)
        );
        bytes.push(0);
        assert_eq!(addresses(&bytes, 1280), Err(PacketRejection::Malformed));
    }
    let mut bytes = ipv4();
    bytes[8] -= 1;
    assert_eq!(addresses(&bytes, 1280), Err(PacketRejection::Malformed));

    let mut bytes = ipv4();
    bytes[6] = 0x80;
    fill_ipv4_checksum(&mut bytes);
    assert_eq!(addresses(&bytes, 1280), Err(PacketRejection::Malformed));

    let mut bytes = ipv6();
    bytes.truncate(40);
    bytes[5] = 0;
    assert_eq!(addresses(&bytes, 1280), Err(PacketRejection::Malformed));
}

#[test]
fn raw_packet_rejects_options_fragmentation_and_ipv6_extensions() {
    for (header, flags, offset) in [(0x46, 0, 0), (0x45, 0x20, 0), (0x45, 0, 1)] {
        let mut bytes = ipv4();
        bytes[0] = header;
        bytes[6] = flags;
        bytes[7] = offset;
        fill_ipv4_checksum(&mut bytes);
        assert_eq!(addresses(&bytes, 1280), Err(PacketRejection::Unsupported));
    }
    let mut bytes = ipv4();
    bytes[0] = 0x46;
    fill_ipv4_checksum(&mut bytes);
    bytes[20] = 1;
    assert_eq!(addresses(&bytes, 1280), Err(PacketRejection::Malformed));

    for header in [0, 43, 44, 60] {
        let mut bytes = ipv6();
        bytes[6] = header;
        assert_eq!(addresses(&bytes, 1280), Err(PacketRejection::Unsupported));
    }
}

#[test]
fn raw_ipv4_does_not_restrict_the_protocol_number() {
    let mut bytes = ipv4();
    bytes[9] = 253;
    fill_ipv4_checksum(&mut bytes);
    assert!(addresses(&bytes, 1280).is_ok());

    bytes.truncate(20);
    bytes[3] = 20;
    fill_ipv4_checksum(&mut bytes);
    assert!(addresses(&bytes, 1280).is_ok());
}

#[test]
fn raw_packet_rejects_mapped_and_non_unicast_addresses() {
    let mut bytes = ipv6();
    bytes[8..24].copy_from_slice(
        &"::ffff:192.0.2.1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    assert_eq!(
        addresses(&bytes, 1280),
        Err(PacketRejection::InvalidAddress)
    );
    let mut bytes = ipv4();
    bytes[16..20].copy_from_slice(&[255; 4]);
    fill_ipv4_checksum(&mut bytes);
    assert_eq!(
        addresses(&bytes, 1280),
        Err(PacketRejection::InvalidAddress)
    );
    bytes[16..20].copy_from_slice(&[127, 0, 0, 2]);
    fill_ipv4_checksum(&mut bytes);
    assert_eq!(
        addresses(&bytes, 1280),
        Err(PacketRejection::InvalidAddress)
    );
}
