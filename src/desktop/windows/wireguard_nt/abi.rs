//! Read-only WireGuardNT SDK 1.1 configuration ABI.

use std::{
    io,
    mem::{align_of, offset_of, size_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
};

use aws_lc_rs::digest::{Context, SHA256};
use ipnetwork::IpNetwork;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

#[repr(C, align(8))]
struct RawInterface {
    flags: u32,
    listen_port: u16,
    private_key: [u8; 32],
    public_key: [u8; 32],
    peers_count: u32,
}

#[repr(C, align(8))]
struct RawPeer {
    flags: u32,
    version: u32,
    public_key: [u8; 32],
    preshared_key: [u8; 32],
    keepalive: u16,
    endpoint: SOCKADDR_INET,
    tx_bytes: u64,
    rx_bytes: u64,
    last_handshake: u64,
    prefix_count: u32,
}

#[repr(C, align(8))]
struct RawPrefix {
    address: [u8; 16],
    family: u16,
    cidr: u8,
    flags: u32,
}

const _: () = {
    assert!(size_of::<RawInterface>() == 80 && align_of::<RawInterface>() == 8);
    assert!(size_of::<RawPeer>() == 136 && align_of::<RawPeer>() == 8);
    assert!(size_of::<RawPrefix>() == 24 && align_of::<RawPrefix>() == 8);
    assert!(offset_of!(RawInterface, peers_count) == 72);
    assert!(offset_of!(RawPeer, endpoint) == 76 && offset_of!(RawPeer, prefix_count) == 128);
    assert!(offset_of!(RawPrefix, flags) == 20);
};

const MAX_PREFIXES: usize = 256;
const INTERFACE_FLAGS: u32 = 0b111;
const PEER_EXPECTED_FLAGS: u32 = 0b1101;
const PEER_PRESHARED_KEY: u32 = 1 << 1;

pub(super) struct Snapshot {
    pub(super) public_key: [u8; 32],
    pub(super) listen_port: u16,
    pub(super) peers: Vec<PeerSnapshot>,
}

pub(super) struct PeerSnapshot {
    pub(super) public_key: [u8; 32],
    pub(super) endpoint: SocketAddr,
    pub(super) keepalive: u16,
    pub(super) allowed_ips: Vec<IpNetwork>,
}

impl Snapshot {
    pub(super) fn fingerprint(&self) -> [u8; 32] {
        let mut digest = Context::new(&SHA256);
        digest.update(&self.public_key);
        digest.update(&self.listen_port.to_be_bytes());
        digest.update(&(self.peers.len() as u32).to_be_bytes());
        for peer in &self.peers {
            digest.update(&peer.public_key);
            digest.update(&peer.keepalive.to_be_bytes());
            digest.update(&peer.endpoint.port().to_be_bytes());
            match peer.endpoint {
                SocketAddr::V4(endpoint) => {
                    digest.update(&[4]);
                    digest.update(&endpoint.ip().octets());
                }
                SocketAddr::V6(endpoint) => {
                    digest.update(&[6]);
                    digest.update(&endpoint.ip().octets());
                    digest.update(&endpoint.scope_id().to_be_bytes());
                    digest.update(&endpoint.flowinfo().to_be_bytes());
                }
            }
            digest.update(&(peer.allowed_ips.len() as u32).to_be_bytes());
            for prefix in &peer.allowed_ips {
                match prefix.network() {
                    IpAddr::V4(address) => {
                        digest.update(&[4, prefix.prefix()]);
                        digest.update(&address.octets());
                    }
                    IpAddr::V6(address) => {
                        digest.update(&[6, prefix.prefix()]);
                        digest.update(&address.octets());
                    }
                }
            }
        }
        digest.finish().as_ref().try_into().unwrap()
    }
}

pub(super) fn decode(bytes: &[u8]) -> io::Result<Snapshot> {
    let (interface, rest) = bytes
        .split_at_checked(size_of::<RawInterface>())
        .ok_or_else(malformed)?;
    let count = u32_at(interface, offset_of!(RawInterface, peers_count)) as usize;
    if !(1..=64).contains(&count)
        || u32_at(interface, offset_of!(RawInterface, flags)) != INTERFACE_FLAGS
    {
        return Err(malformed());
    }
    let mut peers = Vec::new();
    let mut remaining = rest;
    for _ in 0..count {
        let (peer, rest) = decode_peer(remaining)?;
        remaining = rest;
        peers.push(peer);
    }
    if !remaining.is_empty() {
        return Err(malformed());
    }
    peers.sort_by_key(|peer| peer.public_key);
    if peers.windows(2).any(|p| p[0].public_key == p[1].public_key) {
        return Err(malformed());
    }
    Ok(Snapshot {
        public_key: get(interface, offset_of!(RawInterface, public_key)),
        listen_port: u16_at(interface, offset_of!(RawInterface, listen_port)),
        peers,
    })
}
fn decode_peer(bytes: &[u8]) -> io::Result<(PeerSnapshot, &[u8])> {
    let (peer, rest) = bytes
        .split_at_checked(size_of::<RawPeer>())
        .ok_or_else(malformed)?;
    let flags = u32_at(peer, offset_of!(RawPeer, flags));
    if flags & PEER_PRESHARED_KEY != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WireGuardNT preset does not support a preconfigured preshared key",
        ));
    }
    if flags != PEER_EXPECTED_FLAGS || u32_at(peer, offset_of!(RawPeer, version)) != 1 {
        return Err(malformed());
    }
    let count = u32_at(peer, offset_of!(RawPeer, prefix_count)) as usize;
    if !(1..=MAX_PREFIXES).contains(&count) {
        return Err(malformed());
    }
    let (prefixes, rest) = rest
        .split_at_checked(count * size_of::<RawPrefix>())
        .ok_or_else(malformed)?;
    let (prefixes, remainder) = prefixes.as_chunks::<{ size_of::<RawPrefix>() }>();
    if !remainder.is_empty() {
        return Err(malformed());
    }
    let mut allowed_ips = prefixes
        .iter()
        .map(read_prefix)
        .collect::<io::Result<Vec<_>>>()?;
    allowed_ips.sort_unstable();
    Ok((
        PeerSnapshot {
            public_key: get(peer, offset_of!(RawPeer, public_key)),
            endpoint: read_endpoint(
                &peer[offset_of!(RawPeer, endpoint)..][..size_of::<SOCKADDR_INET>()],
            )?,
            keepalive: u16_at(peer, offset_of!(RawPeer, keepalive)),
            allowed_ips,
        },
        rest,
    ))
}

fn read_prefix(prefix: &[u8; size_of::<RawPrefix>()]) -> io::Result<IpNetwork> {
    let address = match u16_at(prefix, offset_of!(RawPrefix, family)) {
        AF_INET => IpAddr::V4(Ipv4Addr::from(get::<4>(prefix, 0))),
        AF_INET6 => IpAddr::V6(Ipv6Addr::from(get::<16>(prefix, 0))),
        _ => return Err(malformed()),
    };
    let prefix_len = prefix[offset_of!(RawPrefix, cidr)];
    let network = IpNetwork::new(address, prefix_len).map_err(|_| malformed())?;
    if network.network() != address || u32_at(prefix, offset_of!(RawPrefix, flags)) != 0 {
        return Err(malformed());
    }
    Ok(network)
}

fn read_endpoint(bytes: &[u8]) -> io::Result<SocketAddr> {
    let port = u16::from_be_bytes(get(bytes, 2));
    match u16_at(bytes, 0) {
        AF_INET => Ok(SocketAddr::new(
            Ipv4Addr::from(get::<4>(bytes, 4)).into(),
            port,
        )),
        AF_INET6 => Ok(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(get::<16>(bytes, 8)),
            port,
            u32::from_be_bytes(get(bytes, 4)),
            u32_at(bytes, 24),
        ))),
        _ => Err(malformed()),
    }
}

fn get<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    bytes[offset..offset + N].try_into().unwrap()
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_ne_bytes(get(bytes, offset))
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(get(bytes, offset))
}

fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid WireGuardNT configuration readback",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured() -> [u8; 240] {
        let mut bytes = [0; 240];
        bytes[..4].copy_from_slice(&0b111u32.to_ne_bytes());
        bytes[4..6].copy_from_slice(&51820u16.to_ne_bytes());
        bytes[38..70].fill(5);
        bytes[72..76].copy_from_slice(&1u32.to_ne_bytes());
        let peer = &mut bytes[80..216];
        peer[..4].copy_from_slice(&0b1101u32.to_ne_bytes());
        peer[4..8].copy_from_slice(&1u32.to_ne_bytes());
        peer[8..40].fill(6);
        peer[72..74].copy_from_slice(&25u16.to_ne_bytes());
        peer[76..78].copy_from_slice(&AF_INET.to_ne_bytes());
        peer[78..80].copy_from_slice(&51820u16.to_be_bytes());
        peer[80..84].copy_from_slice(&[192, 0, 2, 2]);
        peer[128..132].copy_from_slice(&1u32.to_ne_bytes());
        bytes[216..220].copy_from_slice(&[198, 51, 100, 0]);
        bytes[232..234].copy_from_slice(&AF_INET.to_ne_bytes());
        bytes[234] = 24;
        bytes
    }

    #[test]
    fn readback_binds_the_complete_fixed_profile_including_endpoint() {
        let mut bytes = configured();
        let initial = decode(&bytes).unwrap();
        assert_eq!(
            initial.peers[0].endpoint,
            "192.0.2.2:51820".parse().unwrap()
        );
        assert_eq!(
            initial.peers[0].allowed_ips,
            ["198.51.100.0/24".parse::<IpNetwork>().unwrap()]
        );
        bytes[163] = 3;
        let learned = decode(&bytes).unwrap();
        assert_ne!(initial.peers[0].endpoint, learned.peers[0].endpoint);
        assert_ne!(initial.fingerprint(), learned.fingerprint());
        bytes[88] = 9;
        assert_ne!(initial.fingerprint(), decode(&bytes).unwrap().fingerprint());
    }

    #[test]
    fn readback_refuses_partial_or_preshared_key_state() {
        let mut bytes = configured();
        assert!(decode(&bytes[..bytes.len() - 1]).is_err());
        bytes[80] |= PEER_PRESHARED_KEY as u8;
        assert_eq!(
            decode(&bytes).err().unwrap().kind(),
            io::ErrorKind::Unsupported
        );
    }
}

#[cfg(test)]
mod default_tests {
    use super::*;
    #[test]
    fn default_prefix_readback_is_valid_for_both_ip_families() {
        for family in [AF_INET, AF_INET6] {
            let mut prefix = [0u8; size_of::<RawPrefix>()];
            prefix[offset_of!(RawPrefix, family)..][..2].copy_from_slice(&family.to_ne_bytes());
            let parsed = read_prefix(&prefix).unwrap();
            assert_eq!(parsed.prefix(), 0);
        }
    }
}
