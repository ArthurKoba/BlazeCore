use super::super::codec::Messages;
use super::*;

const FAMILY: WireguardFamily = WireguardFamily(42, Protocol::Wireguard);
const INDEX: NonZeroU32 = NonZeroU32::new(21).unwrap();

fn request(command: u8) -> Request {
    Request::new(FAMILY.0, 2, 1, 11, command, VERSION)
}

fn encode_snapshot(update: bool, port: u16) -> Request {
    let mut message = request(GET_DEVICE);
    // The kernel repeats the device header if its first peer is continued.
    select_interface(&mut message, INDEX).unwrap();
    message.attribute(DEVICE_PRIVATE_KEY, &[3; 32]).unwrap();
    message.attribute(DEVICE_PUBLIC_KEY, &[5; 32]).unwrap();
    message
        .attribute(DEVICE_LISTEN_PORT, &port.to_ne_bytes())
        .unwrap();
    message
        .attribute(DEVICE_FWMARK, &9u32.to_ne_bytes())
        .unwrap();
    message.attribute(DEVICE_IFNAME, b"core-wg\0").unwrap();
    message
        .nested(DEVICE_PEERS, |request| {
            request.nested(0, |request| {
                request.attribute(PEER_PUBLIC_KEY, &[6; 32])?;
                if !update {
                    request.attribute(PEER_PRESHARED_KEY, &[7; 32])?;
                    request.attribute(PEER_KEEPALIVE, &25u16.to_ne_bytes())?;
                    put_endpoint(request, "[fe80::a%2]:51821".parse().unwrap())?;
                    request.attribute(PEER_HANDSHAKE, &[0; 16])?;
                    request.attribute(PEER_RX_BYTES, &81u64.to_ne_bytes())?;
                    request.attribute(PEER_TX_BYTES, &25u64.to_ne_bytes())?;
                }
                let prefix: IpNetwork = if update {
                    "2001:db8::/32"
                } else {
                    "192.0.2.0/24"
                }
                .parse()
                .unwrap();
                request.nested(PEER_PREFIXES, |request| {
                    request.nested(0, |request| put_prefix(request, prefix))
                })
            })
        })
        .unwrap();
    message
}

#[test]
fn netlink_wireguard_readback_combines_same_peer_prefix_continuation() {
    let mut device = DeviceDump::new(
        INDEX,
        DeviceExpectation {
            psk: Some(&[7; 32]),
            peers: &[],
            ..Default::default()
        },
    );
    for update in [false, true] {
        let mut encoded = encode_snapshot(update, 51820);
        let reply = Messages::new(encoded.finish())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        device.receive(FAMILY, reply).unwrap();
    }
    let mut result = device.finish().unwrap();
    assert_eq!(result.index, INDEX);
    assert_eq!(result.name, b"core-wg");
    assert!(result.has_private_key);
    assert_eq!(result.public_key, Some([5; 32]));
    assert_eq!(result.listen_port, 51820);
    assert_eq!(result.fwmark, 9);
    assert_continued_peer(&result.peers.remove(0));
}

fn assert_continued_peer(peer: &PeerSnapshot) {
    assert_eq!(peer.public_key, [6; 32]);
    assert!(peer.has_preshared_key);
    assert!(peer.preshared_key_matches);
    assert_eq!(peer.endpoint, Some("[fe80::a%2]:51821".parse().unwrap()));
    assert_eq!(peer.keepalive, 25);
    assert_eq!(peer.last_handshake, None);
    assert_eq!((peer.rx_bytes, peer.tx_bytes), (81, 25));
    assert_eq!(
        peer.allowed_ips,
        [
            "192.0.2.0/24".parse::<IpNetwork>().unwrap(),
            "2001:db8::/32".parse::<IpNetwork>().unwrap(),
        ]
    );
}

#[test]
fn netlink_wireguard_readback_rejects_changed_or_duplicate_device_fields() {
    let mut first = encode_snapshot(false, 51820);
    let mut changed = encode_snapshot(true, 51821);
    let mut device = DeviceDump::new(
        INDEX,
        DeviceExpectation {
            psk: Some(&[6; 32]),
            ..Default::default()
        },
    );
    let first = Messages::new(first.finish())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    device.receive(FAMILY, first).unwrap();
    assert!(!&device.peers[0].preshared_key_matches);
    let changed = Messages::new(changed.finish())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert!(device.receive(FAMILY, changed).is_err());

    let mut repeated = encode_snapshot(false, 51820);
    repeated
        .attribute(DEVICE_LISTEN_PORT, &51820u16.to_ne_bytes())
        .unwrap();
    let repeated = Messages::new(repeated.finish())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let mut device = DeviceDump::new(INDEX, DeviceExpectation::default());
    assert!(device.receive(FAMILY, repeated).is_err());
}

#[test]
fn netlink_wireguard_set_encodes_scoped_peer_and_clears_entire_profile() {
    let prefix = ["192.0.2.33/24".parse().unwrap()];
    let expected = "198.51.100.3:51820".parse().unwrap();
    let changes = DeviceChanges::Configure {
        private_key: &[1; 32],
        listen_port: 51821,
        fwmark: 9,
        peers: &[PeerConfig {
            public_key: &[2; 32],
            preshared_key: Some(&[3; 32]),
            endpoint: Some(expected),
            keepalive: 15,
            allowed_ips: &prefix,
        }],
    };
    for (changes, clear) in [(changes, false), (DeviceChanges::Clear, true)] {
        let mut command = request(SET_DEVICE);
        set_interface(&mut command, INDEX, Protocol::Wireguard, changes).unwrap();
        let command = Messages::new(command.finish())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let attributes: Vec<_> = command
            .generic(SET_DEVICE, VERSION)
            .unwrap()
            .collect::<io::Result<_>>()
            .unwrap();
        let get = |kind| {
            attributes
                .iter()
                .find(|attribute| attribute.kind == kind)
                .unwrap()
        };
        assert_eq!(
            get(DEVICE_IFINDEX).scalar::<4>().unwrap(),
            INDEX.get().to_ne_bytes()
        );
        assert_eq!(
            get(DEVICE_FLAGS).scalar::<4>().unwrap(),
            REPLACE_PEERS.to_ne_bytes()
        );
        assert_eq!(get(DEVICE_PRIVATE_KEY).data, &[u8::from(!clear); 32]);
        if clear {
            assert!(
                !attributes
                    .iter()
                    .any(|attribute| attribute.kind == DEVICE_PEERS)
            );
            assert_eq!(get(DEVICE_LISTEN_PORT).scalar::<2>().unwrap(), [0; 2]);
            assert_eq!(get(DEVICE_FWMARK).scalar::<4>().unwrap(), [0; 4]);
        } else {
            let mut peers = get(DEVICE_PEERS).nested().unwrap();
            let peer = peers.next().unwrap().unwrap();
            let peer =
                PeerReadback::parse(peer.nested().unwrap(), Some(&[3; 32]), Protocol::Wireguard)
                    .unwrap()
                    .finish()
                    .unwrap();
            assert_eq!(peer.public_key, [2; 32]);
            assert!(peer.has_preshared_key);
            assert_eq!(peer.endpoint, Some(expected));
            assert_eq!(peer.keepalive, 15);
            assert_eq!(
                peer.allowed_ips,
                ["192.0.2.0/24".parse::<IpNetwork>().unwrap()]
            );
            assert!(peers.next().is_none());
        }
    }
}

fn change_attributes(command: &mut Request) -> Vec<Attribute<'_>> {
    Messages::new(command.finish())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .generic(SET_DEVICE, VERSION)
        .unwrap()
        .collect::<io::Result<_>>()
        .unwrap()
}

fn attribute_kinds(attributes: &[Attribute<'_>]) -> Vec<u16> {
    attributes.iter().map(|attribute| attribute.kind).collect()
}

#[test]
fn identity_setup_leaves_socket_and_device_flags_unmodified() {
    let prefix = ["2001:db8:20::1/128".parse().unwrap()];
    let mut command = request(SET_DEVICE);
    set_interface(
        &mut command,
        INDEX,
        Protocol::Wireguard,
        DeviceChanges::ConfigureIdentity {
            private_key: &[1; 32],
            peers: &[PeerConfig {
                public_key: &[2; 32],
                preshared_key: None,
                endpoint: Some("192.0.2.2:51821".parse().unwrap()),
                keepalive: 0,
                allowed_ips: &prefix,
            }],
        },
    )
    .unwrap();
    let attributes = change_attributes(&mut command);
    assert_eq!(
        attribute_kinds(&attributes),
        [DEVICE_IFINDEX, DEVICE_PRIVATE_KEY, DEVICE_PEERS]
    );
    assert_eq!(attributes[1].data, &[1; 32]);
}

#[test]
fn identity_cleanup_clears_only_the_private_key_and_named_peer() {
    let mut command = request(SET_DEVICE);
    set_interface(
        &mut command,
        INDEX,
        Protocol::Wireguard,
        DeviceChanges::ClearIdentity {
            private_key: true,
            peers: &[[2; 32]],
        },
    )
    .unwrap();
    let attributes = change_attributes(&mut command);
    assert_eq!(
        attribute_kinds(&attributes),
        [DEVICE_IFINDEX, DEVICE_PRIVATE_KEY, DEVICE_PEERS]
    );
    assert_eq!(attributes[1].data, &[0; 32]);
    let mut peers = attributes[2].nested().unwrap();
    let peer = peers.next().unwrap().unwrap();
    assert!(peers.next().is_none());
    let fields = peer
        .nested()
        .unwrap()
        .collect::<io::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(attribute_kinds(&fields), [PEER_PUBLIC_KEY, PEER_FLAGS]);
    assert_eq!(fields[0].data, &[2; 32]);
    assert_eq!(fields[1].scalar::<4>().unwrap(), REMOVE_PEER.to_ne_bytes());
}

#[test]
fn identity_cleanup_leaves_absent_key_untouched() {
    let mut command = request(SET_DEVICE);
    set_interface(
        &mut command,
        INDEX,
        Protocol::Wireguard,
        DeviceChanges::ClearIdentity {
            private_key: false,
            peers: &[[2; 32]],
        },
    )
    .unwrap();
    assert_eq!(
        attribute_kinds(&change_attributes(&mut command)),
        [DEVICE_IFINDEX, DEVICE_PEERS]
    );
}
