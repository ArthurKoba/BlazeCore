use super::*;

fn family_reply(name: &[u8], version: u32, max_attribute: u32) -> Request {
    let mut reply = Request::new(CONTROL, 2, 1, 41, NEW_FAMILY, 2);
    reply.attribute(FAMILY_NAME, name).unwrap();
    reply.attribute(FAMILY_ID, &42u16.to_ne_bytes()).unwrap();
    reply
        .attribute(FAMILY_VERSION, &version.to_ne_bytes())
        .unwrap();
    reply
        .attribute(FAMILY_HEADER_SIZE, &0u32.to_ne_bytes())
        .unwrap();
    reply
        .attribute(FAMILY_MAX_ATTRIBUTE, &max_attribute.to_ne_bytes())
        .unwrap();
    reply
}

#[test]
fn netlink_wireguard_family_requires_the_expected_abi() {
    for (name, version, result) in [
        (&b"wireguard\0"[..], 1, Ok(Some(42))),
        (&b"other\0"[..], 1, Ok(None)),
        (&b"wireguard\0"[..], 2, Err(io::ErrorKind::Unsupported)),
    ] {
        let mut reply = family_reply(name, version, 8);
        let message = Messages::new(reply.finish())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(
            tunnel_family(&message, Protocol::Wireguard).map_err(|error| error.kind()),
            result
        );
    }
}

#[test]
fn netlink_amneziawg_family_checks_exact_abi_shape() {
    for (version, max_attribute, result) in [
        (3, 34, Ok(Some(42))),
        (3, 33, Err(io::ErrorKind::Unsupported)),
        (1, 34, Err(io::ErrorKind::Unsupported)),
    ] {
        let mut reply = family_reply(b"amneziawg\0", version, max_attribute);
        let message = Messages::new(reply.finish())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(
            tunnel_family(&message, Protocol::Amneziawg).map_err(|error| error.kind()),
            result
        );
        assert_eq!(tunnel_family(&message, Protocol::Wireguard).unwrap(), None);
    }
}

#[test]
fn netlink_rejects_bad_outer_and_nested_lengths() {
    let mut short = [0; HEADER_LEN];
    short[..4].copy_from_slice(&((HEADER_LEN + 1) as u32).to_ne_bytes());
    assert!(Messages::new(&short).unwrap().next().unwrap().is_err());
    let mut request = Request::new(CONTROL, 2, 1, 42, NEW_FAMILY, 2);
    request.attribute(FAMILY_ID, &[0; 2]).unwrap();
    let mut message = request.finish().to_vec();
    message[20..22].copy_from_slice(&3u16.to_ne_bytes());
    let message = Messages::new(&message).unwrap().next().unwrap().unwrap();
    assert!(
        message
            .generic(NEW_FAMILY, 2)
            .unwrap()
            .next()
            .unwrap()
            .is_err()
    );
}

#[test]
fn netlink_ack_checks_its_request_header_and_redacts_extensions() {
    fn message(payload: &[u8]) -> Message<'_> {
        Message {
            kind: 2,
            flags: 0,
            sequence: 1,
            port: 41,
            payload,
        }
    }

    let mut request = Request::new(42, 5, 1, 41, 1, 1);
    let echoed = request.finish()[..HEADER_LEN].to_vec();
    let mut payload = 0i32.to_ne_bytes().to_vec();
    payload.extend_from_slice(&echoed);
    payload.extend_from_slice(b"never display the extension");
    assert!(message(&payload).ack(&request).is_ok());
    payload[..4].copy_from_slice(&(-libc::EPERM).to_ne_bytes());
    let error = message(&payload).ack(&request).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    assert!(!error.to_string().contains("extension"));
    payload[4 + 8] ^= 1;
    assert_eq!(
        message(&payload).ack(&request).unwrap_err().kind(),
        io::ErrorKind::InvalidData,
    );
}
