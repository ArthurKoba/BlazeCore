use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{AES_128, EncryptingKey, EncryptionContext, UnboundCipherKey};

const HEADER_LEN: usize = 12;
const TAG_LEN: usize = 16;

#[derive(Clone, Copy)]
pub(super) enum Role {
    Client,
    Server,
}

fn derive<const N: usize>(key: &EncryptingKey, salt: &[u8], label: u8) -> [u8; N] {
    // RFC 3711 AES-CM PRF, kdr=0. RFC 7714 uses a 12-byte master salt;
    // append two zero bytes for the legacy KDF salt and two for the block counter.
    let mut counter = [0; 16];
    counter[..12].copy_from_slice(salt);
    counter[7] ^= label;
    let mut derived = [0; N];
    key.less_safe_encrypt(&mut derived, EncryptionContext::Iv128(counter.into()))
        .expect("derive the SRTP test key or salt");
    derived
}

fn session_keys(export: &[u8; 56], sender: Role) -> (LessSafeKey, [u8; 12]) {
    // RFC 5764 exporter layout. The receiving peer uses the sender's lane.
    let (master_key, master_salt) = match sender {
        Role::Client => (&export[..16], &export[32..44]),
        Role::Server => (&export[16..32], &export[44..]),
    };
    let master = UnboundCipherKey::new(&AES_128, master_key).expect("load the SRTP master key");
    let master = EncryptingKey::ctr(master).expect("initialize the SRTP key derivation");
    let cipher_key = derive::<16>(&master, master_salt, 0);
    let salt = derive::<12>(&master, master_salt, 2);
    let key = UnboundKey::new(&AES_128_GCM, &cipher_key).expect("load the SRTP test cipher");
    (LessSafeKey::new(key), salt)
}

fn nonce(header: &[u8; HEADER_LEN], salt: [u8; 12]) -> Nonce {
    // RFC 7714 §8.1. The fixture sends one RTP packet per sender with ROC zero.
    let mut iv = [0; 12];
    iv[2..6].copy_from_slice(&header[8..12]);
    iv[10..].copy_from_slice(&header[2..4]);
    for (byte, salt_byte) in iv.iter_mut().zip(salt) {
        *byte ^= salt_byte;
    }
    Nonce::assume_unique_for_key(iv)
}

pub(super) fn protect(
    export: &[u8; 56],
    sender: Role,
    header: [u8; HEADER_LEN],
    payload: &[u8],
) -> Vec<u8> {
    assert!(header[0] == 0x80, "fixture requires a fixed RTP v2 header");
    let (key, salt) = session_keys(export, sender);
    let mut packet = Vec::with_capacity(HEADER_LEN + payload.len() + TAG_LEN);
    packet.extend_from_slice(&header);
    packet.extend_from_slice(payload);
    let tag = key
        .seal_in_place_separate_tag(
            nonce(&header, salt),
            Aad::from(header),
            &mut packet[HEADER_LEN..],
        )
        .expect("encrypt the SRTP test packet");
    packet.extend_from_slice(tag.as_ref());
    packet
}

pub(super) fn unprotect(
    export: &[u8; 56],
    sender: Role,
    packet: &[u8],
) -> Option<([u8; HEADER_LEN], Vec<u8>)> {
    let (header, protected) = packet.split_at_checked(HEADER_LEN)?;
    let header = <[u8; HEADER_LEN]>::try_from(header).ok()?;
    if header[0] != 0x80 || protected.len() < TAG_LEN {
        return None;
    }
    let (key, salt) = session_keys(export, sender);
    let mut payload = protected.to_vec();
    let length = key
        .open_in_place(nonce(&header, salt), Aad::from(header), &mut payload)
        .ok()?
        .len();
    payload.truncate(length);
    Some((header, payload))
}

#[test]
fn srtp_aead_aes128_gcm_matches_libsrtp_known_answer() {
    // libSRTP v2.7.0 test/srtp_driver.c: srtp_validate_gcm and test_key_gcm.
    let master_key = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let master_salt = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
    ];
    let header = [
        0x80, 0x0f, 0x12, 0x34, 0xde, 0xca, 0xfb, 0xad, 0xca, 0xfe, 0xba, 0xbe,
    ];
    let payload = [0xab; 16];
    let expected = [
        0x80, 0x0f, 0x12, 0x34, 0xde, 0xca, 0xfb, 0xad, 0xca, 0xfe, 0xba, 0xbe, 0xc5, 0x00, 0x2e,
        0xde, 0x04, 0xcf, 0xdd, 0x2e, 0xb9, 0x11, 0x59, 0xe0, 0x88, 0x0a, 0xa0, 0x6e, 0xd2, 0x97,
        0x68, 0x26, 0xf7, 0x96, 0xb2, 0x01, 0xdf, 0x31, 0x31, 0xa1, 0x27, 0xe8, 0xa3, 0x92,
    ];
    for (sender, receiver, key_offset, salt_offset) in [
        (Role::Client, Role::Server, 0, 32),
        (Role::Server, Role::Client, 16, 44),
    ] {
        let mut export = [0x5a; 56];
        export[key_offset..key_offset + 16].copy_from_slice(&master_key);
        export[salt_offset..salt_offset + 12].copy_from_slice(&master_salt);
        assert!(protect(&export, sender, header, &payload) == expected);
        assert!(
            unprotect(&export, sender, &expected)
                .is_some_and(|(parsed, decrypted)| parsed == header && decrypted == payload)
        );
        assert!(unprotect(&export, receiver, &expected).is_none());
        let mut changed_header = expected;
        changed_header[4] ^= 1;
        assert!(unprotect(&export, sender, &changed_header).is_none());
    }
}
