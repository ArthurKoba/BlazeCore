use alloc::vec::Vec;

use super::{ClientExtensions, Codec, Profile};
use crate::crypto::SecureRandom;
use crate::Error;

pub(super) const APPLICATION_SETTINGS: u16 = 0x44cd;
pub(super) type ExtensionOrder = [u16; EXTENSIONS.len()];

const EXTENSIONS: [(u16, &[u8]); 11] = [
    (0, &[]), // SNI comes from the resolved server name.
    (10, &[0, 8, 0x11, 0xec, 0, 0x1d, 0, 0x17, 0, 0x18]),
    (
        13,
        &[0, 18, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1],
    ),
    (16, &[]),        // ALPN comes from the configured application protocols.
    (27, &[2, 0, 2]), // Brotli.
    (43, &[2, 3, 4]), // TLS 1.3.
    (45, &[1, 1]),    // PSK with ephemeral key exchange.
    (51, &[]),        // Real hybrid and classical shares.
    (57, &[]),        // QUIC transport parameters from the transport.
    (APPLICATION_SETTINGS, &[]),
    (65037, &[]), // GREASE ECH.
];

pub(super) static CHROME: Profile = Profile {
    name: "chrome_quic_v1",
    ciphers: &[0x1301, 0x1302, 0x1303],
    key_shares: &[0x11ec, 0x1d],
    alpn: &[b"h3"],
    ech_payload_len: 144,
    shuffle: false, // The permutation is sampled once per QUIC connection below.
    extensions: &EXTENSIONS,
};

pub(super) fn extension_order(random: &dyn SecureRandom) -> Result<ExtensionOrder, Error> {
    let mut order = EXTENSIONS.map(|(kind, _)| kind);
    let mut seed = [0; 8];
    random.fill(&mut seed)?;
    let mut draws = u64::from_ne_bytes(seed);
    for index in (1..order.len()).rev() {
        let range = (index + 1) as u64;
        order.swap(index, (draws % range) as usize);
        draws /= range;
    }
    Ok(order)
}

pub(super) fn encode_application_settings(extensions: &ClientExtensions<'_>, output: &mut Vec<u8>) {
    let Some(protocols) = &extensions.protocols else {
        return;
    };
    let start = output.len();
    APPLICATION_SETTINGS.encode(output);
    0u16.encode(output);
    protocols.encode(output);
    let size = (output.len() - start - 4) as u16;
    output[start + 2..start + 4].copy_from_slice(&size.to_be_bytes());
}
