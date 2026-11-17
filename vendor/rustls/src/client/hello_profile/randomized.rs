//! Weighted Xray and uTLS ClientHello profiles, based on uTLS a13c59ffe98b.

use alloc::vec;
use alloc::vec::Vec;
use std::sync::OnceLock;

use rand_chacha::ChaCha12Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};

use crate::Error;
use crate::crypto::SecureRandom;

#[derive(Clone, Copy)]
pub(super) struct Kind {
    pub(super) name: &'static str,
    with_alpn: Option<bool>,
    stable: bool,
}

pub(super) struct Generated {
    pub(super) name: &'static str,
    pub(super) with_alpn: bool,
    pub(super) ciphers: Vec<u16>,
    pub(super) key_shares: Vec<u16>,
    pub(super) extensions: Vec<(u16, Vec<u8>)>,
}

impl Kind {
    pub(super) fn for_name(name: &str) -> Option<Self> {
        let (name, with_alpn, stable) = match name {
            "randomized" => ("randomized", Some(true), true),
            "randomizednoalpn" => ("randomizednoalpn", Some(false), true),
            "hellorandomized" => ("hellorandomized", None, false),
            "hellorandomizedalpn" => ("hellorandomizedalpn", Some(true), false),
            "hellorandomizednoalpn" => ("hellorandomizednoalpn", Some(false), false),
            _ => return None,
        };
        Some(Self {
            name,
            with_alpn,
            stable,
        })
    }

    fn seed(self, random: &dyn SecureRandom) -> Result<[u8; 32], Error> {
        static WITH_ALPN: OnceLock<[u8; 32]> = OnceLock::new();
        static WITHOUT_ALPN: OnceLock<[u8; 32]> = OnceLock::new();
        let mut seed = [0; 32];
        if !self.stable {
            random.fill(&mut seed)?;
            return Ok(seed);
        }
        let saved = if self.with_alpn == Some(true) {
            &WITH_ALPN
        } else {
            &WITHOUT_ALPN
        };
        if let Some(seed) = saved.get() {
            return Ok(*seed);
        }
        random.fill(&mut seed)?;
        Ok(*saved.get_or_init(|| seed))
    }

    pub(super) fn generate(self, random: &dyn SecureRandom) -> Result<Generated, Error> {
        let mut rng = ChaCha12Rng::from_seed(self.seed(random)?);
        let with_alpn = self
            .with_alpn
            .unwrap_or_else(|| coin(&mut rng, 70));
        let tls13 = self.stable || coin(&mut rng, 40);
        let ciphers = cipher_order(&mut rng, tls13);
        let mut extensions = vec![
            (0, vec![]),
            (35, vec![]),
            (13, encoded_u16_list(&signatures(&mut rng, tls13))),
            (11, vec![1, 0]),
            (10, encoded_u16_list(&groups(&mut rng, tls13))),
        ];
        add_optional_extensions(&mut extensions, &mut rng, tls13, with_alpn);
        let key_shares = if tls13 {
            add_tls13_extensions(&mut extensions, &mut rng, with_alpn)
        } else {
            Vec::new()
        };
        shuffle(&mut extensions, &mut rng);
        Ok(Generated {
            name: self.name,
            with_alpn,
            ciphers,
            key_shares,
            extensions,
        })
    }
}

fn cipher_order(rng: &mut ChaCha12Rng, tls13: bool) -> Vec<u16> {
    let mut modern = [
        0xcca8, 0xcca9, 0xc02f, 0xc02b, 0xc030, 0xc02c, 0xc027, 0xc023, 0x009c, 0x009d, 0x003c,
    ];
    let mut legacy = vec![
        0xc013, 0xc009, 0xc014, 0xc00a, 0x002f, 0x0035, 0xc012, 0x000a,
    ];
    if !tls13 {
        legacy.extend([0x0005, 0xc011, 0xc007]);
    }
    shuffle(&mut modern, rng);
    shuffle(&mut legacy, rng);
    let mut suites = Vec::new();
    if tls13 {
        let mut tls13_suites = [0x1301, 0x1303, 0x1302];
        shuffle(&mut tls13_suites, rng);
        suites.extend(tls13_suites);
    }
    suites.extend(modern);
    suites.extend(legacy);
    let scale = 100 * suites.len() as u32;
    let mut index = 1;
    while index < suites.len() {
        if rng.next_u32() % scale < 40 * index as u32 {
            suites.remove(index);
        } else {
            index += 1;
        }
    }
    suites
}

fn signatures(rng: &mut ChaCha12Rng, tls13: bool) -> Vec<u16> {
    let mut schemes = vec![0x0403, 0x0401, 0x0503, 0x0501, 0x0201, 0x0601];
    if coin(rng, 63) {
        schemes.push(0x0203);
    }
    if coin(rng, 59) {
        schemes.push(0x0603);
    }
    if coin(rng, 51) || tls13 {
        schemes.push(0x0804);
        if coin(rng, 90) {
            schemes.extend([0x0805, 0x0806]);
        }
    }
    shuffle(&mut schemes, rng);
    schemes
}

fn groups(rng: &mut ChaCha12Rng, tls13: bool) -> Vec<u16> {
    let mut groups = Vec::new();
    if coin(rng, 71) && tls13 {
        groups.push(0x11ec);
    }
    if coin(rng, 71) || tls13 {
        groups.push(0x001d);
    }
    groups.extend([0x0017, 0x0018]);
    if coin(rng, 46) {
        groups.push(0x0019);
    }
    groups
}

fn add_optional_extensions(
    extensions: &mut Vec<(u16, Vec<u8>)>,
    rng: &mut ChaCha12Rng,
    tls13: bool,
    with_alpn: bool,
) {
    if with_alpn {
        extensions.push((16, Vec::new()));
    }
    if coin(rng, 62) || tls13 {
        extensions.push((21, Vec::new()));
    }
    for (id, weight, body) in [
        (5, 74, &[1, 0, 0, 0, 0][..]),
        (18, 46, &[]),
        (65281, 75, &[0]),
        (23, 77, &[]),
    ] {
        if coin(rng, weight) {
            extensions.push((id, body.to_vec()));
        }
    }
}

fn add_tls13_extensions(
    extensions: &mut Vec<(u16, Vec<u8>)>,
    rng: &mut ChaCha12Rng,
    with_alpn: bool,
) -> Vec<u16> {
    let mut versions = vec![4, 3, 4, 3, 3];
    if coin(rng, 50) {
        versions[0] = 8;
        versions.extend([3, 2, 3, 1]);
    }
    extensions.extend([(51, vec![]), (45, vec![1, 1]), (43, versions)]);
    if with_alpn && coin(rng, 33) {
        extensions.push((0x4469, b"\x00\x03\x02h2".to_vec()));
    }
    let mut shares = vec![0x001d];
    if coin(rng, 50) {
        shares.push(0x0017);
    }
    if coin(rng, 50) {
        shares.insert(0, 0x11ec);
    }
    shares
}

fn encoded_u16_list(values: &[u16]) -> Vec<u8> {
    let mut bytes = ((2 * values.len()) as u16)
        .to_be_bytes()
        .to_vec();
    bytes.extend(
        values
            .iter()
            .flat_map(|value| value.to_be_bytes()),
    );
    bytes
}

fn coin(rng: &mut ChaCha12Rng, percent: u32) -> bool {
    rng.next_u32() % 100 < percent
}

fn shuffle<T>(items: &mut [T], rng: &mut ChaCha12Rng) {
    for end in (1..items.len()).rev() {
        let other = (rng.next_u32() as usize) % (end + 1);
        items.swap(end, other);
    }
}
