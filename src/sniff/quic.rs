use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use quinn_proto::coding::Codec;
use rustls::quic::Version;

const MAX_INITIAL_BYTES: usize = 4096;
const MIN_INITIAL_DATAGRAM_BYTES: usize = 1200;
const MAX_SERVER_INITIAL_CHECKS: u8 = 4;
const MAX_CLIENT_HELLO_BYTES: usize = 4096;
const TLS_RECORD_HEADER: usize = 5;
const TLS_HANDSHAKE_HEADER: usize = 4;
const RETRY_INTEGRITY_TAG_BYTES: usize = 16;
const QUIC_V1_WIRE: u32 = 1;
const QUIC_V2_WIRE: u32 = quinn_proto::QUIC_VERSION_2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum QuicVersion {
    #[default]
    V1,
    V2,
}

impl QuicVersion {
    pub(crate) const fn wire(self) -> u32 {
        match self {
            Self::V1 => QUIC_V1_WIRE,
            Self::V2 => QUIC_V2_WIRE,
        }
    }
}

pub(super) fn retain_initial(datagram: &[u8]) -> Option<(QuicVersion, Box<[u8]>)> {
    let (initial, _) = Initial::for_repeat(datagram)?;
    let version = match initial.version {
        Version::V1 => QuicVersion::V1,
        Version::V2 => QuicVersion::V2,
        _ => return None,
    };
    Some((version, datagram.into()))
}

pub(crate) enum Progress {
    Pending,
    Finished(Option<String>),
}

pub(super) enum Inspection {
    Complete(Option<String>),
    Incomplete(PendingInitial),
}

pub(crate) struct PendingInitial {
    destination_id: Box<[u8]>,
    version: Version,
    crypto: CryptoBytes,
}

pub(crate) enum RepeatProgress {
    Incomplete {
        hello: Box<RepeatInitial>,
        repeat: bool,
    },
    Complete {
        repeat: bool,
    },
}

enum HelloProgress {
    Incomplete { repeat: bool },
    Complete,
}

pub(crate) struct RepeatInitial {
    // Keep the key-derivation CID even if the peer supplies a new wire DCID.
    destination_id: Box<[u8]>,
    server_source_id: Option<Box<[u8]>>,
    source_id: Box<[u8]>,
    token: Box<[u8]>,
    version: Version,
    server_checks_left: u8,
    crypto: CryptoBytes,
}

impl RepeatInitial {
    pub(crate) fn start(datagram: &[u8]) -> Option<RepeatProgress> {
        let (initial, standalone) = Initial::for_repeat(datagram)?;
        Self::from_initial(initial, standalone)
    }

    fn from_initial(initial: Initial<'_>, standalone: bool) -> Option<RepeatProgress> {
        let mut crypto = CryptoBytes::default();
        match initial.decrypt(|frames| repeat_frames(&mut crypto, frames))? {
            HelloProgress::Complete => Some(RepeatProgress::Complete { repeat: standalone }),
            HelloProgress::Incomplete { repeat } => Some(RepeatProgress::Incomplete {
                hello: Self::pending(initial, crypto),
                repeat: repeat && standalone,
            }),
        }
    }

    fn pending(initial: Initial<'_>, crypto: CryptoBytes) -> Box<Self> {
        Box::new(Self {
            destination_id: initial.destination_id.into(),
            server_source_id: None,
            source_id: initial.source_id.into(),
            token: initial.token.into(),
            version: initial.version,
            server_checks_left: MAX_SERVER_INITIAL_CHECKS,
            crypto,
        })
    }

    #[cfg(test)]
    pub(crate) fn test_partial(datagram: &[u8]) -> RepeatProgress {
        let initial = Initial::parse(datagram).unwrap();
        let record = super::tests::hello(&rustls::version::TLS13, true);
        let mut crypto = CryptoBytes::default();
        let repeat = crypto
            .insert(0, &record[TLS_RECORD_HEADER..TLS_RECORD_HEADER + 64])
            .unwrap();
        RepeatProgress::Incomplete {
            hello: Self::pending(initial, crypto),
            repeat,
        }
    }

    pub(crate) fn observe(mut self: Box<Self>, datagram: &[u8]) -> Option<RepeatProgress> {
        let (initial, standalone) = Initial::for_repeat(datagram)?;
        if (initial.destination_id != self.destination_id.as_ref()
            && self.server_source_id.as_deref() != Some(initial.destination_id))
            || initial.source_id != self.source_id.as_ref()
            || initial.token != self.token.as_ref()
            || !same_version(initial.version, self.version)
        {
            return None;
        }
        let progress =
            initial.decrypt_from_peer(&self.destination_id, rustls::Side::Server, |frames| {
                repeat_frames(&mut self.crypto, frames)
            })?;
        match progress {
            HelloProgress::Complete => Some(RepeatProgress::Complete { repeat: standalone }),
            HelloProgress::Incomplete { repeat } => Some(RepeatProgress::Incomplete {
                hello: self,
                repeat: repeat && standalone,
            }),
        }
    }

    pub(crate) fn observe_server_initial(&mut self, datagram: &[u8]) {
        if self.server_source_id.is_some()
            || self.server_checks_left == 0
            || datagram.len() > MAX_INITIAL_BYTES
        {
            return;
        }
        let Some(initial) = Initial::parse_packet(datagram) else {
            return;
        };
        if initial.destination_id != self.source_id.as_ref()
            || !initial.token.is_empty()
            || !same_version(initial.version, self.version)
        {
            return;
        }
        self.server_checks_left -= 1;
        let allow_ack_eliciting = datagram.len() >= MIN_INITIAL_DATAGRAM_BYTES;
        let protected =
            initial.decrypt_from_peer(&self.destination_id, rustls::Side::Client, |frames| {
                validate_server_initial_frames(frames, allow_ack_eliciting)
            });
        if protected.is_some() {
            self.server_source_id = Some(initial.source_id.into());
        }
    }
}

/// Connection identity of an eligible Initial observed on this outbound.
pub(crate) struct RetryOriginal {
    destination_id: Box<[u8]>,
    source_id: Box<[u8]>,
    version: Version,
}

/// A contiguous ClientHello prefix in a standalone Initial.
pub(crate) struct InitialReorderFlight {
    crypto: Vec<u8>,
    size: usize,
    last_packet_number: u64,
}

pub(crate) struct InitialReorderProgress {
    pub(crate) packet_number: u64,
    pub(crate) complete: bool,
}

impl InitialReorderFlight {
    #[cfg(test)]
    pub(crate) fn start(datagram: &[u8]) -> Option<Self> {
        Self::start_cold(datagram)?.0
    }

    pub(crate) fn start_cold(datagram: &[u8]) -> Option<(Option<Self>, RetryOriginal)> {
        let initial = standalone_initial(datagram)?;
        if initial.destination_id.len() < 8 {
            return None;
        }
        let prefix = Self::read_prefix(&initial, |number| number == 0)?;
        let pair = if prefix.crypto.len() < prefix.size {
            Some(prefix)
        } else {
            accept_client_hello(&prefix.crypto)?;
            None
        };
        Some((pair, RetryOriginal::from_initial(&initial)))
    }

    fn read_prefix(initial: &Initial<'_>, valid_number: impl FnOnce(u64) -> bool) -> Option<Self> {
        initial.decrypt_numbered(|number, frames| {
            if !valid_number(number) {
                return None;
            }
            let mut crypto = Vec::new();
            append_contiguous_crypto(&mut crypto, frames, MAX_CLIENT_HELLO_BYTES)?;
            let size = client_hello_size(&crypto)?;
            (crypto.len() <= size).then_some(Self {
                crypto,
                size,
                last_packet_number: number,
            })
        })
    }

    pub(crate) fn last_packet_number(&self) -> u64 {
        self.last_packet_number
    }

    /// `held_first` is the same datagram used to start this flight.
    /// A rejected candidate ends the flight and its assembly must be discarded.
    pub(crate) fn push(
        &mut self,
        held_first: &[u8],
        next: &[u8],
    ) -> Option<InitialReorderProgress> {
        // The existing held bytes contain the opaque token. No second copy is needed.
        let first = standalone_initial(held_first)?;
        let initial = standalone_initial(next)?;
        if !same_reorder_flight(&first, &initial) {
            return None;
        }
        initial.decrypt_numbered(|number, frames| self.push_frames(number, frames))
    }

    fn push_frames(&mut self, number: u64, frames: &[u8]) -> Option<InitialReorderProgress> {
        if number <= self.last_packet_number {
            return None;
        }
        append_contiguous_crypto(&mut self.crypto, frames, self.size)?;
        let complete = self.crypto.len() == self.size;
        if complete {
            accept_client_hello(&self.crypto)?;
        }
        self.last_packet_number = number;
        Some(InitialReorderProgress {
            packet_number: number,
            complete,
        })
    }
}

fn same_reorder_flight(first: &Initial<'_>, next: &Initial<'_>) -> bool {
    same_version(first.version, next.version)
        && first.destination_id == next.destination_id
        && first.source_id == next.source_id
        && first.token == next.token
}

fn standalone_initial(datagram: &[u8]) -> Option<Initial<'_>> {
    if datagram.len() > MAX_INITIAL_BYTES {
        return None;
    }
    let initial = Initial::parse(datagram)?;
    (initial.packet.len() == datagram.len()).then_some(initial)
}

fn append_contiguous_crypto(crypto: &mut Vec<u8>, mut frames: &[u8], limit: usize) -> Option<()> {
    let initial_length = crypto.len();
    while !frames.is_empty() {
        match read_frame(&mut frames, true)? {
            Frame::Padding => {}
            Frame::Crypto(offset, chunk)
                if offset == crypto.len() && chunk.len() <= limit - offset =>
            {
                let end = offset + chunk.len();
                if end > crypto.capacity() {
                    let capacity = end.next_power_of_two().min(limit);
                    crypto.reserve_exact(capacity - offset);
                }
                crypto.extend_from_slice(chunk);
            }
            _ => return None,
        }
    }
    (crypto.len() > initial_length).then_some(())
}

impl RetryOriginal {
    fn from_initial(initial: &Initial<'_>) -> Self {
        Self {
            destination_id: initial.destination_id.into(),
            source_id: initial.source_id.into(),
            version: initial.version,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_cold_initial(datagram: &[u8]) -> Option<Self> {
        let (initial, _) = Initial::for_repeat(datagram)?;
        (initial.token.is_empty() && initial.destination_id.len() >= 8)
            .then(|| Self::from_initial(&initial))
    }

    pub(crate) fn matches_cold_initial(&self, datagram: &[u8]) -> bool {
        Initial::for_repeat(datagram).is_some_and(|(initial, _)| {
            initial.token.is_empty() && self.matches_cold_identity(&initial)
        })
    }

    pub(crate) fn from_repeat_initial(datagram: &[u8]) -> Option<(Self, Option<[u8; 32]>)> {
        let (initial, _) = Initial::for_repeat(datagram)?;
        (initial.destination_id.len() >= 8).then(|| {
            (
                Self::from_initial(&initial),
                token_fingerprint(initial.token),
            )
        })
    }

    pub(crate) fn matches_repeat_initial(&self, datagram: &[u8], token: Option<&[u8; 32]>) -> bool {
        Initial::for_repeat(datagram).is_some_and(|(initial, _)| {
            self.matches_cold_identity(&initial)
                && token == token_fingerprint(initial.token).as_ref()
        })
    }

    #[cfg(test)]
    pub(crate) fn test_stale_token_retry_exchange() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        retry_tests::stale_token_retry_exchange()
    }

    pub(crate) fn matches_reorder_cold_initial(&self, datagram: &[u8]) -> bool {
        self.reorder_cold_initial(datagram).is_some()
    }

    pub(crate) fn reorder_cold_packet_number(&self, datagram: &[u8]) -> Option<u64> {
        self.reorder_cold_initial(datagram)?
            .decrypt_numbered(|number, _| Some(number))
    }

    fn reorder_cold_initial<'a>(&self, datagram: &'a [u8]) -> Option<Initial<'a>> {
        let (initial, _) = Initial::for_repeat(datagram)?;
        self.matches_cold_identity(&initial).then_some(initial)
    }

    fn matches_cold_identity(&self, initial: &Initial<'_>) -> bool {
        initial.destination_id == self.destination_id.as_ref()
            && initial.source_id == self.source_id.as_ref()
            && same_version(initial.version, self.version)
    }

    fn follow_hint(&self, datagram: &[u8]) -> Option<RetryHint> {
        let retry = RetryPacket::parse(datagram)?;
        (retry.destination_id == self.source_id.as_ref()
            && retry.source_id != self.destination_id.as_ref()
            && same_version(retry.version, self.version)
            && retry.valid_integrity_tag(&self.destination_id))
        .then(|| RetryHint {
            destination_id: retry.source_id.into(),
            token: retry.token.into(),
        })
    }

    pub(crate) fn observe_retry(&self, datagram: &[u8], hint: &mut Option<RetryHint>) -> bool {
        if RetryPacket::wire_version(datagram).is_none() {
            return false;
        }
        if hint.is_none() {
            *hint = self.follow_hint(datagram);
        }
        true
    }

    pub(crate) fn follow_initial(
        &self,
        hint: &RetryHint,
        datagram: &[u8],
    ) -> Option<RepeatProgress> {
        let (initial, standalone) = Initial::for_repeat(datagram)?;
        if !self.matches_retry_initial(hint, &initial) {
            return None;
        }
        RepeatInitial::from_initial(initial, standalone)
    }

    pub(crate) fn follow_reorder_initial(
        &self,
        hint: &RetryHint,
        floor: u64,
        datagram: &[u8],
    ) -> Option<InitialReorderFlight> {
        let initial = standalone_initial(datagram)?;
        if !self.matches_retry_initial(hint, &initial) {
            return None;
        }
        let pair = InitialReorderFlight::read_prefix(&initial, |number| number > floor)?;
        (pair.crypto.len() < pair.size).then_some(pair)
    }

    fn matches_retry_initial(&self, hint: &RetryHint, initial: &Initial<'_>) -> bool {
        initial.destination_id == hint.destination_id.as_ref()
            && initial.source_id == self.source_id.as_ref()
            && initial.token == hint.token.as_ref()
            && same_version(initial.version, self.version)
    }

    fn version_negotiation_hint(&self, datagram: &[u8]) -> Option<VersionNegotiationHint> {
        if !version_negotiation_envelope(datagram) || datagram.len() > MAX_INITIAL_BYTES {
            return None;
        }
        let (destination_id, rest) = connection_id(&datagram[5..])?;
        let (source_id, versions) = connection_id(rest)?;
        if destination_id != self.source_id.as_ref()
            || source_id != self.destination_id.as_ref()
            || versions.is_empty()
            || !versions.len().is_multiple_of(4)
        {
            return None;
        }
        let (original, alternate, version) = match self.version {
            Version::V1 => (QUIC_V1_WIRE, QUIC_V2_WIRE, Version::V2),
            Version::V2 => (QUIC_V2_WIRE, QUIC_V1_WIRE, Version::V1),
            _ => return None,
        };
        let mut advertised = false;
        for &encoded in versions.as_chunks::<4>().0 {
            let version = u32::from_be_bytes(encoded);
            if version == original {
                return None;
            }
            advertised |= version == alternate;
        }
        advertised.then_some(VersionNegotiationHint(version))
    }

    pub(crate) fn observe_version_negotiation(
        &self,
        datagram: &[u8],
        hint: &mut Option<VersionNegotiationHint>,
    ) {
        if hint.is_none() {
            *hint = self.version_negotiation_hint(datagram);
        }
    }

    pub(crate) fn follow_negotiated_initial(
        &self,
        hint: VersionNegotiationHint,
        datagram: &[u8],
    ) -> Option<(Self, RepeatProgress)> {
        let (initial, standalone) = Initial::for_repeat(datagram)?;
        if !initial.token.is_empty()
            || !same_version(initial.version, hint.0)
            || initial.destination_id.len() < 8
            || initial.destination_id == self.destination_id.as_ref()
        {
            return None;
        }
        let destination_id = initial.destination_id;
        let source_id = initial.source_id;
        let progress = RepeatInitial::from_initial(initial, standalone)?;
        Some((
            Self {
                destination_id: destination_id.into(),
                source_id: source_id.into(),
                version: hint.0,
            },
            progress,
        ))
    }
}

fn token_fingerprint(token: &[u8]) -> Option<[u8; 32]> {
    (!token.is_empty()).then(|| {
        digest(&SHA256, token)
            .as_ref()
            .try_into()
            .expect("SHA-256 length")
    })
}

/// An unauthenticated offer correlated to the old Initial, pending a new client Initial.
#[derive(Clone, Copy)]
pub(crate) struct VersionNegotiationHint(Version);

pub(crate) fn version_negotiation_envelope(datagram: &[u8]) -> bool {
    matches!(datagram, [first, 0, 0, 0, 0, ..] if first & 0x80 != 0)
}

/// A checked Retry is only a hint until the QUIC client follows it.
pub(crate) struct RetryHint {
    destination_id: Box<[u8]>,
    token: Box<[u8]>,
}

struct RetryPacket<'a> {
    destination_id: &'a [u8],
    source_id: &'a [u8],
    token: &'a [u8],
    version: Version,
    body: &'a [u8],
    tag: [u8; RETRY_INTEGRITY_TAG_BYTES],
}

impl<'a> RetryPacket<'a> {
    fn wire_version(datagram: &[u8]) -> Option<Version> {
        let &[first, a, b, c, d] = datagram.get(..5)? else {
            return None;
        };
        match (u32::from_be_bytes([a, b, c, d]), first & 0xf0) {
            (QUIC_V1_WIRE, 0xf0) => Some(Version::V1),
            (QUIC_V2_WIRE, 0xc0) => Some(Version::V2),
            _ => None,
        }
    }

    fn parse(datagram: &'a [u8]) -> Option<Self> {
        if datagram.len() > MAX_INITIAL_BYTES {
            return None;
        }
        let version = Self::wire_version(datagram)?;
        let (body, tag) = datagram.split_at(datagram.len().checked_sub(RETRY_INTEGRITY_TAG_BYTES)?);
        let (destination_id, rest) = connection_id(body.get(5..)?)?;
        let (source_id, token) = connection_id(rest)?;
        (!token.is_empty()).then_some(Self {
            destination_id,
            source_id,
            token,
            version,
            body,
            tag: tag.try_into().ok()?,
        })
    }

    fn valid_integrity_tag(&self, original_destination_id: &[u8]) -> bool {
        // RFC 9001 §5.8 and RFC 9369 §3.3.3 use public key/nonce pairs.
        // A valid tag binds this Retry to the original DCID; it does not authenticate the peer.
        let (key_bytes, nonce) = match self.version {
            Version::V1 => (
                0xbe0c_690b_9f66_575a_1d76_6b54_e368_c84e_u128.to_be_bytes(),
                [
                    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
                ],
            ),
            Version::V2 => (
                0x8fb4_b01b_56ac_48e2_60fb_cbce_ad7c_cc92_u128.to_be_bytes(),
                [
                    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
                ],
            ),
            _ => return false,
        };
        let Ok(key) = UnboundKey::new(&AES_128_GCM, &key_bytes) else {
            return false;
        };
        let Ok(id_len) = u8::try_from(original_destination_id.len()) else {
            return false;
        };
        let mut associated_data =
            Vec::with_capacity(1 + original_destination_id.len() + self.body.len());
        associated_data.push(id_len);
        associated_data.extend_from_slice(original_destination_id);
        associated_data.extend_from_slice(self.body);
        // Retry uses empty plaintext and the tag is the entire AEAD input.
        let mut tag = self.tag;
        LessSafeKey::new(key)
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(associated_data.as_slice()),
                &mut tag,
            )
            .is_ok()
    }
}

fn same_version(first: Version, second: Version) -> bool {
    std::mem::discriminant(&first) == std::mem::discriminant(&second)
}

impl PendingInitial {
    pub(crate) fn observe(&mut self, datagram: &[u8]) -> Progress {
        let Some(initial) = Initial::parse(datagram) else {
            return Progress::Pending;
        };
        if initial.destination_id != self.destination_id.as_ref()
            || std::mem::discriminant(&initial.version) != std::mem::discriminant(&self.version)
        {
            return Progress::Pending;
        }
        initial
            .feed(&mut self.crypto)
            .unwrap_or(Progress::Finished(None))
    }
}

pub(super) struct Initial<'a> {
    packet: &'a [u8],
    destination_id: &'a [u8],
    source_id: &'a [u8],
    token: &'a [u8],
    version: Version,
    number_offset: usize,
}

impl<'a> Initial<'a> {
    pub(super) fn parse(datagram: &'a [u8]) -> Option<Self> {
        // A client Initial datagram is at least 1200 bytes (RFC 9000 §14.1).
        if datagram.len() < MIN_INITIAL_DATAGRAM_BYTES {
            return None;
        }
        Self::parse_packet(datagram)
    }

    fn parse_packet(datagram: &'a [u8]) -> Option<Self> {
        let &[first, a, b, c, d] = datagram.get(..5)? else {
            return None;
        };
        let version = match (u32::from_be_bytes([a, b, c, d]), first & 0xf0) {
            (QUIC_V1_WIRE, 0xc0) => Version::V1,
            (QUIC_V2_WIRE, 0xd0) => Version::V2,
            _ => return None,
        };
        let (destination_id, rest) = connection_id(&datagram[5..])?;
        let (source_id, mut rest) = connection_id(rest)?;
        let token_len = length(&mut rest)?;
        let (token, mut rest) = rest.split_at_checked(token_len)?;
        let payload_len = length(&mut rest)?;
        if !(20..=rest.len()).contains(&payload_len) {
            return None;
        }
        let number_offset = datagram.len() - rest.len();
        Some(Self {
            packet: &datagram[..number_offset + payload_len],
            destination_id,
            source_id,
            token,
            version,
            number_offset,
        })
    }

    fn for_repeat(datagram: &'a [u8]) -> Option<(Self, bool)> {
        if datagram.len() > MAX_INITIAL_BYTES {
            return None;
        }
        let initial = Self::parse(datagram)?;
        let mut tail = &datagram[initial.packet.len()..];
        let standalone = tail.is_empty();
        // RFC 9000 §12.2. Only the leading Initial is decrypted. Each opaque
        // long packet consumes its header and at least 20 protected bytes.
        while !tail.is_empty() {
            tail = initial.after_coalesced_packet(tail)?;
        }
        Some((initial, standalone))
    }

    fn after_coalesced_packet<'b>(&self, bytes: &'b [u8]) -> Option<&'b [u8]> {
        let &[first, a, b, c, d] = bytes.get(..5)? else {
            return None;
        };
        let header = (u32::from_be_bytes([a, b, c, d]), first & 0xf0);
        let matching_type = match self.version {
            Version::V1 => matches!(header, (QUIC_V1_WIRE, 0xd0 | 0xe0)),
            Version::V2 => matches!(header, (QUIC_V2_WIRE, 0xe0 | 0xf0)),
            _ => false,
        };
        if !matching_type {
            return None;
        }
        let (destination_id, rest) = connection_id(&bytes[5..])?;
        let (source_id, mut rest) = connection_id(rest)?;
        if destination_id != self.destination_id || source_id != self.source_id {
            return None;
        }
        let payload_len = length(&mut rest)?;
        // Header protection needs a 16-byte sample after a 4-byte PN offset.
        if payload_len < 20 {
            return None;
        }
        rest.get(payload_len..)
    }

    pub(super) fn inspect(self) -> Inspection {
        let mut crypto = CryptoBytes::default();
        match self.feed(&mut crypto) {
            Some(Progress::Finished(hostname)) => Inspection::Complete(hostname),
            Some(Progress::Pending) if !crypto.data.is_empty() => {
                Inspection::Incomplete(PendingInitial {
                    destination_id: self.destination_id.into(),
                    version: self.version,
                    crypto,
                })
            }
            _ => Inspection::Complete(None),
        }
    }

    fn feed(&self, crypto: &mut CryptoBytes) -> Option<Progress> {
        self.decrypt(|frames| inspect_frames(crypto, frames))
    }

    fn decrypt<T>(&self, inspect: impl FnOnce(&[u8]) -> Option<T>) -> Option<T> {
        self.decrypt_from_peer(self.destination_id, rustls::Side::Server, inspect)
    }

    fn decrypt_from_peer<T>(
        &self,
        epoch_destination_id: &[u8],
        local_side: rustls::Side,
        inspect: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Option<T> {
        self.decrypt_numbered_from_peer(epoch_destination_id, local_side, |_, frames| {
            inspect(frames)
        })
    }

    fn decrypt_numbered<T>(&self, inspect: impl FnOnce(u64, &[u8]) -> Option<T>) -> Option<T> {
        self.decrypt_numbered_from_peer(self.destination_id, rustls::Side::Server, inspect)
    }

    fn decrypt_numbered_from_peer<T>(
        &self,
        epoch_destination_id: &[u8],
        local_side: rustls::Side,
        inspect: impl FnOnce(u64, &[u8]) -> Option<T>,
    ) -> Option<T> {
        if self.packet.len() > MAX_INITIAL_BYTES {
            return None;
        }
        let mut wire = self.packet.to_vec();
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()?
            .quic_suite()?;
        let keys = suite.keys(epoch_destination_id, local_side, self.version);
        let (header, rest) = wire.split_at_mut(self.number_offset);
        let (number, sample) = rest.split_at_mut(4);
        let sample = sample.get(..keys.remote.header.sample_len())?;
        keys.remote
            .header
            .decrypt_in_place(sample, &mut header[0], number)
            .ok()?;
        if header[0] & 0x0c != 0 {
            return None;
        }
        let number_len = usize::from(header[0] & 3) + 1;
        // The initial flight uses the low packet-number space. Later epochs are not inspected.
        let number = number[..number_len]
            .iter()
            .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
        let (header, encrypted) = wire.split_at_mut(self.number_offset + number_len);
        let frames = keys
            .remote
            .packet
            .decrypt_in_place(number, header, encrypted)
            .ok()?;
        inspect(number, frames)
    }
}

fn connection_id(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&len, rest) = bytes.split_first()?;
    if len > 20 {
        return None;
    }
    rest.split_at_checked(usize::from(len))
}

fn length(bytes: &mut &[u8]) -> Option<usize> {
    varint(bytes)?.try_into().ok()
}

fn varint(bytes: &mut &[u8]) -> Option<u64> {
    Some(quinn::VarInt::decode(bytes).ok()?.into_inner())
}

enum Frame<'a> {
    Crypto(usize, &'a [u8]),
    Padding,
    Ping,
    Ack,
}

fn read_frame<'a>(frames: &mut &'a [u8], strict: bool) -> Option<Frame<'a>> {
    let before = frames.len();
    let kind = varint(frames)?;
    // The supported frame types all use a one-byte encoding.
    if strict && before - frames.len() != 1 {
        return None;
    }
    match kind {
        0 => Some(Frame::Padding),
        1 => Some(Frame::Ping),
        2 | 3 => {
            if strict {
                validate_ack(frames, kind == 3)?;
            } else {
                skip_ack(frames, kind == 3)?;
            }
            Some(Frame::Ack)
        }
        6 => {
            let offset = length(frames)?;
            let len = length(frames)?;
            let (chunk, rest) = frames.split_at_checked(len)?;
            *frames = rest;
            Some(Frame::Crypto(offset, chunk))
        }
        _ => None,
    }
}

fn validate_server_initial_frames(mut frames: &[u8], allow_ack_eliciting: bool) -> Option<()> {
    let mut meaningful = false;
    while !frames.is_empty() {
        match read_frame(&mut frames, true)? {
            Frame::Padding => {}
            Frame::Ack => meaningful = true,
            Frame::Ping if allow_ack_eliciting => meaningful = true,
            Frame::Crypto(offset, data) if allow_ack_eliciting => {
                let end = u64::try_from(offset.checked_add(data.len())?).ok()?;
                quinn::VarInt::try_from(end).ok()?;
                meaningful = true;
            }
            _ => return None,
        }
    }
    meaningful.then_some(())
}

fn inspect_frames(crypto: &mut CryptoBytes, mut frames: &[u8]) -> Option<Progress> {
    while !frames.is_empty() {
        if let Frame::Crypto(offset, chunk) = read_frame(&mut frames, false)? {
            crypto.insert(offset, chunk)?;
            if let Progress::Finished(hostname) = crypto.progress() {
                return Some(Progress::Finished(hostname));
            }
        }
    }
    Some(Progress::Pending)
}

fn repeat_frames(crypto: &mut CryptoBytes, mut frames: &[u8]) -> Option<HelloProgress> {
    let mut added = false;
    while !frames.is_empty() {
        if let Frame::Crypto(offset, chunk) = read_frame(&mut frames, true)? {
            added |= crypto.insert(offset, chunk)?;
        }
    }
    let handshake = crypto.handshake();
    if crypto.data.is_empty() || handshake.first().is_some_and(|&kind| kind != 1) {
        return None;
    }
    if handshake.len() < TLS_HANDSHAKE_HEADER {
        // Keep bounded ranges from Initial packets that passed packet protection
        // checks. Copy only after the flight has a complete ClientHello header.
        return Some(HelloProgress::Incomplete { repeat: false });
    }
    let size = client_hello_size(handshake)?;
    if crypto.data.len() > size {
        return None;
    }
    if let Some(message) = handshake.get(..size) {
        accept_client_hello(message)?;
        return Some(HelloProgress::Complete);
    }
    Some(HelloProgress::Incomplete { repeat: added })
}

fn skip_ack(frames: &mut &[u8], ecn: bool) -> Option<()> {
    // Largest acknowledged, delay, range count, first range, then pairs.
    length(frames)?;
    length(frames)?;
    let range_count = length(frames)?;
    length(frames)?;
    let count = range_count
        .checked_mul(2)?
        .checked_add(if ecn { 3 } else { 0 })?;
    if count > frames.len() {
        return None;
    }
    for _ in 0..count {
        length(frames)?;
    }
    Some(())
}

fn validate_ack(frames: &mut &[u8], ecn: bool) -> Option<()> {
    let largest = varint(frames)?;
    varint(frames)?; // ACK delay
    let count = length(frames)?;
    let mut smallest = largest.checked_sub(varint(frames)?)?;
    for _ in 0..count {
        let gap = varint(frames)?;
        let range = varint(frames)?;
        smallest = smallest.checked_sub(gap + 2)?.checked_sub(range)?;
    }
    for _ in 0..usize::from(ecn) * 3 {
        varint(frames)?;
    }
    Some(())
}

#[derive(Default)]
struct CryptoBytes {
    data: Vec<u8>,
    // The contiguous prefix needs no bitmap. Sparse bits cover byte
    // positions at or beyond that prefix until the remaining gaps close.
    occupied: Option<Box<[u64]>>,
    contiguous: usize,
}

const CRYPTO_WORD_BITS: usize = u64::BITS as usize;

fn crypto_bit(index: usize) -> (usize, u64) {
    (index / CRYPTO_WORD_BITS, 1 << (index % CRYPTO_WORD_BITS))
}

fn crypto_occupied(words: &[u64], index: usize) -> bool {
    let (word, bit) = crypto_bit(index);
    words.get(word).is_some_and(|&value| value & bit != 0)
}

impl CryptoBytes {
    fn insert(&mut self, offset: usize, chunk: &[u8]) -> Option<bool> {
        let end = offset.checked_add(chunk.len())?;
        if end > MAX_CLIENT_HELLO_BYTES {
            return None;
        }
        if chunk.is_empty() {
            return Some(false);
        }
        let overlap_end = end.min(self.contiguous);
        if offset < overlap_end && self.data[offset..overlap_end] != chunk[..overlap_end - offset] {
            return None;
        }
        if end <= self.contiguous {
            return Some(false);
        }
        let start = offset.max(self.contiguous);
        let chunk = &chunk[start - offset..];
        if self.occupied.is_none() && start == self.contiguous {
            self.data.extend_from_slice(chunk);
            self.contiguous = end;
            return Some(true);
        }
        self.insert_sparse(start, end, chunk)
    }

    fn insert_sparse(&mut self, start: usize, end: usize, chunk: &[u8]) -> Option<bool> {
        // Check existing sparse overlaps before growing or updating the assembly.
        let previous = self.occupied.as_deref().unwrap_or_default();
        for (index, &byte) in (start..end).zip(chunk) {
            if crypto_occupied(previous, index) && self.data[index] != byte {
                return None;
            }
        }
        if end > self.data.len() {
            self.data.resize(end, 0);
        }
        let words = end.div_ceil(CRYPTO_WORD_BITS).next_power_of_two();
        let occupied = self
            .occupied
            .get_or_insert_with(|| vec![0; words].into_boxed_slice());
        if occupied.len() < words {
            let mut grown = vec![0; words].into_boxed_slice();
            grown[..occupied.len()].copy_from_slice(occupied);
            *occupied = grown;
        }
        let mut extended = false;
        for (index, &byte) in (start..end).zip(chunk) {
            let (word, bit) = crypto_bit(index);
            let word = &mut occupied[word];
            if *word & bit == 0 {
                *word |= bit;
                self.data[index] = byte;
                extended = true;
            }
        }
        self.contiguous += (self.contiguous..self.data.len())
            .take_while(|&index| crypto_occupied(occupied, index))
            .count();
        if self.contiguous == self.data.len() {
            self.occupied = None;
        }
        Some(extended)
    }

    fn handshake(&self) -> &[u8] {
        &self.data[..self.contiguous]
    }

    fn progress(&self) -> Progress {
        let handshake = self.handshake();
        if handshake.len() < TLS_HANDSHAKE_HEADER {
            return Progress::Pending;
        }
        let Some(size) = client_hello_size(handshake) else {
            return Progress::Finished(None);
        };
        match handshake.get(..size) {
            Some(message) => Progress::Finished(read_hostname(message)),
            None => Progress::Pending,
        }
    }
}

fn client_hello_size(handshake: &[u8]) -> Option<usize> {
    let &[1, hi, mid, lo] = handshake.get(..TLS_HANDSHAKE_HEADER)? else {
        return None;
    };
    let size = u32::from_be_bytes([0, hi, mid, lo]) as usize + TLS_HANDSHAKE_HEADER;
    (size <= MAX_CLIENT_HELLO_BYTES).then_some(size)
}

fn read_hostname(handshake: &[u8]) -> Option<String> {
    super::visible_hostname(accept_client_hello(handshake)?.client_hello())
}

fn accept_client_hello(handshake: &[u8]) -> Option<rustls::server::Accepted> {
    // QUIC carries the same TLS handshake messages without the TLS record header.
    // Only the copy used by the passive parser receives a record wrapper.
    let size = u16::try_from(handshake.len()).ok()?.to_be_bytes();
    let mut record = Vec::with_capacity(TLS_RECORD_HEADER + handshake.len());
    record.extend_from_slice(&[0x16, 3, 3, size[0], size[1]]);
    record.extend_from_slice(handshake);
    let mut acceptor = rustls::server::Acceptor::default();
    acceptor.read_tls(&mut record.as_slice()).ok()?;
    acceptor.accept().ok()?
}

#[cfg(test)]
#[path = "quic/assembly_tests.rs"]
mod assembly_tests;

#[cfg(test)]
#[path = "quic/coalesced_initial_tests.rs"]
mod coalesced_initial_tests;

#[cfg(test)]
#[path = "quic/retry_tests.rs"]
mod retry_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_reorder_retry_matches_short_destination_id_and_exact_token() {
        let packet = blazecore_test_support::quic::rfc9369_v2_client_initial();
        // The published RFC 9369 A.2 example carries packet number 2.
        let mut next = standalone_initial(&packet).unwrap();
        let original = RetryOriginal::from_initial(&next);
        assert!(InitialReorderFlight::start_cold(&packet).is_none());
        assert!(original.matches_reorder_cold_initial(&packet));
        assert_eq!(original.reorder_cold_packet_number(&packet), Some(2));
        let mut corrupted = packet.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(original.matches_reorder_cold_initial(&corrupted));
        assert_eq!(original.reorder_cold_packet_number(&corrupted), None);

        let hint = RetryHint {
            destination_id: b"id"[..].into(),
            token: b"opaque"[..].into(),
        };
        next.destination_id = b"id";
        next.token = b"opaque";
        assert!(original.matches_retry_initial(&hint, &next));
        next.token = b"other!";
        assert!(!original.matches_retry_initial(&hint, &next));
        next.token = b"";
        assert!(!original.matches_retry_initial(&hint, &next));
    }

    #[test]
    fn initial_reorder_requires_exact_token_equality() {
        let packet = blazecore_test_support::quic::rfc9369_v2_client_initial();
        let mut first = standalone_initial(&packet).unwrap();
        let mut second = standalone_initial(&packet).unwrap();
        assert!(same_reorder_flight(&first, &second));

        // Compare parsed header views without changing or constructing any protected packet.
        for (first_token, second_token, matches) in [
            (&b""[..], &b"saved"[..], false),
            (&b"saved"[..], &b""[..], false),
            (&b"saved"[..], &b"saved"[..], true),
            (&b"saved"[..], &b"other"[..], false),
            (&b"saved"[..], &b"saved-next"[..], false),
        ] {
            first.token = first_token;
            second.token = second_token;
            assert_eq!(same_reorder_flight(&first, &second), matches);
        }
    }

    #[test]
    fn short_server_initial_frames_require_ack_and_allow_padding() {
        let ack = [0, 2, 0, 0, 0, 0, 0];
        assert!(validate_server_initial_frames(&ack, false).is_some());
        assert!(validate_server_initial_frames(&ack[..5], false).is_none());
        assert!(validate_server_initial_frames(&[0], false).is_none());
        assert!(validate_server_initial_frames(&[1], false).is_none());
        assert!(validate_server_initial_frames(&[1], true).is_some());
    }

    #[test]
    fn retry_envelope_requires_complete_connection_ids_and_nonempty_token() {
        let client_id = b"clientid";
        let server_id = b"serverid";
        for (version, wire_version, kind) in
            [(Version::V1, 1u32, 0xf2), (Version::V2, 0x6b33_43cf, 0xc3)]
        {
            let mut datagram = vec![kind];
            datagram.extend_from_slice(&wire_version.to_be_bytes());
            datagram.push(8);
            datagram.extend_from_slice(client_id);
            datagram.push(8);
            datagram.extend_from_slice(server_id);
            let token_start = datagram.len();
            datagram.extend_from_slice(b"token");
            datagram.extend_from_slice(&[0; RETRY_INTEGRITY_TAG_BYTES]);

            let retry = RetryPacket::parse(&datagram).unwrap();
            assert_eq!(retry.token, b"token");
            assert_eq!(retry.destination_id, client_id);
            assert_eq!(retry.source_id, server_id);
            assert!(same_version(retry.version, version));

            let mut mismatched = datagram.clone();
            mismatched[5] = 21;
            assert!(RetryPacket::parse(&mismatched).is_none());
            mismatched = datagram.clone();
            mismatched[1..5].copy_from_slice(&0u32.to_be_bytes());
            assert!(RetryPacket::parse(&mismatched).is_none());
            assert!(RetryPacket::parse(&datagram[..token_start - 1]).is_none());
            datagram.drain(token_start..token_start + b"token".len());
            assert!(RetryPacket::parse(&datagram).is_none());
            datagram.resize(MAX_INITIAL_BYTES + 1, 0);
            assert!(RetryPacket::parse(&datagram).is_none());
        }
    }

    fn crypto(frames: &mut Vec<u8>, offset: usize, bytes: &[u8]) {
        frames.push(6);
        for value in [offset, bytes.len()] {
            quinn::VarInt::try_from(value).unwrap().encode(frames);
        }
        frames.extend_from_slice(bytes);
    }

    #[test]
    fn initial_reorder_flight_requires_increasing_contiguous_parts_until_complete() {
        let record = crate::sniff::tests::hello(&rustls::version::TLS13, true);
        let hello = &record[TLS_RECORD_HEADER..];
        let mut flight = InitialReorderFlight {
            crypto: hello[..4].to_vec(),
            size: hello.len(),
            last_packet_number: 0,
        };
        for (number, range, complete) in [
            (1, 4..20, false),
            (2, 20..64, false),
            (3, 64..hello.len(), true),
        ] {
            let mut frames = Vec::new();
            crypto(&mut frames, range.start, &hello[range]);
            assert!(flight.push_frames(number - 1, &frames).is_none());

            let next = flight.push_frames(number, &frames).unwrap();
            assert_eq!(next.packet_number, number);
            assert_eq!(next.complete, complete);
            assert!(flight.crypto.capacity() <= MAX_CLIENT_HELLO_BYTES);
        }
        assert_eq!(flight.crypto, hello);
    }

    #[test]
    fn fragmented_repeat_counts_new_crypto_in_a_fresh_assembly() {
        let record = crate::sniff::tests::hello(&rustls::version::TLS13, true);
        let hello = &record[TLS_RECORD_HEADER..];
        let mut first = Vec::new();
        let mut continuation = Vec::new();
        crypto(&mut first, 0, &hello[..64]);
        crypto(&mut continuation, 64, &hello[64..]);
        let mut cold = CryptoBytes::default();
        assert!(matches!(
            repeat_frames(&mut cold, &first),
            Some(HelloProgress::Incomplete { repeat: true })
        ));

        assert!(matches!(
            repeat_frames(&mut CryptoBytes::default(), &continuation),
            Some(HelloProgress::Incomplete { repeat: false })
        ));
        let mut after_retry = CryptoBytes::default();
        assert!(matches!(
            repeat_frames(&mut after_retry, &first),
            Some(HelloProgress::Incomplete { repeat: true })
        ));
        let ack_and_padding = [2, 0, 0, 0, 0, 0];
        for redundant in [first.as_slice(), ack_and_padding.as_slice()] {
            assert!(matches!(
                repeat_frames(&mut after_retry, redundant),
                Some(HelloProgress::Incomplete { repeat: false })
            ));
        }
        assert!(matches!(
            repeat_frames(&mut after_retry, &continuation),
            Some(HelloProgress::Complete)
        ));
    }

    #[test]
    fn reordered_repeat_waits_for_the_complete_client_hello_header() {
        let record = crate::sniff::tests::hello(&rustls::version::TLS13, true);
        let hello = &record[TLS_RECORD_HEADER..];
        let frame = |offset, bytes| {
            let mut frames = Vec::new();
            crypto(&mut frames, offset, bytes);
            frames
        };
        let tail = frame(64, &hello[64..]);
        let header_start = frame(0, &hello[..2]);
        let header_end = frame(2, &hello[2..4]);
        let gap = frame(4, &hello[4..64]);
        let ack_and_padding = [2, 0, 0, 0, 0, 0];

        let mut received = CryptoBytes::default();
        assert!(repeat_frames(&mut received, &ack_and_padding).is_none());
        for frames in [&tail[..], &header_start, &tail, &ack_and_padding] {
            assert!(matches!(
                repeat_frames(&mut received, frames),
                Some(HelloProgress::Incomplete { repeat: false })
            ));
        }
        assert!(matches!(
            repeat_frames(&mut received, &header_end),
            Some(HelloProgress::Incomplete { repeat: true })
        ));
        assert!(matches!(
            repeat_frames(&mut received, &tail),
            Some(HelloProgress::Incomplete { repeat: false })
        ));
        assert!(matches!(
            repeat_frames(&mut received, &gap),
            Some(HelloProgress::Complete)
        ));
    }

    #[test]
    fn reordered_repeat_rejects_non_client_hello_and_invalid_ranges() {
        let frame = |offset, bytes| {
            let mut frames = Vec::new();
            crypto(&mut frames, offset, bytes);
            frames
        };
        for invalid in [
            frame(0, &[2]),                      // A known non-ClientHello type.
            frame(0, &[1, 0, 0xff, 0]),          // Oversized declared ClientHello.
            frame(0, &[1, 0, 0, 4]),             // Extent exceeds declared message.
            frame(64, &[2]),                     // Conflicts with the retained byte.
            frame(MAX_CLIENT_HELLO_BYTES, &[1]), // Out of bounds before header.
            vec![6, 65, 4],                      // Malformed CRYPTO frame.
        ] {
            let mut received = CryptoBytes::default();
            assert!(matches!(
                repeat_frames(&mut received, &frame(64, &[1])),
                Some(HelloProgress::Incomplete { repeat: false })
            ));
            assert!(repeat_frames(&mut received, &invalid).is_none());
        }
    }

    #[test]
    fn crypto_reassembly_supports_gaps_and_rejects_conflicting_overlap() {
        let record = crate::sniff::tests::hello(&rustls::version::TLS13, true);
        let hello = &record[TLS_RECORD_HEADER..];
        let mut frames = vec![0, 1, 2, 0, 0, 0, 0];
        crypto(&mut frames, 0, &hello[..64]);
        let mut received = CryptoBytes::default();
        assert!(matches!(
            inspect_frames(&mut received, &frames),
            Some(Progress::Pending)
        ));

        let mut gap = Vec::new();
        crypto(&mut gap, 65, &hello[65..]);
        assert!(matches!(
            inspect_frames(&mut received, &gap),
            Some(Progress::Pending)
        ));

        let mut conflict = Vec::new();
        let mut altered = hello[63..].to_vec();
        altered[0] ^= 1;
        crypto(&mut conflict, 63, &altered);
        let mut conflicting = CryptoBytes::default();
        assert!(inspect_frames(&mut conflicting, &frames).is_some());
        assert!(inspect_frames(&mut conflicting, &conflict).is_none());

        let mut bridge = Vec::new();
        crypto(&mut bridge, 63, &hello[63..66]);
        let Some(Progress::Finished(hostname)) = inspect_frames(&mut received, &bridge) else {
            panic!("ClientHello should be complete");
        };
        assert_eq!(hostname.as_deref(), Some("sniff.example"));
    }
}
