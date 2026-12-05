pub(crate) use super::quic::{
    InitialReorderFlight, PendingInitial, Progress, RepeatInitial, RepeatProgress, RetryHint,
    RetryOriginal, VersionNegotiationHint, version_negotiation_envelope,
};
use super::quic::{Inspection, QuicVersion};
use crate::rules::Protocol;

#[path = "udp/dtls_flight.rs"]
mod dtls_flight;
pub(crate) use dtls_flight::{
    DtlsClientHelloFlight, DtlsClientHelloProgress, DtlsClientHelloStart, DtlsCookieChallenge,
    DtlsCookieCheck, DtlsHelloVerify, DtlsIdentity, dtls_cold_records,
};

pub(crate) struct Hint {
    pub protocol: Protocol,
    pub hostname: Option<String>,
    pub pending_initial: Option<Box<PendingInitial>>,
    pub(crate) auto_initial: Option<AutoInitial>,
}

#[derive(Clone, Copy)]
pub(crate) enum AutoAuthority {
    Literal,
    Named,
}

pub(crate) enum AutoInitial {
    Literal(QuicVersion, Box<[u8]>),
    Named(QuicVersion, Box<[u8]>),
    VerifiedName(QuicVersion, String),
}

impl Hint {
    pub(crate) fn start_auto_authority(
        &mut self,
    ) -> Option<(Box<PendingInitial>, QuicVersion, bool)> {
        let Some(AutoInitial::Named(version, packet)) = self
            .auto_initial
            .take_if(|initial| matches!(initial, AutoInitial::Named(..)))
        else {
            return None;
        };
        // Existing sniff evidence came from this same datagram.
        if let Some(pending) = self.pending_initial.take() {
            return Some((pending, version, true));
        }
        if let Some(hostname) = &self.hostname {
            self.auto_initial = Some(AutoInitial::VerifiedName(version, hostname.clone()));
            return None;
        }
        match super::quic::Initial::parse(&packet)?.inspect() {
            Inspection::Complete(hostname) => {
                self.auto_initial =
                    hostname.map(|hostname| AutoInitial::VerifiedName(version, hostname));
                None
            }
            Inspection::Incomplete(pending) => Some((Box::new(pending), version, false)),
        }
    }

    pub(crate) fn auto_initial_verified(
        &mut self,
        authority: &crate::address::NetLocation,
        expected_version: QuicVersion,
    ) -> bool {
        if let Some(expected) = authority.address().hostname() {
            // Framed UDP ingress retains a single initial datagram. The shared
            // association startup handles subsequent fragments where available.
            let _ = self.start_auto_authority();
            return matches!(&self.auto_initial, Some(AutoInitial::VerifiedName(version, actual))
                if *version == expected_version && crate::rules::domain::normalize(actual).is_ok_and(|actual| actual == expected));
        }
        matches!(&self.auto_initial, Some(AutoInitial::Literal(version, packet))
            if *version == expected_version && super::quic::RepeatInitial::start(packet).is_some())
    }
}

pub(crate) fn inspect(packet: &[u8], hostname_hint: bool, retain_partial: bool) -> Option<Hint> {
    let mut hostname = None;
    let mut pending_initial = None;
    let protocol = if stun_layout(packet, |_, _, _| {}).is_some() {
        Protocol::Stun
    } else if dtls(packet) {
        Protocol::Dtls
    } else if discord_ip_discovery_request(packet) {
        Protocol::Discord
    } else if let Some(initial) = super::quic::Initial::parse(packet) {
        if hostname_hint {
            match initial.inspect() {
                Inspection::Complete(observed) => hostname = observed,
                Inspection::Incomplete(partial) if retain_partial => {
                    pending_initial = Some(Box::new(partial));
                }
                Inspection::Incomplete(_) => {}
            }
        }
        Protocol::Quic
    } else if wireguard_control(packet) {
        Protocol::Wireguard
    } else {
        return None;
    };
    Some(Hint {
        protocol,
        hostname,
        pending_initial,
        auto_initial: None,
    })
}

pub(crate) fn inspect_for_route(
    packet: &[u8],
    hostname_hint: bool,
    retain_partial: bool,
    auto_authority: Option<AutoAuthority>,
) -> Option<Hint> {
    let mut hint = inspect(packet, hostname_hint, retain_partial)?;
    if let Some(authority) = auto_authority
        && hint.protocol == Protocol::Quic
    {
        hint.auto_initial =
            super::quic::retain_initial(packet).map(|(version, packet)| match authority {
                AutoAuthority::Literal => AutoInitial::Literal(version, packet),
                AutoAuthority::Named => AutoInitial::Named(version, packet),
            });
    }
    Some(hint)
}

#[cfg(test)]
pub(crate) fn classify(packet: &[u8]) -> Option<Protocol> {
    inspect(packet, false, false).map(|hint| hint.protocol)
}

pub(crate) fn wireguard_initiation(packet: &[u8]) -> bool {
    packet.len() == 148 && packet.starts_with(&[1, 0, 0, 0])
}

pub(crate) fn wireguard_control(packet: &[u8]) -> bool {
    // WireGuard v1 handshake initiation, response and cookie reply use a
    // type octet, three reserved zero octets and a fixed message length.
    wireguard_initiation(packet)
        || matches!(
            (packet.get(..4), packet.len()),
            (Some([2, 0, 0, 0]), 92) | (Some([3, 0, 0, 0]), 64)
        )
}

pub(crate) fn discord_ip_discovery_request(packet: &[u8]) -> bool {
    // The request has a big-endian type of 1, a 70-byte body and an empty address.
    // SSRC and port are unconstrained.
    packet.len() == 74 && packet[..4] == [0, 1, 0, 70] && packet[8..72] == [0; 64]
}

pub(crate) fn quic_initial_envelope(packet: &[u8]) -> bool {
    super::quic::Initial::parse(packet).is_some()
}

const MAX_STUN_REPEAT_BYTES: usize = 1200;

pub(crate) fn stun_binding_request(packet: &[u8]) -> bool {
    is_stun_binding_candidate(packet) && stun_repeat_eligibility(packet) == Some(true)
}

fn is_stun_binding_candidate(packet: &[u8]) -> bool {
    packet.len() <= MAX_STUN_REPEAT_BYTES && packet.starts_with(&[0x00, 0x01])
}

/// A framed STUN message and whether it is an eligible Binding Request.
pub(crate) fn stun_repeat_eligibility(packet: &[u8]) -> Option<bool> {
    let mut eligible = is_stun_binding_candidate(packet);
    stun_layout(packet, |kind, len, last| {
        eligible = eligible && repeatable_stun_attribute(kind, len, last);
    })?;
    Some(eligible)
}

fn repeatable_stun_attribute(kind: u16, len: usize, last: bool) -> bool {
    // Unknown, nomination, and response-altering attributes are ineligible.
    // The STUN peer still validates MESSAGE-INTEGRITY and FINGERPRINT values.
    match kind {
        0x0006 => len < 509,         // USERNAME
        0x0008 => len == 20,         // MESSAGE-INTEGRITY
        0x001c => len == 32,         // MESSAGE-INTEGRITY-SHA256 (full length)
        0x0024 => len == 4,          // PRIORITY
        0x8022 => len <= 508,        // SOFTWARE (maximum UTF-8 length for 127 characters)
        0x8028 => len == 4 && last,  // FINGERPRINT
        0x8029 | 0x802a => len == 8, // ICE-CONTROLLED / ICE-CONTROLLING
        _ => false,
    }
}

fn stun_layout(packet: &[u8], mut attribute: impl FnMut(u16, usize, bool)) -> Option<()> {
    if packet.len() < 20 || packet[0] & 0xc0 != 0 || packet[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if !len.is_multiple_of(4) || len + 20 != packet.len() {
        return None;
    }
    // RFC 8489 attribute lengths exclude padding, whose contents are unconstrained.
    let mut attributes = &packet[20..];
    while !attributes.is_empty() {
        if attributes.len() < 4 {
            return None;
        }
        let kind = u16::from_be_bytes([attributes[0], attributes[1]]);
        let len = u16::from_be_bytes([attributes[2], attributes[3]]) as usize;
        let padded = (len + 3) & !3;
        let rest = attributes.get(4 + padded..)?;
        attribute(kind, len, rest.is_empty());
        attributes = rest;
    }
    Some(())
}

const DTLS_RECORD_HEADER_LEN: usize = 13;
const DTLS_HANDSHAKE_HEADER_LEN: usize = 12;
const MAX_DTLS_REPEAT_BYTES: usize = 4096;

fn dtls(mut packet: &[u8]) -> bool {
    if packet.is_empty() {
        return false;
    }
    // Classic records may be concatenated. CID and unified headers require session state.
    while !packet.is_empty() {
        let Some((_, _, rest)) = dtls_record(packet) else {
            return false;
        };
        packet = rest;
    }
    true
}

fn dtls_record(packet: &[u8]) -> Option<(&[u8; DTLS_RECORD_HEADER_LEN], &[u8], &[u8])> {
    let (header, bytes) = packet.split_first_chunk::<DTLS_RECORD_HEADER_LEN>()?;
    if !matches!(header[0], 20..=24 | 26) || !dtls_legacy_version(&header[1..3]) {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([header[11], header[12]]));
    let (fragment, rest) = bytes.split_at_checked(length)?;
    Some((header, fragment, rest))
}

fn dtls_legacy_version(version: &[u8]) -> bool {
    matches!(version, [0xfe, 0xff | 0xfd])
}

/// A classic DTLS datagram and whether it is one complete initial ClientHello.
pub(crate) fn dtls_repeat_eligibility(packet: &[u8]) -> Option<bool> {
    let (header, fragment, rest) = dtls_record(packet)?;
    if !rest.is_empty() {
        return dtls(rest).then_some(false);
    }
    Some(
        packet.len() <= MAX_DTLS_REPEAT_BYTES
            && header[0] == 22
            && header[3..11] == [0; 8]
            && dtls_initial_client_hello(fragment),
    )
}

fn dtls_initial_client_hello(fragment: &[u8]) -> bool {
    let Some((header, body)) = fragment.split_first_chunk::<DTLS_HANDSHAKE_HEADER_LEN>() else {
        return false;
    };
    let length = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
    header[0] == 1
        && header[4..9] == [0; 5]
        && header[1..4] == header[9..12]
        && body.len() == length
        && dtls_client_hello_body(body).is_some()
}

fn dtls_client_hello_body(body: &[u8]) -> Option<()> {
    dtls_client_hello_fields(body)?
        .cookie
        .is_empty()
        .then_some(())
}

struct DtlsClientHelloFields<'a> {
    before_cookie: &'a [u8],
    cookie: &'a [u8],
    after_cookie: &'a [u8],
}

fn dtls_client_hello_fields(body: &[u8]) -> Option<DtlsClientHelloFields<'_>> {
    let (version_and_random, vectors) = body.split_at_checked(34)?;
    let (session_id, vectors) = dtls_byte_vector(vectors)?;
    let before_cookie = &body[..body.len() - vectors.len()];
    let (cookie, after_cookie) = dtls_byte_vector(vectors)?;
    let (ciphers, vectors) = dtls_short_vector(after_cookie)?;
    let (compression, extensions) = dtls_byte_vector(vectors)?;
    if !dtls_legacy_version(&version_and_random[..2])
        || session_id.len() > 32
        || ciphers.is_empty()
        || !ciphers.len().is_multiple_of(2)
        || compression.is_empty()
    {
        return None;
    }
    if !extensions.is_empty() {
        let (_, rest) = dtls_short_vector(extensions)?;
        if !rest.is_empty() {
            return None;
        }
    }
    Some(DtlsClientHelloFields {
        before_cookie,
        cookie,
        after_cookie: &after_cookie[..after_cookie.len() - extensions.len()],
    })
}

fn dtls_byte_vector(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first()?;
    rest.split_at_checked(usize::from(*length))
}

fn dtls_short_vector(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Fixtures from sing-box common/sniff/{stun,dtls}_test.go at 0af5fae7.
    pub(crate) fn stun_packet() -> Vec<u8> {
        hex("000100002112a44224b1a025d0c180c484341306")
    }

    fn add_stun_attribute(packet: &mut Vec<u8>, kind: u16, len: u16) {
        packet.extend_from_slice(&kind.to_be_bytes());
        packet.extend_from_slice(&len.to_be_bytes());
        packet.resize(packet.len() + usize::from(len).next_multiple_of(4), 0);
        let body_len = u16::try_from(packet.len() - 20).unwrap();
        packet[2..4].copy_from_slice(&body_len.to_be_bytes());
    }

    #[test]
    fn stun_repeat_copies_only_supported_binding_requests() {
        let mut request = stun_packet();
        assert!(stun_binding_request(&request));
        for (kind, len) in [(0x0006, 3), (0x0024, 4), (0x8029, 8), (0x0008, 20)] {
            add_stun_attribute(&mut request, kind, len);
        }
        add_stun_attribute(&mut request, 0x8028, 4);
        assert!(stun_binding_request(&request));

        add_stun_attribute(&mut request, 0x8022, 4);
        assert_eq!(stun_repeat_eligibility(&request), Some(false));
        assert_eq!(stun_repeat_eligibility(&request[..request.len() - 1]), None);

        for (kind, len) in [
            (0x0002, 8),
            (0x0003, 4),
            (0x0025, 0),
            (0x0027, 2),
            (0x0024, 0),
        ] {
            let mut request = stun_packet();
            add_stun_attribute(&mut request, kind, len);
            assert_eq!(classify(&request), Some(Protocol::Stun));
            assert!(!stun_binding_request(&request));
        }

        let mut oversized = stun_packet();
        for _ in 0..3 {
            add_stun_attribute(&mut oversized, 0x8022, 400);
        }
        assert_eq!(classify(&oversized), Some(Protocol::Stun));
        assert!(!stun_binding_request(&oversized));

        let mut indication = stun_packet();
        indication[1] = 0x11;
        assert_eq!(stun_repeat_eligibility(&indication), Some(false));
    }

    pub(crate) fn dtls_packet() -> Vec<u8> {
        hex(
            "16fefd0000000000000000007e010000720000000000000072fefd668a43523798e064bd806d0c87660de9c611a59bbdfc3892c4e072d94f2cafc40000000cc02bc02fc00ac014c02cc0300100003c000d0010000e0403050306030401050106010807ff01000100000a00080006001d00170018000b00020100000e000900060008000700010000170000",
        )
    }

    fn hex(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn reference_packets_and_truncations() {
        for (packet, protocol) in [
            (stun_packet(), Protocol::Stun),
            (dtls_packet(), Protocol::Dtls),
            (
                hex(
                    "17fefd000100000000000100440001000000000001a4f682b77ecadd10f3f3a2f78d90566212366ff8209fd77314f5a49352f9bb9bd12f4daba0b4736ae29e46b9714d3b424b3e6d0234736619b5aa0d3f",
                ),
                Protocol::Dtls,
            ),
        ] {
            assert_eq!(classify(&packet), Some(protocol));
            for len in 0..packet.len() {
                assert_eq!(classify(&packet[..len]), None, "{protocol:?}: {len}");
            }
            let mut trailing = packet;
            trailing.push(0);
            assert_eq!(classify(&trailing), None);
        }
    }

    #[test]
    fn discord_ip_discovery_only_matches_requests() {
        let mut request = [0; 74];
        request[..4].copy_from_slice(&[0, 1, 0, 70]);
        for (ssrc, port) in [(0u32, 0u16), (0x21_12_a4_42, 0), (u32::MAX, 54321)] {
            request[4..8].copy_from_slice(&ssrc.to_be_bytes());
            request[72..].copy_from_slice(&port.to_be_bytes());
            assert_eq!(classify(&request), Some(Protocol::Discord));
        }

        assert_eq!(classify(&request[..73]), None);
        assert_eq!(classify(&[request.as_slice(), &[0]].concat()), None);
        for (index, value) in [(0, 1), (1, 2), (2, 1), (3, 69), (8, b'1'), (71, b'1')] {
            let mut invalid = request;
            invalid[index] = value;
            assert_eq!(classify(&invalid), None, "invalid byte at {index}");
        }
        let mut rtp = request;
        rtp[..2].copy_from_slice(&[0x80, 0x78]);
        assert_eq!(classify(&rtp), None);
    }

    #[test]
    fn stun_attributes_and_transaction_ids() {
        let mut packet = stun_packet();
        for txid in [0, 255] {
            packet[8..20].fill(txid);
            assert_eq!(classify(&packet), Some(Protocol::Stun));
        }
        packet[1] = 3; // TURN Allocate is STUN-formatted too.
        packet[3] = 8;
        packet.extend_from_slice(&[0x80, 0xff, 0, 1, 42, 255, 255, 255]);
        assert_eq!(classify(&packet), Some(Protocol::Stun));
        for (index, value) in [(0, 0x40), (0, 0x80), (4, 0), (3, 7), (23, 5)] {
            let mut invalid = packet.clone();
            invalid[index] = value;
            assert_eq!(classify(&invalid), None);
        }
    }

    #[test]
    fn dtls_records_versions_and_unsupported_headers() {
        let hello = dtls_packet();
        let mut packet = hello.clone();
        packet.extend_from_slice(&hello);
        assert_eq!(classify(&packet), Some(Protocol::Dtls));
        packet.pop();
        assert_eq!(classify(&packet), None);
        for version in [0xfd, 0xff] {
            for content_type in [20, 21, 22, 23, 24, 26] {
                let mut packet = hello.clone();
                packet[0] = content_type;
                packet[2] = version;
                packet[3..11].fill(255);
                assert_eq!(classify(&packet), Some(Protocol::Dtls));
            }
        }
        for (index, value) in [(0, 25), (0, 32), (0, 128), (1, 3), (2, 0xfc)] {
            let mut packet = hello.clone();
            packet[index] = value;
            assert_eq!(classify(&packet), None);
        }
    }

    #[test]
    fn dtls_repeat_requires_one_complete_initial_client_hello() {
        let hello = dtls_packet();
        assert_eq!(dtls_repeat_eligibility(&hello), Some(true));
        let mut legacy_record = hello.clone();
        legacy_record[2] = 0xff;
        assert_eq!(dtls_repeat_eligibility(&legacy_record), Some(true));

        for (index, value) in [
            (0, 23),
            (4, 1),
            (10, 1),
            (13, 2),
            (18, 1),
            (21, 1),
            (24, 1),
            (26, 0xfc),
            (59, 33),
            (60, 1),
            (62, 3),
            (75, 0),
        ] {
            let mut ineligible = hello.clone();
            ineligible[index] = value;
            assert_eq!(
                dtls_repeat_eligibility(&ineligible),
                Some(false),
                "byte {index}"
            );
        }
        let mut coalesced = hello.clone();
        coalesced.extend_from_slice(&hello);
        assert_eq!(dtls_repeat_eligibility(&coalesced), Some(false));
        assert_eq!(dtls_repeat_eligibility(&hello[..hello.len() - 1]), None);
    }
}
