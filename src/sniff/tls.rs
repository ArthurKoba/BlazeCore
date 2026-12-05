use std::{borrow::Cow, num::NonZeroU16, ops::Range};

use blazecore_domain::anti_dpi::{
    DnsLabelIndex, MAX_SPLIT_BOUNDARIES, MAX_TLS_PLAINTEXT_BYTES, TlsHelloFields, TlsRecordVersion,
};
use bytes::Buf;

pub(crate) const TLS_RECORD_HEADER: usize = 5;

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct ClientHelloSni {
    pub hostname: Range<usize>,
    pub extension_data_start: usize,
    #[cfg(test)]
    pub hello_end: usize,
}

#[derive(Default)]
pub(crate) struct TlsDnsLabelPositions {
    entries: [RequestedDnsLabel; 2 * MAX_SPLIT_BOUNDARIES],
    count: usize,
}

#[derive(Default)]
struct RequestedDnsLabel {
    index: Option<DnsLabelIndex>,
    range: [u8; 2],
}

impl TlsDnsLabelPositions {
    /// Accepts the labels from at most two validated split plans.
    pub(crate) fn new(indices: impl Iterator<Item = DnsLabelIndex>) -> Self {
        let mut positions = Self::default();
        for index in indices {
            if positions.entries[..positions.count]
                .iter()
                .any(|entry| entry.index == Some(index))
            {
                continue;
            }
            positions.entries[positions.count].index = Some(index);
            positions.count += 1;
        }
        positions
    }

    fn record(&mut self, hostname: &[u8]) {
        for entry in &mut self.entries[..self.count] {
            if let Some(range) = entry.index.and_then(|index| index.range(hostname)) {
                entry.range = [range.start as u8, range.end as u8];
            }
        }
    }

    pub(crate) fn get(&self, index: DnsLabelIndex) -> Option<Range<usize>> {
        let [start, end] = self.entries[..self.count]
            .iter()
            .find(|entry| entry.index == Some(index))?
            .range;
        (start < end).then_some(usize::from(start)..usize::from(end))
    }
}

pub(crate) struct ClientHelloLayout {
    pub fields: TlsHelloFields,
    pub sni: Option<ClientHelloSni>,
    pub hello_end: usize,
}

#[derive(Default)]
pub(crate) struct TlsExtensionPositions {
    entries: [RequestedExtension; 2 * MAX_SPLIT_BOUNDARIES],
    count: usize,
}

#[derive(Default)]
struct RequestedExtension {
    id: u16,
    position: ExtensionPosition,
}

#[derive(Default)]
enum ExtensionPosition {
    #[default]
    Missing,
    Unique(u32),
    Ambiguous,
}

impl TlsExtensionPositions {
    /// Accepts the marker IDs from at most two validated split plans.
    pub(crate) fn new(ids: impl Iterator<Item = u16>) -> Self {
        let mut positions = Self::default();
        for id in ids {
            if positions.entries[..positions.count]
                .iter()
                .any(|entry| entry.id == id)
            {
                continue;
            }
            positions.entries[positions.count].id = id;
            positions.count += 1;
        }
        positions
    }

    fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn record(&mut self, id: u16, offset: usize) {
        if let Some(entry) = self.entries[..self.count]
            .iter_mut()
            .find(|entry| entry.id == id)
        {
            entry.position = match entry.position {
                ExtensionPosition::Missing => ExtensionPosition::Unique(offset as u32),
                _ => ExtensionPosition::Ambiguous,
            };
        }
    }

    pub(crate) fn get(&self, id: u16) -> Option<usize> {
        match self.entries[..self.count]
            .iter()
            .find(|entry| entry.id == id)?
            .position
        {
            ExtensionPosition::Unique(offset) => Some(offset as usize),
            _ => None,
        }
    }
}

/// Locates fields in a ClientHello already validated by rustls. The indices
/// count handshake bytes without TLS record headers.
pub(crate) fn client_hello_layout(
    prefix: &[u8],
    locate_sni: bool,
    positions: &mut TlsExtensionPositions,
    labels: &mut TlsDnsLabelPositions,
) -> Option<ClientHelloLayout> {
    let message = client_hello(prefix)?;
    let (cipher_suites, extensions) = hello_vectors(&message[4..])?;
    let sni = if let Some(extensions) = extensions.filter(|_| locate_sni || !positions.is_empty()) {
        scan_extensions(&message, extensions, locate_sni, positions)?
    } else {
        None
    };
    if let Some(sni) = &sni {
        labels.record(&message[sni.hostname.clone()]);
    }
    Some(ClientHelloLayout {
        fields: TlsHelloFields {
            cipher_suites_start: field_start(&message, cipher_suites),
            extensions_start: extensions.and_then(|field| field_start(&message, field)),
        },
        sni,
        hello_end: message.len(),
    })
}

#[cfg(test)]
pub(crate) fn client_hello_sni(prefix: &[u8]) -> Option<ClientHelloSni> {
    client_hello_layout(
        prefix,
        true,
        &mut TlsExtensionPositions::default(),
        &mut TlsDnsLabelPositions::default(),
    )?
    .sni
}

pub(crate) fn client_hello_server_name(prefix: &[u8]) -> Option<String> {
    let message = client_hello(prefix)?;
    let (_, extensions) = hello_vectors(&message[4..])?;
    let sni = scan_extensions(
        &message,
        extensions?,
        true,
        &mut TlsExtensionPositions::default(),
    )??;
    String::from_utf8(message[sni.hostname].to_vec()).ok()
}

fn locate_client_hello_sni(message: &[u8], extension_data: &[u8]) -> Option<ClientHelloSni> {
    let field = hostname(extension_data)?;
    let offset = field_start(message, field)?;
    Some(ClientHelloSni {
        hostname: offset..offset + field.len(),
        extension_data_start: field_start(message, extension_data)?,
        #[cfg(test)]
        hello_end: message.len(),
    })
}

fn field_start(message: &[u8], field: &[u8]) -> Option<usize> {
    if field.is_empty() {
        return None;
    }
    field.as_ptr().addr().checked_sub(message.as_ptr().addr())
}

fn client_hello(prefix: &[u8]) -> Option<Cow<'_, [u8]>> {
    let bounded = &prefix[..prefix.len().min(super::MAX_INSPECTED_BYTES)];
    let mut records = handshake_records(bounded);
    let (_, first) = records.next()?;
    if first[0] != 1 {
        return None;
    }
    if let Some(message) = complete_hello(first) {
        return Some(Cow::Borrowed(message));
    }
    let mut message = first.to_vec();
    for (_, payload) in records {
        message.extend_from_slice(payload);
        if let Some(len) = complete_hello(&message).map(<[u8]>::len) {
            message.truncate(len);
            return Some(Cow::Owned(message));
        }
    }
    None
}

fn complete_hello(message: &[u8]) -> Option<&[u8]> {
    message.get(..client_hello_length(message)?)
}

fn client_hello_length(bytes: &[u8]) -> Option<usize> {
    let &[1, hi, mid, lo] = bytes.get(..4)? else {
        return None;
    };
    let len = u32::from_be_bytes([0, hi, mid, lo]) as usize;
    Some(4 + len)
}

/// Returns the logical end of an already validated ClientHello without copying its payload.
pub(crate) fn client_hello_end(prefix: &[u8]) -> Option<usize> {
    let bounded = &prefix[..prefix.len().min(super::MAX_INSPECTED_BYTES)];
    let mut records = handshake_records(bounded);
    let mut header = [0; 4];
    let mut read = 0;
    for (_, payload) in records.by_ref() {
        let count = payload.len().min(header.len() - read);
        header[read..read + count].copy_from_slice(&payload[..count]);
        read += payload.len();
        if read >= header.len() {
            break;
        }
    }
    let end = client_hello_length(&header[..read.min(header.len())])?;
    if read < end {
        for (_, payload) in records {
            read += payload.len();
            if read >= end {
                break;
            }
        }
    }
    (read >= end).then_some(end)
}

/// Joins complete plaintext records containing only a validated first ClientHello.
pub(crate) fn coalesce_client_hello(prefix: &mut Vec<u8>) -> bool {
    let bounded = &prefix[..prefix.len().min(super::MAX_INSPECTED_BYTES)];
    let Some((hello_len, wire_end)) = coalescible_hello(bounded) else {
        return false;
    };

    let first_len = record_payload_len(prefix);
    let mut write = TLS_RECORD_HEADER + first_len;
    let mut read = write;
    // The full record sequence was checked above. Each destination is behind
    // the source, so no unread record header or payload is overwritten.
    while read < wire_end {
        let payload_len = record_payload_len(&prefix[read..]);
        let start = read + TLS_RECORD_HEADER;
        read = start + payload_len;
        prefix.copy_within(start..read, write);
        write += payload_len;
    }
    prefix.copy_within(wire_end.., write);
    prefix.truncate(prefix.len() - (wire_end - write));
    prefix[3..5].copy_from_slice(&hello_len.to_be_bytes());
    true
}

fn coalescible_hello(prefix: &[u8]) -> Option<(u16, usize)> {
    let hello_len = client_hello_end(prefix)?;
    if hello_len > usize::from(MAX_TLS_PLAINTEXT_BYTES) {
        return None;
    }
    let mut length = 0;
    for (header, payload) in handshake_records(prefix) {
        if prefix[header..header + 3] != prefix[..3] {
            return None;
        }
        length += payload.len();
        if length >= hello_len {
            return (header != 0 && length == hello_len)
                .then_some((hello_len as u16, header + TLS_RECORD_HEADER + payload.len()));
        }
    }
    None
}

fn record_payload_len(header: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([header[3], header[4]]))
}

/// Changes the legacy record version of the first record of a validated ClientHello.
pub(crate) fn rewrite_client_hello_record_version(
    prefix: &mut [u8],
    hello_end: usize,
    version: TlsRecordVersion,
) -> bool {
    let first = handshake_records(prefix)
        .next()
        .is_some_and(|(_, payload)| payload.len() <= hello_end && matches!(payload, [1, ..]));
    if !first {
        return false;
    }
    let minor = match version {
        TlsRecordVersion::Tls10 => 0x01,
        TlsRecordVersion::Tls12 => 0x03,
    };
    std::mem::replace(&mut prefix[2], minor) != minor
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct HandshakeRecordPosition {
    pub header: usize,
    pub payload_len: u16,
    pub offset: u16,
}

pub(crate) fn handshake_record_at(
    prefix: &[u8],
    mut position: usize,
) -> Option<HandshakeRecordPosition> {
    for (header, payload) in handshake_records(prefix) {
        if position < payload.len() {
            return (position != 0).then_some(HandshakeRecordPosition {
                header,
                payload_len: payload.len() as u16,
                offset: position as u16,
            });
        }
        position -= payload.len();
    }
    None
}

/// Plans bounded record cuts at logical ClientHello chunk boundaries.
pub(crate) fn client_hello_record_cuts(
    prefix: &[u8],
    hello_end: usize,
    chunk_bytes: NonZeroU16,
    cuts: &mut [HandshakeRecordPosition; MAX_SPLIT_BOUNDARIES],
) -> usize {
    let bounded = &prefix[..prefix.len().min(super::MAX_INSPECTED_BYTES)];
    let step = usize::from(chunk_bytes.get());
    let mut count = 0;
    let mut record_start = 0;
    for (header, payload) in handshake_records(bounded) {
        let record_end = record_start + payload.len();
        let first = (record_start / step + 1) * step;
        // The end of an original record already provides a boundary.
        for position in (first..record_end.min(hello_end)).step_by(step) {
            cuts[count] = HandshakeRecordPosition {
                header,
                payload_len: payload.len() as u16,
                offset: (position - record_start) as u16,
            };
            count += 1;
            if count == cuts.len() {
                return count;
            }
        }
        if record_end >= hello_end {
            break;
        }
        record_start = record_end;
    }
    count
}

/// Maps a handshake byte boundary to the buffered TLS wire stream.
pub(crate) fn handshake_wire_offset(
    prefix: &[u8],
    mut position: usize,
    inserted_record_headers: usize,
) -> Option<usize> {
    let limit = super::MAX_INSPECTED_BYTES
        + inserted_record_headers.min(MAX_SPLIT_BOUNDARIES) * TLS_RECORD_HEADER;
    let bounded = &prefix[..prefix.len().min(limit)];
    for (header, payload) in handshake_records(bounded) {
        if position <= payload.len() {
            // A boundary at the end of a payload precedes the following record header.
            return Some(header + TLS_RECORD_HEADER + position);
        }
        position -= payload.len();
    }
    None
}

fn handshake_records(mut wire: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut header = 0;
    std::iter::from_fn(move || {
        let &[0x16, 0x03, 0..=3, hi, lo] = wire.get(..TLS_RECORD_HEADER)? else {
            return None;
        };
        let len = u16::from_be_bytes([hi, lo]);
        if !(1..=MAX_TLS_PLAINTEXT_BYTES).contains(&len) {
            return None;
        }
        let size = TLS_RECORD_HEADER + usize::from(len);
        let (record, rest) = wire.split_at_checked(size)?;
        wire = rest;
        let start = header;
        header += size;
        Some((start, &record[TLS_RECORD_HEADER..]))
    })
}

fn hello_vectors(mut hello: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    take(&mut hello, 34)?; // legacy_version and random
    let session_id_len = hello.try_get_u8().ok()?;
    take(&mut hello, usize::from(session_id_len))?;
    let suites_len = hello.try_get_u16().ok()?;
    let cipher_suites = take(&mut hello, usize::from(suites_len))?;
    let compression_len = hello.try_get_u8().ok()?;
    take(&mut hello, usize::from(compression_len))?;
    let extensions = match hello.try_get_u16() {
        Ok(len) => Some(hello.get(..usize::from(len))?),
        Err(_) if hello.is_empty() => None,
        Err(_) => return None,
    };
    Some((cipher_suites, extensions))
}

fn scan_extensions(
    message: &[u8],
    mut extensions: &[u8],
    locate_sni: bool,
    positions: &mut TlsExtensionPositions,
) -> Option<Option<ClientHelloSni>> {
    let mut sni = None;
    while !extensions.is_empty() {
        let offset = field_start(message, extensions)?;
        let kind = extensions.try_get_u16().ok()?;
        let len = extensions.try_get_u16().ok()?;
        let extension_data = take(&mut extensions, usize::from(len))?;
        positions.record(kind, offset);
        if locate_sni && kind == 0 {
            sni = locate_client_hello_sni(message, extension_data);
            if positions.is_empty() {
                break;
            }
        }
    }
    Some(sni)
}

fn hostname(mut extension_data: &[u8]) -> Option<&[u8]> {
    let list_len = extension_data.try_get_u16().ok()?;
    let mut list = take(&mut extension_data, usize::from(list_len))?;
    if list.try_get_u8().ok()? != 0 {
        return None;
    }
    let name_len = list.try_get_u16().ok()?;
    let name = take(&mut list, usize::from(name_len))?;
    (!name.is_empty()).then_some(name)
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (value, rest) = input.split_at_checked(count)?;
    *input = rest;
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sniff::tests::{hello, records};

    #[test]
    fn client_hello_field_offsets_survive_fragmentation_and_optional_extensions() {
        for with_sni in [false, true] {
            let wire = records(&hello(&rustls::version::TLS13, with_sni), 16_384);
            let handshake = &wire[TLS_RECORD_HEADER..];
            let session_id = 4 + 2 + 32;
            let suites_length = session_id + 1 + usize::from(handshake[session_id]);
            let suites_start = suites_length + 2;
            let suites_len =
                u16::from_be_bytes(handshake[suites_length..suites_start].try_into().unwrap());
            let compression = suites_start + usize::from(suites_len);
            let extensions_start = compression + 1 + usize::from(handshake[compression]) + 2;
            for size in [1, 47, handshake.len()] {
                let mut positions = TlsExtensionPositions::new([43, 43, 65535].into_iter());
                let layout = client_hello_layout(
                    &records(&wire, size),
                    true,
                    &mut positions,
                    &mut TlsDnsLabelPositions::default(),
                )
                .unwrap();
                assert_eq!(layout.fields.cipher_suites_start, Some(suites_start));
                assert_eq!(layout.fields.extensions_start, Some(extensions_start));
                assert_eq!(layout.sni.is_some(), with_sni);
                assert_eq!(layout.hello_end, handshake.len());
                let supported_versions = positions.get(43).unwrap();
                assert_eq!(
                    &handshake[supported_versions..supported_versions + 2],
                    &[0, 43]
                );
                assert_eq!(positions.get(65535), None);
            }

            // Exercise the vectors with omitted and zero-length optional extensions.
            for end in [extensions_start - 2, extensions_start] {
                let mut fields = handshake[4..end].to_vec();
                if end == extensions_start {
                    fields.last_chunk_mut::<2>().unwrap().fill(0);
                }
                let (suites, extensions) = hello_vectors(&fields).unwrap();
                assert_eq!(field_start(&fields, suites), Some(suites_start - 4));
                assert_eq!(
                    extensions.and_then(|field| field_start(&fields, field)),
                    None
                );
            }
        }
    }

    #[test]
    fn extension_positions_keep_empty_bodies_and_skip_ambiguity() {
        let extensions = [0, 9, 0, 0, 0, 10, 0, 0, 0, 9, 0, 0];
        let mut positions = TlsExtensionPositions::new([9, 10, 11].into_iter());
        assert!(scan_extensions(&extensions, &extensions, false, &mut positions).is_some());
        assert_eq!(positions.get(9), None);
        assert_eq!(positions.get(10), Some(4));
        assert_eq!(positions.get(11), None);
    }

    #[test]
    fn client_hello_end_covers_fragmented_header_and_excludes_later_handshake_bytes() {
        let mut wire = records(&hello(&rustls::version::TLS13, false), 16_384);
        let end = wire.len() - TLS_RECORD_HEADER;
        wire.extend_from_slice(&[11, 0, 0, 0]);
        wire[3..5].copy_from_slice(&u16::try_from(end + 4).unwrap().to_be_bytes());
        for fragment in [1, 2, 3, 4, end - 1, end + 4] {
            let fragmented = records(&wire, fragment);
            assert_eq!(client_hello_end(&fragmented), Some(end));
        }
        let truncated = records(&wire, end - 1);
        assert_eq!(
            client_hello_end(&truncated[..TLS_RECORD_HEADER + end - 1]),
            None
        );
    }

    #[test]
    fn client_hello_coalesce_preserves_byte_transcript_and_partial_suffix() {
        let whole = records(&hello(&rustls::version::TLS13, true), 16_384);
        let suffix = [0x17, 0x03, 0x03, 0x00, 0x02, 0xaa];
        let mut expected = whole.clone();
        expected.extend(suffix);
        for size in [1, 3, 73] {
            let mut prefix = records(&whole, size);
            prefix.extend(suffix);
            assert!(coalesce_client_hello(&mut prefix));
            assert_eq!(prefix, expected);
        }
    }

    #[test]
    fn client_hello_coalesce_keeps_ineligible_prefixes_unchanged() {
        const CHUNK: usize = 73;
        let whole = records(&hello(&rustls::version::TLS13, true), 16_384);
        let fragmented = records(&whole, CHUNK);
        let mut mixed_version = fragmented.clone();
        mixed_version[TLS_RECORD_HEADER + CHUNK + 2] ^= 1;
        let mut incomplete = fragmented.clone();
        incomplete.pop();
        let mut same_record_suffix = fragmented;
        let (header, bytes) = handshake_records(&same_record_suffix).last().unwrap();
        let length = (bytes.len() + 4) as u16;
        same_record_suffix[header + 3..header + 5].copy_from_slice(&length.to_be_bytes());
        same_record_suffix.extend_from_slice(&[11, 0, 0, 0]);

        for mut prefix in [whole, mixed_version, incomplete, same_record_suffix] {
            let original = prefix.clone();
            assert!(!coalesce_client_hello(&mut prefix));
            assert_eq!(prefix, original);
        }
    }

    #[test]
    fn sni_location_keeps_handshake_offsets_across_record_boundaries() {
        let wire = hello(&rustls::version::TLS13, true);
        let sni = client_hello_sni(&wire).unwrap();
        let (start, end) = (sni.hostname.start, sni.hostname.end);
        assert_eq!(&wire[5 + start..5 + end], b"sniff.example");
        let list = TLS_RECORD_HEADER + sni.extension_data_start;
        assert_eq!(&wire[list..list + 5], &[0, 16, 0, 0, 13]);
        for size in [1, start + 1, end] {
            let fragmented = records(&wire, size);
            assert_eq!(client_hello_sni(&fragmented).as_ref(), Some(&sni));
            let boundary = handshake_record_at(&fragmented, end - 1);
            assert_eq!(boundary.is_some(), (end - 1) % size != 0);
            if let Some(boundary) = boundary {
                assert_eq!(boundary.offset as usize, (end - 1) % size);
                assert_eq!(
                    boundary.header,
                    (end - 1) / size * (size + TLS_RECORD_HEADER)
                );
            }
        }
        assert_eq!(client_hello_sni(&wire[..wire.len() - 1]), None);
        assert_eq!(
            client_hello_sni(&hello(&rustls::version::TLS13, false)),
            None
        );
    }

    #[test]
    fn sni_wire_offset_at_a_record_seam_precedes_the_next_header() {
        let wire = hello(&rustls::version::TLS13, true);
        let range = client_hello_sni(&wire).unwrap().hostname;
        let seam = range.start + 1;
        let fragmented = records(&wire, seam);
        let boundary = TLS_RECORD_HEADER + seam;
        assert_eq!(handshake_wire_offset(&fragmented, seam, 0), Some(boundary));
        assert_eq!(fragmented[boundary], 0x16);
        assert_eq!(
            handshake_wire_offset(&fragmented, seam + 1, 0),
            Some(boundary + TLS_RECORD_HEADER + 1)
        );
        assert_eq!(
            handshake_wire_offset(&fragmented, range.end, 0),
            Some(range.end + 2 * TLS_RECORD_HEADER)
        );
    }

    #[test]
    fn wire_mapping_accounts_for_actual_inserted_headers_at_the_inspection_limit() {
        let mut wire = Vec::new();
        for payload in [16_384u16, 16_384, 16_384, 16_374] {
            wire.extend_from_slice(&[0x16, 3, 1]);
            wire.extend_from_slice(&payload.to_be_bytes());
            wire.resize(wire.len() + usize::from(payload), 0);
        }
        assert_eq!(
            wire.len(),
            super::super::MAX_INSPECTED_BYTES + 2 * TLS_RECORD_HEADER
        );
        let wire_offset = usize::from(u16::MAX) + 1;
        let logical_offset = wire_offset - 4 * TLS_RECORD_HEADER;
        assert_eq!(handshake_wire_offset(&wire, logical_offset, 0), None);
        assert_eq!(handshake_wire_offset(&wire, logical_offset, 1), None);
        assert_eq!(
            handshake_wire_offset(&wire, logical_offset, 2),
            Some(wire_offset)
        );
    }
}
