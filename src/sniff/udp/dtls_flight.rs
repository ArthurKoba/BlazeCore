use aws_lc_rs::digest::{Context, SHA256};

use super::{
    DTLS_HANDSHAKE_HEADER_LEN, DtlsClientHelloFields, MAX_DTLS_REPEAT_BYTES, dtls_byte_vector,
    dtls_client_hello_fields, dtls_legacy_version, dtls_record,
};

pub(crate) type DtlsIdentity = [u8; 32];
const MAX_RECORDS: usize = 4;

pub(crate) enum DtlsClientHelloStart<'a> {
    Complete(DtlsClientHello<'a>),
    Assembled(Option<DtlsIdentity>),
    Fragmented(DtlsClientHelloFlight),
}

pub(crate) enum DtlsClientHelloProgress<'a> {
    Duplicate,
    Incomplete,
    Complete(DtlsClientHello<'a>),
}

pub(crate) struct DtlsClientHello<'a> {
    fields: DtlsClientHelloFields<'a>,
}

impl<'a> DtlsClientHello<'a> {
    fn validate(body: &'a [u8], check: Option<DtlsCookieCheck<'_>>) -> Option<Self> {
        let fields = dtls_client_hello_fields(body)?;
        let hello = Self { fields };
        let matches = match check {
            None => hello.fields.cookie.is_empty(),
            Some(check) => {
                hello.fields.cookie == check.cookie && &hello.identity() == check.identity
            }
        };
        matches.then_some(hello)
    }

    pub(crate) fn identity(&self) -> DtlsIdentity {
        let mut digest = Context::new(&SHA256);
        digest.update(self.fields.before_cookie);
        digest.update(self.fields.after_cookie);
        digest.finish().as_ref().try_into().expect("SHA-256 length")
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DtlsCookieCheck<'a> {
    pub(crate) cookie: &'a [u8],
    pub(crate) identity: &'a DtlsIdentity,
    pub(crate) floor: u64,
}

pub(crate) struct DtlsClientHelloFlight {
    version: u8,
    message_sequence: u16,
    body: Vec<u8>,
    covered: usize,
    records: [Span; MAX_RECORDS],
    count: usize,
}

#[derive(Clone, Copy, Default)]
struct Span {
    number: u64,
    start: u16,
    end: u16,
}

impl Span {
    fn range(self) -> std::ops::Range<usize> {
        usize::from(self.start)..usize::from(self.end)
    }
}

impl DtlsClientHelloFlight {
    pub(crate) fn start(packet: &[u8], allow_fragments: bool) -> Option<DtlsClientHelloStart<'_>> {
        Self::start_packet(packet, None, allow_fragments)
    }

    pub(crate) fn start_cookie<'a>(
        packet: &'a [u8],
        check: DtlsCookieCheck<'_>,
        allow_fragments: bool,
    ) -> Option<DtlsClientHelloStart<'a>> {
        Self::start_packet(packet, Some(check), allow_fragments)
    }

    fn start_packet<'a>(
        packet: &'a [u8],
        check: Option<DtlsCookieCheck<'_>>,
        allow_fragments: bool,
    ) -> Option<DtlsClientHelloStart<'a>> {
        let message_sequence = u16::from(check.is_some());
        let (first, rest) = Fragment::parse_prefix(packet)?;
        if !first.matches_flight(message_sequence, check) {
            return None;
        }
        if rest.is_empty() && first.body.len() == first.total {
            return DtlsClientHello::validate(first.body, check)
                .map(DtlsClientHelloStart::Complete);
        }
        if !allow_fragments {
            return None;
        }
        let records = Fragments::collect(first, rest)?;
        let mut flight = Self {
            version: first.version,
            message_sequence,
            body: vec![0; first.total],
            covered: 0,
            records: [Span::default(); MAX_RECORDS],
            count: 0,
        };
        match flight.push_records(records.as_slice(), check)? {
            DtlsClientHelloProgress::Incomplete => Some(DtlsClientHelloStart::Fragmented(flight)),
            DtlsClientHelloProgress::Complete(hello) => Some(DtlsClientHelloStart::Assembled(
                check.is_none().then(|| hello.identity()),
            )),
            DtlsClientHelloProgress::Duplicate => None,
        }
    }

    /// Validates the complete message before the caller can emit any copies.
    pub(crate) fn push(
        &mut self,
        packet: &[u8],
        check: Option<DtlsCookieCheck<'_>>,
    ) -> Option<DtlsClientHelloProgress<'_>> {
        let (first, rest) = Fragment::parse_prefix(packet)?;
        if rest.is_empty() {
            return self.push_records(&[first], check);
        }
        let records = Fragments::collect(first, rest)?;
        self.push_records(records.as_slice(), check)
    }

    fn push_records(
        &mut self,
        fragments: &[Fragment<'_>],
        check: Option<DtlsCookieCheck<'_>>,
    ) -> Option<DtlsClientHelloProgress<'_>> {
        let mut records = self.records;
        let mut count = self.count;
        let mut covered = self.covered;
        for &fragment in fragments {
            self.check_fragment(fragment, check)?;
            if self.check_duplicate(fragment)? {
                continue;
            }
            insert_span(&mut records, count, fragment)?;
            count += 1;
            covered += fragment.body.len();
        }
        if count == self.count {
            return Some(DtlsClientHelloProgress::Duplicate);
        }
        if count - self.count != fragments.len() {
            return None;
        }
        if covered == self.body.len()
            && check.is_some_and(|check| {
                records[..count]
                    .iter()
                    .any(|span| span.number <= check.floor)
            })
        {
            return None;
        }
        // These ranges were uncovered. A failed body validation leaves them
        // uncommitted, so they must be overwritten before they can be read.
        for fragment in fragments {
            self.body[fragment.range()].copy_from_slice(fragment.body);
        }
        let progress = if covered == self.body.len() {
            DtlsClientHelloProgress::Complete(DtlsClientHello::validate(&self.body, check)?)
        } else {
            DtlsClientHelloProgress::Incomplete
        };
        self.records = records;
        self.count = count;
        self.covered = covered;
        Some(progress)
    }

    fn check_fragment(
        &self,
        fragment: Fragment<'_>,
        check: Option<DtlsCookieCheck<'_>>,
    ) -> Option<()> {
        (fragment.version == self.version
            && fragment.total == self.body.len()
            && fragment.matches_flight(self.message_sequence, check))
        .then_some(())
    }

    fn check_duplicate(&self, fragment: Fragment<'_>) -> Option<bool> {
        let Some(span) = self.records[..self.count]
            .iter()
            .find(|span| span.number == fragment.sequence)
        else {
            return Some(false);
        };
        let range = fragment.range();
        (span.range() == range && self.body.get(range) == Some(fragment.body)).then_some(true)
    }
}

fn insert_span(
    records: &mut [Span; MAX_RECORDS],
    count: usize,
    fragment: Fragment<'_>,
) -> Option<()> {
    let range = fragment.range();
    if records[..count].iter().any(|span| {
        let previous = span.range();
        span.number == fragment.sequence
            || (previous.start < range.end && range.start < previous.end)
    }) {
        return None;
    }
    *records.get_mut(count)? = Span {
        number: fragment.sequence,
        start: range.start as u16,
        end: range.end as u16,
    };
    Some(())
}

pub(crate) struct DtlsHelloVerify<'a> {
    pub(crate) record_number: u64,
    record_version: u8,
    server_version: u8,
    cookie: &'a [u8],
}

impl<'a> DtlsHelloVerify<'a> {
    pub(crate) fn parse(packet: &'a [u8]) -> Option<Self> {
        let (fragment, rest) = Fragment::parse_prefix(packet)?;
        if !rest.is_empty()
            || fragment.kind != 3
            || fragment.message_sequence != 0
            || fragment.body.len() != fragment.total
        {
            return None;
        }
        let (version, rest) = fragment.body.split_first_chunk::<2>()?;
        let (cookie, tail) = dtls_byte_vector(rest)?;
        if !dtls_legacy_version(version) || cookie.is_empty() || !tail.is_empty() {
            return None;
        }
        Some(Self {
            record_number: fragment.sequence,
            record_version: fragment.version,
            server_version: version[1],
            cookie,
        })
    }

    pub(crate) fn into_challenge(self) -> DtlsCookieChallenge {
        DtlsCookieChallenge {
            record_number: self.record_number,
            record_version: self.record_version,
            server_version: self.server_version,
            cookie: self.cookie.into(),
        }
    }
}

pub(crate) struct DtlsCookieChallenge {
    record_number: u64,
    record_version: u8,
    server_version: u8,
    pub(crate) cookie: Box<[u8]>,
}

impl DtlsCookieChallenge {
    pub(crate) fn matches(&self, verify: &DtlsHelloVerify<'_>) -> bool {
        self.record_number == verify.record_number
            && self.record_version == verify.record_version
            && self.server_version == verify.server_version
            && self.cookie.as_ref() == verify.cookie
    }
}

#[derive(Clone, Copy)]
struct Fragment<'a> {
    version: u8,
    sequence: u64,
    kind: u8,
    message_sequence: u16,
    total: usize,
    offset: usize,
    body: &'a [u8],
    encoded: &'a [u8],
}

impl<'a> Fragment<'a> {
    fn matches_cold_anchor(&self) -> bool {
        (self.sequence == 0) == (self.offset == 0)
    }

    fn matches_flight(&self, message_sequence: u16, check: Option<DtlsCookieCheck<'_>>) -> bool {
        self.kind == 1
            && self.message_sequence == message_sequence
            && match check {
                None => self.matches_cold_anchor(),
                Some(check) => self.sequence > check.floor,
            }
    }

    fn range(&self) -> std::ops::Range<usize> {
        self.offset..self.offset + self.body.len()
    }

    fn parse_prefix(packet: &'a [u8]) -> Option<(Self, &'a [u8])> {
        if packet.len() > MAX_DTLS_REPEAT_BYTES {
            return None;
        }
        let (record, handshake, rest) = dtls_record(packet)?;
        if record[0] != 22 || record[3..5] != [0; 2] {
            return None;
        }
        let (header, body) = handshake.split_first_chunk::<DTLS_HANDSHAKE_HEADER_LEN>()?;
        let total = uint24(&header[1..4]);
        let offset = uint24(&header[6..9]);
        if total > MAX_DTLS_REPEAT_BYTES
            || body.is_empty()
            || uint24(&header[9..12]) != body.len()
            || offset + body.len() > total
        {
            return None;
        }
        let fragment = Self {
            version: record[2],
            sequence: u64::from_be_bytes([
                0, 0, record[5], record[6], record[7], record[8], record[9], record[10],
            ]),
            kind: header[0],
            message_sequence: u16::from_be_bytes([header[4], header[5]]),
            total,
            offset,
            body,
            encoded: &packet[..packet.len() - rest.len()],
        };
        Some((fragment, rest))
    }
}

struct Fragments<'a> {
    records: [Fragment<'a>; MAX_RECORDS],
    count: usize,
}

impl<'a> Fragments<'a> {
    fn collect(first: Fragment<'a>, mut rest: &'a [u8]) -> Option<Self> {
        let mut batch = Self {
            records: [first; MAX_RECORDS],
            count: 1,
        };
        while !rest.is_empty() {
            let (record, tail) = Fragment::parse_prefix(rest)?;
            if batch
                .as_slice()
                .iter()
                .any(|old| old.sequence == record.sequence)
            {
                return None;
            }
            *batch.records.get_mut(batch.count)? = record;
            batch.count += 1;
            rest = tail;
        }
        Some(batch)
    }

    fn as_slice(&self) -> &[Fragment<'a>] {
        &self.records[..self.count]
    }
}

pub(crate) struct DtlsColdRecord<'a> {
    pub(crate) number: u64,
    pub(crate) bytes: &'a [u8],
    pub(crate) identity: Option<DtlsIdentity>,
}

/// Exposes record evidence without retaining original bytes past the completed flight.
pub(crate) fn dtls_cold_records(packet: &[u8]) -> Option<impl Iterator<Item = DtlsColdRecord<'_>>> {
    let (first, rest) = Fragment::parse_prefix(packet)?;
    let batch = Fragments::collect(first, rest)?;
    if batch
        .as_slice()
        .iter()
        .any(|record| record.kind != 1 || record.message_sequence != 0)
    {
        return None;
    }
    let identity = if first.body.len() == first.total {
        if batch.count != 1 {
            return None;
        }
        Some(DtlsClientHello::validate(first.body, None)?.identity())
    } else {
        None
    };
    Some(
        batch
            .records
            .into_iter()
            .take(batch.count)
            .map(move |record| DtlsColdRecord {
                number: record.sequence,
                bytes: record.encoded,
                identity,
            }),
    )
}

fn uint24(bytes: &[u8]) -> usize {
    u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize
}

#[cfg(test)]
mod tests {
    use super::super::DTLS_RECORD_HEADER_LEN;
    use super::*;

    fn fragment(hello: &[u8], sequence: u8, offset: usize, end: usize) -> Vec<u8> {
        let body_start = DTLS_RECORD_HEADER_LEN + DTLS_HANDSHAKE_HEADER_LEN;
        let mut packet = hello[..body_start].to_vec();
        let length = end - offset;
        packet[10] = sequence;
        let record_length = u16::try_from(DTLS_HANDSHAKE_HEADER_LEN + length).unwrap();
        packet[11..13].copy_from_slice(&record_length.to_be_bytes());
        let handshake = &mut packet[DTLS_RECORD_HEADER_LEN..];
        handshake[6..9].copy_from_slice(&(offset as u32).to_be_bytes()[1..]);
        handshake[9..12].copy_from_slice(&(length as u32).to_be_bytes()[1..]);
        packet.extend_from_slice(&hello[body_start + offset..body_start + end]);
        packet
    }

    fn flight(packet: &[u8]) -> DtlsClientHelloFlight {
        let Some(DtlsClientHelloStart::Fragmented(flight)) =
            DtlsClientHelloFlight::start(packet, true)
        else {
            panic!("expected a first DTLS fragment");
        };
        flight
    }

    fn push_cold(flight: &mut DtlsClientHelloFlight, bytes: &[u8]) -> Option<bool> {
        flight
            .push(bytes, None)
            .map(|progress| matches!(progress, DtlsClientHelloProgress::Complete(_)))
    }

    #[test]
    fn dtls_fragmented_client_hello_requires_contiguous_epoch_zero_flight() {
        let mut hello = super::super::tests::dtls_packet();
        let body_start = DTLS_RECORD_HEADER_LEN + DTLS_HANDSHAKE_HEADER_LEN;
        let body_end = hello.len() - body_start;
        let first = fragment(&hello, 0, 0, 40);
        let second = fragment(&hello, 2, 40, 80);
        let last = fragment(&hello, 3, 80, body_end);

        assert!(DtlsClientHelloFlight::start(&second, false).is_none());
        for invalid in [
            fragment(&hello, 0, 40, 80), // Repeated record sequence.
            fragment(&hello, 1, 0, 40),  // Offset zero requires record zero.
            fragment(&hello, 1, 39, 80), // Overlap.
        ] {
            assert_eq!(push_cold(&mut flight(&first), &invalid), None);
        }
        for (index, replacement) in [(2, 0xff), (4, 1), (18, 1)] {
            let mut invalid = second.clone();
            invalid[index] = replacement;
            assert_eq!(push_cold(&mut flight(&first), &invalid), None);
        }
        let mut assembled = flight(&first);
        assert_eq!(push_cold(&mut assembled, &second), Some(false));
        assert_eq!(push_cold(&mut assembled, &last), Some(true));

        hello[body_start + 35] = 1; // Nonempty legacy cookie.
        let mut assembled = flight(&fragment(&hello, 0, 0, 40));
        assert_eq!(push_cold(&mut assembled, &second), Some(false));
        assert_eq!(push_cold(&mut assembled, &last), None);
    }

    #[test]
    fn dtls_fragmented_client_hello_reassembles_reverse_order_with_exact_duplicates() {
        let hello = super::super::tests::dtls_packet();
        let body_end = hello.len() - DTLS_RECORD_HEADER_LEN - DTLS_HANDSHAKE_HEADER_LEN;
        let first = fragment(&hello, 0, 0, 40);
        let second = fragment(&hello, 2, 40, 80);
        let last = fragment(&hello, 3, 80, body_end);

        let mut assembled = flight(&last);
        assert!(matches!(
            assembled.push(&second, None),
            Some(DtlsClientHelloProgress::Incomplete)
        ));
        assert!(matches!(
            assembled.push(&second, None),
            Some(DtlsClientHelloProgress::Duplicate)
        ));
        assert!(matches!(
            assembled.push(&first, None),
            Some(DtlsClientHelloProgress::Complete(_))
        ));

        let mut corrupt = second.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(flight(&second).push(&corrupt, None).is_none());
        let mut bounded = flight(&fragment(&hello, 4, 4, 5));
        for offset in (1..=3).rev() {
            assert!(matches!(
                bounded.push(&fragment(&hello, offset as u8, offset, offset + 1), None),
                Some(DtlsClientHelloProgress::Incomplete)
            ));
        }
        assert!(bounded.push(&fragment(&hello, 0, 0, 1), None).is_none());
    }

    #[test]
    fn dtls_grouped_records_are_validated_atomically() {
        let hello = super::super::tests::dtls_packet();
        let end = hello.len() - DTLS_RECORD_HEADER_LEN - DTLS_HANDSHAKE_HEADER_LEN;
        let first = fragment(&hello, 0, 0, 20);
        let middle = fragment(&hello, 4, 20, 40);
        let last = fragment(&hello, 2, 40, end);
        let grouped = [last.as_slice(), middle.as_slice()].concat();
        let all = [grouped.as_slice(), first.as_slice()].concat();
        assert!(DtlsClientHelloFlight::start(&all, false).is_none());
        assert!(matches!(
            DtlsClientHelloFlight::start(&all, true),
            Some(DtlsClientHelloStart::Assembled(Some(_)))
        ));
        let records = dtls_cold_records(&all).unwrap().collect::<Vec<_>>();
        assert_eq!(
            records
                .iter()
                .map(|record| record.number)
                .collect::<Vec<_>>(),
            [2, 4, 0]
        );
        assert_eq!(records[1].bytes, middle.as_slice());

        let mut assembled = flight(&grouped);
        assert!(matches!(
            assembled.push(&grouped, None),
            Some(DtlsClientHelloProgress::Duplicate)
        ));
        let mixed = [first.as_slice(), last.as_slice()].concat();
        assert!(assembled.push(&mixed, None).is_none());
        let repeated = [last.as_slice(), last.as_slice()].concat();
        assert!(assembled.push(&repeated, None).is_none());
        let mut trailing = first.clone();
        trailing.extend_from_slice(&last[..last.len() - 1]);
        assert!(assembled.push(&trailing, None).is_none());
        let oversized: Vec<_> = (0..5)
            .flat_map(|offset| fragment(&hello, offset as u8, offset, offset + 1))
            .collect();
        assert!(DtlsClientHelloFlight::start(&oversized, true).is_none());
        assert_eq!(push_cold(&mut assembled, &first), Some(true));
    }

    #[test]
    fn dtls_cookie_continuation_checks_echoed_cookie_identity_and_record_floor() {
        const COOKIE: &[u8] = b"echo";
        let cold_packet = super::super::tests::dtls_packet();
        let Some(DtlsClientHelloStart::Complete(cold)) =
            DtlsClientHelloFlight::start(&cold_packet, false)
        else {
            panic!("expected a complete initial ClientHello");
        };
        let identity = cold.identity();
        let check = DtlsCookieCheck {
            cookie: COOKIE,
            identity: &identity,
            floor: 2,
        };
        let start = DTLS_RECORD_HEADER_LEN + DTLS_HANDSHAKE_HEADER_LEN;
        let mut reply = cold_packet.clone();
        reply[start + 35] = COOKIE.len() as u8;
        reply.splice(start + 36..start + 36, COOKIE.iter().copied());
        let total = reply.len() - start;
        reply[14..17].copy_from_slice(&(total as u32).to_be_bytes()[1..]);
        reply[18] = 1;

        let single = fragment(&reply, 3, 0, total);
        assert!(matches!(
            DtlsClientHelloFlight::start_cookie(&single, check, false),
            Some(DtlsClientHelloStart::Complete(_))
        ));
        assert!(
            DtlsClientHelloFlight::start_cookie(
                &single,
                DtlsCookieCheck { floor: 3, ..check },
                false
            )
            .is_none()
        );
        assert!(
            DtlsClientHelloFlight::start_cookie(
                &single,
                DtlsCookieCheck {
                    cookie: b"other",
                    ..check
                },
                false,
            )
            .is_none()
        );
        check_fragmented_cookie_hello(&reply, total, check);

        reply[start + 2] ^= 1; // Change the client random.
        assert!(
            DtlsClientHelloFlight::start_cookie(&fragment(&reply, 3, 0, total), check, false)
                .is_none()
        );

        let mut verify = cold_packet[..start].to_vec();
        verify[10] = 2;
        verify[11..13].copy_from_slice(&19u16.to_be_bytes());
        verify[13] = 3;
        verify[16] = 7;
        verify[24] = 7;
        verify.extend_from_slice(&[0xfe, 0xff, COOKIE.len() as u8]);
        verify.extend_from_slice(COOKIE);
        let parsed = DtlsHelloVerify::parse(&verify).unwrap();
        assert_eq!(parsed.record_number, 2);
        let challenge = parsed.into_challenge();
        assert!(challenge.matches(&DtlsHelloVerify::parse(&verify).unwrap()));
        *verify.last_mut().unwrap() ^= 1;
        assert!(!challenge.matches(&DtlsHelloVerify::parse(&verify).unwrap()));
    }

    fn check_fragmented_cookie_hello(reply: &[u8], total: usize, check: DtlsCookieCheck<'_>) {
        let first = fragment(reply, 3, 0, 40);
        let Some(DtlsClientHelloStart::Fragmented(mut assembled)) =
            DtlsClientHelloFlight::start_cookie(&first, check, true)
        else {
            panic!("expected a cookie ClientHello fragment");
        };
        let last = fragment(reply, 4, 40, total);
        let grouped = [last.as_slice(), first.as_slice()].concat();
        assert!(matches!(
            DtlsClientHelloFlight::start_cookie(&grouped, check, true),
            Some(DtlsClientHelloStart::Assembled(None))
        ));
        assert!(
            DtlsClientHelloFlight::start_cookie(
                &grouped,
                DtlsCookieCheck { floor: 3, ..check },
                true
            )
            .is_none()
        );
        assert!(matches!(
            assembled.push(&last, Some(check)),
            Some(DtlsClientHelloProgress::Complete(_))
        ));

        assert!(DtlsClientHelloFlight::start_cookie(&last, check, false).is_none());
        let Some(DtlsClientHelloStart::Fragmented(mut assembled)) =
            DtlsClientHelloFlight::start_cookie(&last, check, true)
        else {
            panic!("expected a cookie ClientHello tail");
        };
        assert!(matches!(
            assembled.push(&first, Some(check)),
            Some(DtlsClientHelloProgress::Complete(_))
        ));

        let Some(DtlsClientHelloStart::Fragmented(mut assembled)) =
            DtlsClientHelloFlight::start_cookie(&first, check, true)
        else {
            panic!("expected a cookie ClientHello head");
        };
        assert!(
            assembled
                .push(&last, Some(DtlsCookieCheck { floor: 3, ..check }))
                .is_none()
        );
    }
}
