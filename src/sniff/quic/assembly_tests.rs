use std::mem::size_of_val;

use super::{CryptoBytes, MAX_CLIENT_HELLO_BYTES};

fn payload() -> Vec<u8> {
    (0..=u8::MAX).cycle().take(MAX_CLIENT_HELLO_BYTES).collect()
}

fn coverage_bytes(assembly: &CryptoBytes) -> usize {
    assembly.occupied.as_deref().map_or(0, size_of_val)
}

#[test]
fn crypto_bytes_does_not_allocate_coverage_for_contiguous_data() {
    let data = payload();
    let mut in_order = CryptoBytes::default();
    for (index, chunk) in data.chunks(63).enumerate() {
        assert_eq!(in_order.insert(index * 63, chunk), Some(true));
        assert!(in_order.occupied.is_none());
    }
    assert_eq!(in_order.handshake(), data.as_slice());
    assert_eq!(in_order.insert(62, &data[62..66]), Some(false));
    assert!(in_order.occupied.is_none());
}

#[test]
fn crypto_bytes_allocates_coverage_for_gaps_and_releases_it_when_complete() {
    let data = payload();
    let mut sparse = CryptoBytes::default();
    assert_eq!(sparse.insert(63, &data[63..64]), Some(true));
    assert_eq!(coverage_bytes(&sparse), 8);
    assert_eq!(sparse.insert(64, &data[64..65]), Some(true));
    assert_eq!(coverage_bytes(&sparse), 16);
    let last = MAX_CLIENT_HELLO_BYTES - 1;
    assert_eq!(sparse.insert(last, &data[last..]), Some(true));
    assert!(sparse.handshake().is_empty());
    assert_eq!(sparse.data.len(), MAX_CLIENT_HELLO_BYTES);
    assert!((1..=512).contains(&coverage_bytes(&sparse)));
    assert_eq!(sparse.insert(63, &data[63..65]), Some(false));
    assert_eq!(sparse.insert(last, &data[last..]), Some(false));

    assert_eq!(sparse.insert(0, &data[..last]), Some(true));
    assert_eq!(sparse.handshake(), data.as_slice());
    assert!(sparse.occupied.is_none());
}

struct DenseOracle([Option<u8>; MAX_CLIENT_HELLO_BYTES]);

impl DenseOracle {
    fn insert(&mut self, offset: usize, bytes: &[u8]) -> Option<bool> {
        let end = offset.checked_add(bytes.len())?;
        let slots = self.0.get_mut(offset..end)?;
        if slots
            .iter()
            .zip(bytes)
            .any(|(slot, &byte)| slot.is_some_and(|present| present != byte))
        {
            return None;
        }
        let added = slots.iter().any(Option::is_none);
        for (slot, &byte) in slots.iter_mut().zip(bytes) {
            *slot = Some(byte);
        }
        Some(added)
    }

    fn compare_insert(
        &mut self,
        actual: &mut CryptoBytes,
        offset: usize,
        bytes: &[u8],
    ) -> Option<bool> {
        let result = self.insert(offset, bytes);
        assert_eq!(actual.insert(offset, bytes), result);

        let extent = self
            .0
            .iter()
            .rposition(Option::is_some)
            .map_or(0, |i| i + 1);
        let prefix = self
            .0
            .iter()
            .position(Option::is_none)
            .unwrap_or(MAX_CLIENT_HELLO_BYTES);
        let data: Vec<_> = self.0[..extent]
            .iter()
            .map(|slot| slot.unwrap_or_default())
            .collect();
        assert_eq!(actual.data, data);
        assert_eq!(actual.contiguous, prefix);
        assert_eq!(actual.handshake(), &data[..prefix]);
        assert_eq!(actual.occupied.is_none(), prefix == extent);
        result
    }
}

#[test]
fn crypto_bytes_matches_dense_oracle_across_gaps_and_overlap() {
    let bytes = payload();
    let mut oracle = DenseOracle([None; MAX_CLIENT_HELLO_BYTES]);
    let mut assembly = CryptoBytes::default();
    for range in [0..0, 0..63, 63..70, 60..68, 127..130] {
        let result = oracle.compare_insert(&mut assembly, range.start, &bytes[range]);
        assert!(result.is_some());
    }

    // The conflict follows a missing byte. Neither the data nor coverage should change.
    let conflict = [bytes[126], bytes[127] ^ 1];
    assert_eq!(oracle.compare_insert(&mut assembly, 126, &conflict), None);
    assert_eq!(
        oracle.compare_insert(&mut assembly, 126, &bytes[126..127]),
        Some(true)
    );

    for range in [
        129..201,
        63..132,
        320..384,
        201..257,
        255..320,
        379..386,
        MAX_CLIENT_HELLO_BYTES - 2..MAX_CLIENT_HELLO_BYTES,
        MAX_CLIENT_HELLO_BYTES..MAX_CLIENT_HELLO_BYTES,
        386..MAX_CLIENT_HELLO_BYTES - 2,
    ] {
        let result = oracle.compare_insert(&mut assembly, range.start, &bytes[range]);
        assert!(result.is_some());
    }

    assert_eq!(
        oracle.compare_insert(&mut assembly, 255, &[bytes[255] ^ 1]),
        None
    );
    assert_eq!(
        oracle.compare_insert(&mut assembly, MAX_CLIENT_HELLO_BYTES, &[0]),
        None
    );
    assert_eq!(oracle.compare_insert(&mut assembly, usize::MAX, &[0]), None);
}
