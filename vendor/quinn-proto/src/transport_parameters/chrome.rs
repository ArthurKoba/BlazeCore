use bytes::BufMut;
use rand::{seq::SliceRandom, Rng, RngExt};

use super::{TransportParameterId as Id, TransportParameters};
use crate::{coding::BufMutExt, VarInt};

const VERSION_INFORMATION: u64 = 0x11;
const GOOGLE_CONNECTION_OPTIONS: u64 = 0x3128;
const ENTRY_COUNT: usize = 13;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Profile {
    order: [u8; ENTRY_COUNT],
    versions: [u8; 12],
    reserved_id: u64,
    reserved_bytes: [u8; 15],
    reserved_len: usize,
}

impl Profile {
    pub(super) fn new(rng: &mut impl Rng) -> Self {
        let mut order = std::array::from_fn(|index| index as u8);
        order.shuffle(rng);
        let first_index = ((1u64 << 30) - 27).div_ceil(31);
        let last_index = ((1u64 << 62) - 28) / 31;
        let mut versions = [0; 12];
        let reserved_version = (rng.random::<u32>() & 0xf0f0_f0f0) | 0x0a0a_0a0a;
        let mut supported = [1, reserved_version];
        supported.shuffle(rng);
        for (version, bytes) in [1, supported[0], supported[1]]
            .into_iter()
            .zip(versions.chunks_exact_mut(4))
        {
            bytes.copy_from_slice(&version.to_be_bytes());
        }
        Self {
            order,
            versions,
            reserved_id: 31 * rng.random_range(first_index..last_index) + 27,
            reserved_bytes: rng.random(),
            reserved_len: rng.random_range(0..=15),
        }
    }

    pub(super) fn write(&self, params: &TransportParameters, output: &mut impl BufMut) {
        let source = params.initial_src_cid.as_deref().unwrap_or_default();
        let parameters = [
            number(Id::MaxIdleTimeout, params.max_idle_timeout),
            number(Id::MaxUdpPayloadSize, params.max_udp_payload_size),
            number(Id::InitialMaxData, params.initial_max_data),
            number(
                Id::InitialMaxStreamDataBidiLocal,
                params.initial_max_stream_data_bidi_local,
            ),
            number(
                Id::InitialMaxStreamDataBidiRemote,
                params.initial_max_stream_data_bidi_remote,
            ),
            number(
                Id::InitialMaxStreamDataUni,
                params.initial_max_stream_data_uni,
            ),
            number(Id::InitialMaxStreamsBidi, params.initial_max_streams_bidi),
            number(Id::InitialMaxStreamsUni, params.initial_max_streams_uni),
            (Id::InitialSourceConnectionId as u64, Value::Bytes(source)),
            (VERSION_INFORMATION, Value::Bytes(&self.versions)),
            (
                Id::MaxDatagramFrameSize as u64,
                Value::Number(params.max_datagram_frame_size),
            ),
            (GOOGLE_CONNECTION_OPTIONS, Value::Bytes(b"ORIG")),
            (
                self.reserved_id,
                Value::Bytes(&self.reserved_bytes[..self.reserved_len]),
            ),
        ];
        for index in self.order {
            let (id, value) = &parameters[usize::from(index)];
            value.write(*id, output);
        }
    }
}

enum Value<'a> {
    Number(Option<VarInt>),
    Bytes(&'a [u8]),
}

impl Value<'_> {
    fn write(&self, id: u64, output: &mut impl BufMut) {
        match self {
            Self::Number(Some(value)) => {
                output.write_var(id);
                output.write_var(value.size() as u64);
                output.write(*value);
            }
            Self::Number(None) => {}
            Self::Bytes(value) => {
                output.write_var(id);
                output.write_var(value.len() as u64);
                output.put_slice(value);
            }
        }
    }
}

fn number(id: Id, value: VarInt) -> (u64, Value<'static>) {
    (id as u64, Value::Number(Some(value)))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use bytes::Buf;
    use rand::{rngs::StdRng, SeedableRng};

    use super::*;
    use crate::{
        coding::BufExt, ConnectionId, EndpointConfig, RandomConnectionIdGenerator, Side,
        TransportConfig,
    };

    fn entries(mut wire: &[u8]) -> BTreeMap<u64, Vec<u8>> {
        let mut entries = BTreeMap::new();
        while wire.has_remaining() {
            let id = wire.get_var().unwrap();
            let len = wire.get_var().unwrap() as usize;
            assert!(entries
                .insert(id, wire.copy_to_bytes(len).to_vec())
                .is_none());
        }
        entries
    }

    #[test]
    fn chrome_parameters_use_configured_limits_and_reserved_values() {
        let mut config = TransportConfig::default();
        config
            .receive_window((15u32 << 20).into())
            .stream_receive_window((6u32 << 20).into())
            .max_concurrent_uni_streams(103u32.into())
            .datagram_receive_buffer_size(Some(65536));
        let mut rng = StdRng::seed_from_u64(1);
        let mut params = TransportParameters::new(
            &config,
            &EndpointConfig::default(),
            &RandomConnectionIdGenerator::new(0),
            ConnectionId::new(&[]),
            None,
            &mut rng,
        );
        params.configure_chrome_client(&config, &mut rng);
        let mut wire = Vec::new();
        params.write(&mut wire);
        let decoded = TransportParameters::read(Side::Server, &mut wire.as_slice()).unwrap();
        assert_eq!(decoded.initial_max_data, (15u32 << 20).into());
        assert_eq!(decoded.initial_max_stream_data_uni, (6u32 << 20).into());
        assert_eq!(decoded.initial_max_streams_uni, 103u32.into());
        assert_eq!(decoded.max_datagram_frame_size, Some(65536u32.into()));

        let wire = entries(&wire);
        assert_eq!(wire.len(), ENTRY_COUNT);
        assert_eq!(wire[&GOOGLE_CONNECTION_OPTIONS], b"ORIG");
        let versions = &wire[&VERSION_INFORMATION];
        assert_eq!(versions.len(), 12);
        assert_eq!(&versions[..4], &1u32.to_be_bytes());
        let available = &versions[4..];
        assert!(available
            .chunks_exact(4)
            .any(|version| version == 1u32.to_be_bytes()));
        assert!(available
            .chunks_exact(4)
            .any(|version| version.iter().all(|b| b & 0xf == 0xa)));
        assert_eq!(
            wire.keys()
                .filter(|&&id| id >= 1 << 30 && id % 31 == 27)
                .count(),
            1
        );
        assert_eq!(wire[&(Id::InitialSourceConnectionId as u64)], b"");
    }
}
