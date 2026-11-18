use std::{sync::Arc, time::Duration};

use crate::config::GlobalLimits;

const INITIAL_SIZE: u16 = 1250;
const CONNECTION_WINDOW: usize = 15 << 20;
const STREAM_WINDOW: usize = 6 << 20;
const DATAGRAM_BUFFER: usize = 64 << 10;
const H3_CRITICAL_UNI_STREAMS: usize = 3;

pub(crate) fn configure_tls(config: &mut rustls::ClientConfig) {
    rustls::client::ClientHelloProfile::chrome_quic().apply(config);
}

pub(crate) fn configure_transport(transport: &mut quinn::TransportConfig, limits: GlobalLimits) {
    let stream_limit = limits.max_streams_per_connection.unwrap_or(103);
    let connection_window = limits.quic_receive_window.min(CONNECTION_WINDOW);
    let stream_window = limits
        .quic_stream_window
        .min(STREAM_WINDOW)
        .min(connection_window);
    let mut reno = quinn::congestion::NewRenoConfig::default();
    reno.initial_window(32 * u64::from(INITIAL_SIZE))
        .loss_reduction_factor(0.7);
    transport
        .congestion_controller_factory(Arc::new(reno))
        .initial_mtu(INITIAL_SIZE)
        .min_mtu(INITIAL_SIZE)
        .max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()))
        .receive_window((connection_window as u32).into())
        .stream_receive_window((stream_window as u32).into())
        .max_concurrent_bidi_streams((stream_limit.min(100) as u32).into())
        // The control stream and two QPACK streams are needed even with a
        // one-stream application limit.
        .max_concurrent_uni_streams(
            (stream_limit.clamp(H3_CRITICAL_UNI_STREAMS, 103) as u32).into(),
        )
        .datagram_receive_buffer_size(Some(DATAGRAM_BUFFER));
}

pub(crate) fn configure_client(client: &mut quinn::ClientConfig) {
    client.chrome_client_profile(true);
    client.initial_dst_cid_provider(Arc::new(|| {
        quinn::ConnectionId::new(&rand::random::<[u8; 8]>())
    }));
}

pub(crate) fn endpoint_config() -> quinn::EndpointConfig {
    let mut endpoint = quinn::EndpointConfig::default();
    endpoint.cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::new(0)));
    endpoint.grease_quic_bit(false);
    endpoint
}
