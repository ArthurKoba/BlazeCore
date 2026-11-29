// XUDP (Extended UDP) protocol implementation
// Protocol-agnostic UDP multiplexing over TCP connections
// Used by both VLESS and VMess protocols

pub(crate) mod client_stream;
pub mod frame;
pub mod message_stream;

pub use message_stream::XudpMessageStream;

pub(crate) fn legacy_resolver(
    udp_enabled: bool,
    selector: &crate::client_proxy_selector::ClientProxySelector,
    transport: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
) -> Option<std::sync::Arc<dyn crate::resolver::Resolver>> {
    (udp_enabled && !selector.fake_dns_enabled())
        .then(|| crate::dns::scoped_native_resolver(transport))
}
