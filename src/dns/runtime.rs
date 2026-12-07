use std::io;
use std::sync::Arc;

use crate::address::NetLocation;
use crate::clock::RuntimeClock;
use crate::resolver::{NativeResolver, ResolveFuture, Resolver};
use crate::resources::ResourceScope;
use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::thread_util::WorkerCount;

/// Outbound services behind one configured DNS registry, retained by refreshed plans.
#[derive(Debug)]
pub(crate) struct RuntimeDns {
    pub(super) resources: Arc<ResourceScope>,
    pub(super) clock: Arc<RuntimeClock>,
    pub(super) egress: EgressSockets,
}

impl RuntimeDns {
    pub(crate) fn new(factory: &ClientTransportFactory<'_>) -> Arc<Self> {
        Arc::new(Self {
            resources: factory.resources().clone(),
            clock: factory.clock().clone(),
            egress: factory.egress().clone(),
        })
    }

    pub(crate) fn standalone(resources: &Arc<ResourceScope>) -> Arc<Self> {
        let clock = Arc::default();
        Self::new(&ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            &clock,
            &EgressSockets::Standalone,
        ))
    }

    pub(crate) fn clock(&self) -> &Arc<RuntimeClock> {
        &self.clock
    }

    pub(crate) fn egress(&self) -> &EgressSockets {
        &self.egress
    }

    pub(super) fn factory(&self, workers: WorkerCount) -> ClientTransportFactory<'_> {
        ClientTransportFactory::new(&self.resources, workers, &self.clock, &self.egress)
    }

    pub(super) fn managed_bootstrap(&self) -> io::Result<Option<Arc<dyn Resolver>>> {
        self.egress.managed_bootstrap()
    }

    pub(super) fn same_egress(&self, other: &EgressSockets) -> bool {
        self.egress.same_owner(other)
    }

    fn resolve_with_native_lookup(
        &self,
        location: &NetLocation,
        lookup: impl FnOnce(&NetLocation) -> ResolveFuture,
    ) -> ResolveFuture {
        match self.managed_bootstrap() {
            Ok(Some(bootstrap)) => bootstrap.resolve_location(location),
            Ok(None) if self.egress.requires_protection() => resolve_protected_literal(location),
            Ok(None) => lookup(location),
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }
}

impl Resolver for RuntimeDns {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        self.resolve_with_native_lookup(location, NativeResolver::resolve_via_system)
    }
}

fn resolve_protected_literal(location: &NetLocation) -> ResolveFuture {
    let result = location
        .to_socket_addr_nonblocking()
        .map(|address| {
            if address.ip().is_unspecified() {
                Vec::new()
            } else {
                vec![address]
            }
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "VPN socket protection disables native hostname lookup; configure an explicit DNS server or bootstrap_url with an IP literal or named DNS group",
            )
        });
    Box::pin(std::future::ready(result))
}

pub(crate) fn scoped_native_resolver(factory: &ClientTransportFactory<'_>) -> Arc<dyn Resolver> {
    RuntimeDns::new(factory)
}

#[cfg(all(
    test,
    any(target_os = "android", target_os = "ios", all(unix, feature = "ffi"))
))]
mod tests {
    use super::*;
    use crate::address::Address;
    use std::net::SocketAddr;

    fn protected_runtime() -> Arc<RuntimeDns> {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let egress = EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(|_| {
            panic!("this test must not open a socket")
        })));
        RuntimeDns::new(&ClientTransportFactory::new(
            &resources,
            WorkerCount::STANDALONE,
            &Arc::default(),
            &egress,
        ))
    }

    #[tokio::test]
    async fn protected_runtime_refuses_native_hostname_lookup_and_resolves_literals() {
        let runtime = protected_runtime();
        let native_lookup = |_: &NetLocation| -> ResolveFuture {
            panic!("protected DNS must not call native lookup")
        };
        let host = NetLocation::new(Address::Hostname("resolver.test".into()), 853);
        let error = runtime
            .resolve_with_native_lookup(&host, native_lookup)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("bootstrap_url"));

        let address = "[2001:db8::1]:853".parse::<SocketAddr>().unwrap();
        let literal = NetLocation::from_ip_addr(address.ip(), address.port());
        assert_eq!(
            runtime
                .resolve_with_native_lookup(&literal, native_lookup)
                .await
                .unwrap(),
            [address]
        );
    }

    #[tokio::test]
    async fn protected_runtime_can_resolve_a_static_hosts_entry() {
        let hosts = serde_yaml::from_str("proxy.test: 192.0.2.1").unwrap();
        let resolver =
            super::super::hosts::HostsResolver::wrap(Arc::new(hosts), protected_runtime());
        let host = NetLocation::new(Address::Hostname("proxy.test".into()), 1080);
        assert_eq!(
            resolver.resolve_location(&host).await.unwrap(),
            ["192.0.2.1:1080".parse::<SocketAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn standalone_runtime_still_calls_native_hostname_lookup() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let runtime = RuntimeDns::standalone(&resources);
        let location = NetLocation::new(Address::Hostname("resolver.test".into()), 853);
        let address = "192.0.2.1:853".parse::<SocketAddr>().unwrap();
        assert_eq!(
            runtime
                .resolve_with_native_lookup(&location, |host| {
                    assert_eq!(host, &location);
                    Box::pin(std::future::ready(Ok(vec![address])))
                })
                .await
                .unwrap(),
            [address]
        );
    }
}
