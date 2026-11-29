use blazecore_application::route_preparation::{
    self, MatchFacts, PrepareEffects, RouteEffects, RoutingDecision, TargetEffects,
};
use blazecore_domain::route_preparation::{
    CachePolicy, DestinationError, DestinationOrigin, RuleAction, RuleKey,
};
use blazecore_domain::routing::{Outcome, RuleEvaluation};
use log::debug;

#[cfg(test)]
#[path = "../benches/selector_measurement.rs"]
mod measurement_bench;
use lru::LruCache;
use parking_lot::RwLock;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;

#[cfg(test)]
use crate::address::NetLocationMask;
use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::client_proxy_chain::ClientChainGroup;
use crate::control::connection_notes::{ConnectionNotes, Phase};
use crate::control::flows::FlowRegistry;
use crate::dns::DnsContext;
use crate::resolver::{Resolver, resolve_single_address};
#[cfg(test)]
use crate::rules::Compiler;
use crate::rules::{Predicate, Traffic, domain};

/// Cache key for routing decisions.
/// We cache based on the destination address and port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum RoutingCacheKey {
    /// Hostname destination (e.g., "example.com:443")
    Hostname { hostname: String, port: u16 },
    /// IPv4 destination
    Ipv4 { addr: Ipv4Addr, port: u16 },
    /// IPv6 destination
    Ipv6 { addr: Ipv6Addr, port: u16 },
}

impl RoutingCacheKey {
    fn from_location(location: &NetLocation) -> Self {
        match location.address() {
            Address::Hostname(hostname) => RoutingCacheKey::Hostname {
                hostname: domain::normalize(hostname)
                    .map(|s| s.into_owned())
                    .unwrap_or_else(|_| hostname.clone()),
                port: location.port(),
            },
            Address::Ipv4(addr) => RoutingCacheKey::Ipv4 {
                addr: *addr,
                port: location.port(),
            },
            Address::Ipv6(addr) => match addr.to_ipv4_mapped() {
                Some(addr) => RoutingCacheKey::Ipv4 {
                    addr,
                    port: location.port(),
                },
                None => RoutingCacheKey::Ipv6 {
                    addr: *addr,
                    port: location.port(),
                },
            },
        }
    }
}

/// LRU cache for routing decisions.
/// Uses RwLock for concurrent access - reads use peek() which doesn't require mutable access.
pub struct RoutingCache {
    inner: RwLock<LruCache<RoutingCacheKey, RuleKey>>,
}

impl std::fmt::Debug for RoutingCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cache = self.inner.read();
        f.debug_struct("RoutingCache")
            .field("len", &cache.len())
            .field("cap", &cache.cap())
            .finish()
    }
}

impl RoutingCache {
    /// Default cache capacity
    pub const DEFAULT_CAPACITY: usize = 10_000;

    /// Create a new routing cache with the specified capacity.
    pub fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity).unwrap_or(NonZeroUsize::new(1).unwrap());
        Self {
            inner: RwLock::new(LruCache::new(cap)),
        }
    }

    /// Look up a cached decision.
    /// Uses peek() which doesn't update LRU order (avoids write lock).
    #[inline]
    pub fn get(&self, location: &NetLocation) -> Option<RuleKey> {
        let key = RoutingCacheKey::from_location(location);
        self.inner.read().peek(&key).copied()
    }

    /// Insert a decision into the cache.
    #[inline]
    pub fn insert(&self, location: &NetLocation, decision: RuleKey) {
        let key = RoutingCacheKey::from_location(location);
        self.inner.write().put(key, decision);
    }

    #[cfg(test)]
    fn clear(&self) {
        self.inner.write().clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.read().len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.inner.read().is_empty()
    }
}

#[derive(Debug)]
pub struct ConnectRule {
    pub predicate: Arc<Predicate>,
    pub no_resolve: bool,
    pub action: ConnectAction,
}

impl ConnectRule {
    #[cfg(test)]
    pub fn new(masks: Vec<NetLocationMask>, action: ConnectAction) -> Self {
        Self::compiled(
            Compiler::default()
                .legacy(masks)
                .expect("trusted built-in/test masks"),
            false,
            action,
        )
    }

    pub fn compiled(predicate: Arc<Predicate>, no_resolve: bool, action: ConnectAction) -> Self {
        Self {
            predicate,
            no_resolve,
            action,
        }
    }
}

#[derive(Debug)]
pub enum ConnectAction {
    Allow {
        override_address: Option<NetLocation>,
        /// The chain group for this rule - multiple chains for round-robin selection.
        chain_group: ClientChainGroup,
    },
    Block,
}

impl ConnectAction {
    pub fn new_allow(override_address: Option<NetLocation>, chain_group: ClientChainGroup) -> Self {
        ConnectAction::Allow {
            override_address,
            chain_group,
        }
    }

    pub fn new_block() -> Self {
        ConnectAction::Block
    }
}

#[derive(Debug)]
pub struct ClientProxySelector {
    egress: crate::socket_util::EgressSockets,
    rules: Vec<ConnectRule>,
    /// LRU cache for routing decisions. Speeds up repeated lookups for the same destination.
    /// Traffic-dependent rules disable it; DNS-dependent and sniffed routes bypass it.
    cache: Option<RoutingCache>,
    cache_policy: CachePolicy,
    has_hostname_rules: bool,
    has_protocol_rules: bool,
    sniff_enabled: bool,
    tracks_flows: bool,
    notes_registry: Option<Arc<FlowRegistry>>,
    fake_dns: Option<Arc<DnsContext>>,
    dns_interception: Option<Arc<DnsContext>>,
}

#[derive(Debug)]
pub(crate) enum IngressTarget {
    LocalDns {
        wire_destination: NetLocation,
        context: Arc<DnsContext>,
    },
    Forward(PreparedDestination),
}

#[derive(Debug)]
pub(crate) struct PreparedDestination {
    destination: route_preparation::PreparedDestination<NetLocation>,
    pub(crate) traffic: Traffic,
}

impl PreparedDestination {
    pub(crate) fn flow_info(&self) -> crate::control::flows::FlowInfo {
        crate::control::flows::FlowInfo {
            original: Some(self.destination.wire_destination().clone()),
            restored_host: self
                .destination
                .connection_target()
                .endpoint()
                .address()
                .hostname()
                .map(str::to_owned),
            fake_dns: self.is_fake_dns(),
            sniff_protocol: self.traffic.protocol,
            ..Default::default()
        }
    }

    pub(crate) fn is_fake_dns(&self) -> bool {
        self.destination.origin() == DestinationOrigin::FakeDns
    }
}

#[derive(Debug)]
pub(crate) struct RoutedDestination<'a> {
    pub wire_destination: NetLocation,
    pub decision: ConnectDecision<'a>,
}

#[derive(Debug)]
pub enum ConnectDecision<'a> {
    Allow {
        chain_group: &'a ClientChainGroup,
        remote_location: ResolvedLocation,
    },
    Block,
}

impl ClientProxySelector {
    pub fn new(rules: Vec<ConnectRule>) -> Self {
        Self::with_options(rules, false)
    }

    /// Optionally force caching even below the rule-count threshold.
    pub fn with_options(rules: Vec<ConnectRule>, force_cache: bool) -> Self {
        Self::with_options_and_cache_size(rules, force_cache, RoutingCache::DEFAULT_CAPACITY)
    }

    /// A zero capacity or traffic-dependent rules disable caching.
    /// DNS-dependent and sniffed decisions always bypass it.
    pub fn with_options_and_cache_size(
        rules: Vec<ConnectRule>,
        force_cache: bool,
        cache_capacity: usize,
    ) -> Self {
        let has_protocol_rules = rules
            .iter()
            .any(|rule| rule.predicate.dependencies.protocol);
        let traffic_dependent =
            has_protocol_rules || rules.iter().any(|rule| rule.predicate.dependencies.network);
        let has_ip_rules = rules.iter().any(|rule| rule.predicate.dependencies.ip);
        let cache_policy = CachePolicy::new(
            rules.len(),
            cache_capacity,
            force_cache,
            traffic_dependent,
            has_ip_rules,
        );
        let cache = cache_policy
            .capacity()
            .map(|capacity| RoutingCache::new(capacity.get()));

        let tracks_flows = rules.iter().any(|rule| match &rule.action {
            ConnectAction::Allow { chain_group, .. } => chain_group.tracks_flows(),
            ConnectAction::Block => false,
        });
        let notes_registry = rules.iter().find_map(|rule| match &rule.action {
            ConnectAction::Allow { chain_group, .. } => {
                let (_, context) = chain_group.tracking()?;
                context
                    .registry
                    .notes_enabled()
                    .then(|| context.registry.clone())
            }
            ConnectAction::Block => None,
        });
        let has_hostname_rules = rules
            .iter()
            .any(|rule| rule.predicate.dependencies.hostname);
        Self {
            egress: crate::socket_util::EgressSockets::Standalone,
            rules,
            cache,
            cache_policy,
            has_hostname_rules,
            has_protocol_rules,
            sniff_enabled: false,
            tracks_flows,
            notes_registry,
            fake_dns: None,
            dns_interception: None,
        }
    }

    pub(crate) fn with_egress(mut self, egress: &crate::socket_util::EgressSockets) -> Self {
        self.egress = egress.clone();
        self
    }

    pub(crate) fn with_sniff(mut self, enabled: bool) -> Self {
        self.sniff_enabled = enabled;
        self
    }

    pub(crate) fn tracks_flows(&self) -> bool {
        self.tracks_flows
    }

    pub(crate) fn start_notes(&self) -> Option<Arc<ConnectionNotes>> {
        self.notes_registry.as_ref()?.start_notes()
    }

    pub(crate) fn inherit_inbound_policy(mut self, parent: &Self) -> std::io::Result<Self> {
        self.sniff_enabled = parent.sniff_enabled;
        let mut selector = self.with_fake_dns_context(parent.fake_dns.clone())?;
        selector.dns_interception = parent.dns_interception.clone();
        Ok(selector)
    }

    pub(crate) fn with_dns_interception(
        mut self,
        resolver: Arc<dyn Resolver>,
        enabled: bool,
    ) -> Self {
        self.dns_interception = enabled.then(|| {
            self.fake_dns
                .clone()
                .unwrap_or_else(|| Arc::new(DnsContext::real(resolver)))
        });
        self
    }

    pub(crate) fn with_fake_dns_context(
        mut self,
        context: Option<Arc<DnsContext>>,
    ) -> std::io::Result<Self> {
        self.dns_interception = context.clone();
        self.fake_dns = context;
        let effects = SelectorEffects {
            selector: &self,
            resolver: (),
        };
        for rule in &self.rules {
            if let ConnectAction::Allow {
                override_address: Some(target),
                ..
            } = &rule.action
            {
                route_preparation::validate_target_endpoint(&effects, target)?;
            }
        }
        Ok(self)
    }

    pub(crate) fn prepare(&self, location: ResolvedLocation) -> std::io::Result<IngressTarget> {
        let effects = SelectorEffects {
            selector: self,
            resolver: (),
        };
        Ok(
            match route_preparation::prepare(&effects, location.into())? {
                route_preparation::IngressTarget::LocalDns { wire_destination } => {
                    let context = self
                        .dns_interception
                        .as_ref()
                        .expect("local DNS route requires an interception context")
                        .clone();
                    IngressTarget::LocalDns {
                        wire_destination,
                        context,
                    }
                }
                route_preparation::IngressTarget::Forward(destination) => {
                    IngressTarget::Forward(PreparedDestination {
                        destination,
                        traffic: Traffic::TCP,
                    })
                }
            },
        )
    }

    pub(crate) fn should_sniff(&self, target: &PreparedDestination) -> bool {
        target
            .destination
            .should_sniff(self.sniff_enabled, self.has_hostname_rules)
    }

    pub(crate) fn has_protocol_rules(&self) -> bool {
        self.has_protocol_rules
    }

    pub(crate) fn fake_dns_enabled(&self) -> bool {
        self.fake_dns.is_some()
    }

    pub(crate) async fn judge_prepared<'a>(
        &'a self,
        target: PreparedDestination,
        hostname: Option<&str>,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<RoutedDestination<'a>> {
        self.route_target(target, hostname, resolver, self.cache_policy)
            .await
    }

    async fn route_target<'a>(
        &'a self,
        target: PreparedDestination,
        hostname: Option<&str>,
        resolver: &Arc<dyn Resolver>,
        cache: CachePolicy,
    ) -> std::io::Result<RoutedDestination<'a>> {
        let effects = SelectorEffects {
            selector: self,
            resolver,
        };
        let route = route_preparation::route(
            &effects,
            cache,
            target.destination,
            hostname,
            target.traffic,
        )
        .await?;
        let decision = match route.decision {
            RoutingDecision::Block => ConnectDecision::Block,
            RoutingDecision::Forward { rule_index, target } => {
                let ConnectAction::Allow { chain_group, .. } = &self.rules[rule_index].action
                else {
                    unreachable!("route action changed during lookup");
                };
                ConnectDecision::Allow {
                    chain_group,
                    remote_location: target.into(),
                }
            }
        };
        Ok(RoutedDestination {
            wire_destination: route.wire_destination,
            decision,
        })
    }

    pub(crate) async fn judge_prepared_with_notes<'a>(
        &'a self,
        target: PreparedDestination,
        hostname: Option<&str>,
        resolver: &Arc<dyn Resolver>,
        notes: Option<&ConnectionNotes>,
    ) -> std::io::Result<RoutedDestination<'a>> {
        if let Some(notes) = notes {
            notes.event(
                Phase::Routing,
                format_args!(
                    "target {}; fake-ip {}",
                    target.destination.connection_target().endpoint(),
                    target.is_fake_dns()
                ),
            );
            if let Some(hostname) = hostname {
                notes.event(Phase::Routing, format_args!("sniff hint {hostname}"));
            }
            if self.has_protocol_rules && target.traffic.network == crate::rules::Network::Udp {
                notes.event(
                    Phase::Routing,
                    format_args!(
                        "UDP protocol {}",
                        target.traffic.protocol.map_or("unknown", |p| p.as_str())
                    ),
                );
            }
        }
        let routed = self.judge_prepared(target, hostname, resolver).await?;
        if let Some(notes) = notes
            && let ConnectDecision::Allow {
                chain_group,
                remote_location,
            } = &routed.decision
        {
            if let Some((description, _)) = chain_group.tracking() {
                notes.event(
                    Phase::Routing,
                    format_args!("selected rule: {}", description.payload),
                );
            }
            notes.event(
                Phase::Routing,
                format_args!(
                    "effective target {}; pinned {:?}",
                    remote_location.location(),
                    remote_location.resolved_addr()
                ),
            );
        }
        Ok(routed)
    }

    /// Judge a connection request, using the cache for faster repeated lookups.
    ///
    /// Takes ownership of `location` because:
    /// 1. Rule matching may resolve the hostname and cache it in the location
    /// 2. Rules may override the destination entirely
    ///
    /// The returned `ConnectDecision` contains the (possibly resolved/modified) location.
    ///
    /// By default caching is enabled only above 16 rules.
    #[cfg(test)]
    #[inline]
    pub async fn judge<'a>(
        &'a self,
        location: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<ConnectDecision<'a>> {
        match self.prepare(location)? {
            IngressTarget::Forward(target) => {
                Ok(self.judge_prepared(target, None, resolver).await?.decision)
            }
            IngressTarget::LocalDns { .. } => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "local DNS request bypassed ingress dispatch",
            )),
        }
    }

    #[cfg(test)]
    fn cache_size(&self) -> usize {
        self.cache.as_ref().map_or(0, |c| c.len())
    }

    #[cfg(test)]
    fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.clear();
        }
    }

    #[cfg(test)]
    fn is_cache_enabled(&self) -> bool {
        self.cache.is_some()
    }
}

#[inline]
pub(crate) fn matches_domain(base_domain: &str, hostname: &str) -> bool {
    let base_domain = base_domain.strip_suffix('.').unwrap_or(base_domain);
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    if hostname.len() >= base_domain.len()
        && hostname
            .get(hostname.len() - base_domain.len()..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(base_domain))
    {
        let hostname_len = hostname.len();
        let base_domain_len = base_domain.len();
        if hostname_len == base_domain_len {
            true
        } else {
            // hostname_len > base_domain_len since hostname ends with base_domain.
            hostname.as_bytes()[hostname_len - base_domain_len - 1] == b'.'
        }
    } else {
        false
    }
}

struct SelectorEffects<'a, R> {
    selector: &'a ClientProxySelector,
    resolver: R,
}

impl<R> TargetEffects for SelectorEffects<'_, R> {
    type Error = std::io::Error;

    fn normalize<'a>(&self, hostname: &'a str) -> std::io::Result<impl AsRef<str> + Send + 'a> {
        domain::normalize(hostname)
    }

    fn check_outbound(&self, address: IpAddr) -> std::io::Result<()> {
        self.selector.egress.check_outbound_address(address)
    }

    fn is_synthetic(&self, address: IpAddr) -> bool {
        self.selector
            .fake_dns
            .as_ref()
            .is_some_and(|context| context.contains(address))
    }

    fn destination_error(&self, error: DestinationError) -> std::io::Error {
        let message = match error {
            DestinationError::SyntheticOutbound => "synthetic address cannot be an outbound target",
            DestinationError::SniffedHostnameRequiresIpOrigin => {
                "sniffed hostname requires a prepared IP-origin destination"
            }
        };
        std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
    }
}

impl PrepareEffects for SelectorEffects<'_, ()> {
    fn intercepts_dns(&self) -> bool {
        self.selector.dns_interception.is_some()
    }

    fn restore_fake(&self, address: IpAddr) -> std::io::Result<Option<String>> {
        self.selector
            .fake_dns
            .as_ref()
            .map_or(Ok(None), |context| context.restore(address))
    }
}

impl RouteEffects<NetLocation, Traffic> for SelectorEffects<'_, &Arc<dyn Resolver + '_>> {
    fn rule_count(&self) -> usize {
        self.selector.rules.len()
    }

    fn evaluate_rule(&self, index: usize, facts: MatchFacts<'_, Traffic>) -> RuleEvaluation {
        let rule = &self.selector.rules[index];
        let outcome = rule.predicate.evaluate_with_traffic(
            facts.hostname,
            facts.ip,
            facts.connection_target.port(),
            Some(facts.traffic),
        );
        if outcome == Outcome::Match {
            debug!(
                "Matched routing rule {index} for {}",
                facts.connection_target
            );
        }
        RuleEvaluation {
            outcome,
            no_resolve: rule.no_resolve,
        }
    }

    async fn resolve_target(&self, target: &NetLocation) -> std::io::Result<SocketAddr> {
        resolve_single_address(self.resolver, target).await
    }

    fn cached_rule(&self, endpoint: &NetLocation) -> Option<RuleKey> {
        self.selector.cache.as_ref()?.get(endpoint)
    }

    fn remember_rule(&self, endpoint: &NetLocation, key: RuleKey) {
        if let Some(cache) = &self.selector.cache {
            cache.insert(endpoint, key);
        }
    }

    fn action(&self, rule_index: usize) -> RuleAction<'_> {
        match &self.selector.rules[rule_index].action {
            ConnectAction::Allow {
                override_address, ..
            } => RuleAction::Forward {
                override_target: override_address.as_deref(),
            },
            ConnectAction::Block => RuleAction::Block,
        }
    }
}

// Helper function for testing - exposed for unit tests
#[cfg(test)]
pub fn matches_domain_for_test(base_domain: &str, hostname: &str) -> bool {
    matches_domain(base_domain, hostname)
}

#[cfg(test)]
mod tests;
