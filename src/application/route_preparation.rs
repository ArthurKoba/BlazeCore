//! Prepares ingress destinations and selects an action over caller-owned route effects.
use core::future::Future;
use core::net::{IpAddr, SocketAddr};

use blazecore_domain::endpoint::{Address, Endpoint, ResolvedEndpoint};
use blazecore_domain::route_preparation::{
    CachePolicy, DestinationError, DestinationOrigin, RequestedAddress, RouteEndpoint, RuleAction,
    RuleKey, intercept_local_dns, override_target,
};
use blazecore_domain::routing::RuleEvaluation;

use crate::routing::{RouteContext, match_rule};

pub trait TargetEffects {
    type Error;

    fn normalize<'a>(&self, hostname: &'a str) -> Result<impl AsRef<str> + Send + 'a, Self::Error>;
    fn check_outbound(&self, address: IpAddr) -> Result<(), Self::Error>;
    fn is_synthetic(&self, address: IpAddr) -> bool;
    fn destination_error(&self, error: DestinationError) -> Self::Error;
}

pub trait PrepareEffects: TargetEffects {
    fn intercepts_dns(&self) -> bool;
    fn restore_fake(&self, address: IpAddr) -> Result<Option<String>, Self::Error>;
}

#[derive(Debug)]
pub enum IngressTarget<L> {
    LocalDns { wire_destination: L },
    Forward(PreparedDestination<L>),
}

#[derive(Debug)]
pub struct PreparedDestination<L> {
    original: Option<L>,
    target: ResolvedEndpoint<L>,
    origin: DestinationOrigin,
}

impl<L> PreparedDestination<L> {
    pub fn wire_destination(&self) -> &L {
        self.original
            .as_ref()
            .unwrap_or_else(|| self.target.endpoint())
    }

    pub fn connection_target(&self) -> &ResolvedEndpoint<L> {
        &self.target
    }

    pub fn origin(&self) -> DestinationOrigin {
        self.origin
    }

    pub fn should_sniff(&self, enabled: bool, has_hostname_rules: bool) -> bool {
        self.origin.should_sniff(enabled, has_hostname_rules)
    }
}

pub fn prepare<L: RouteEndpoint, E: PrepareEffects>(
    effects: &E,
    requested: ResolvedEndpoint<L>,
) -> Result<IngressTarget<L>, E::Error> {
    let endpoint = requested.endpoint().as_endpoint();
    let address = RequestedAddress::from_endpoint(endpoint);
    if let RequestedAddress::Hostname(name) = address {
        effects.normalize(name)?;
    }
    let port = endpoint.port();
    if intercept_local_dns(port, effects.intercepts_dns()) {
        return Ok(IngressTarget::LocalDns {
            wire_destination: requested.into_endpoint(),
        });
    }
    if let Some(ip) = address.ip()
        && let Some(name) = effects.restore_fake(ip)?
    {
        return Ok(replace_target(
            requested,
            Endpoint::new(Address::Hostname(name), port),
            DestinationOrigin::FakeDns,
        ));
    }
    let origin = address.origin();
    if let RequestedAddress::NumericHostname(ip) = address {
        validate_address(effects, ip)?;
        return Ok(replace_target(
            requested,
            Endpoint::from_ip_addr(ip, port),
            origin,
        ));
    }
    validate_real_target(effects, &requested)?;
    Ok(IngressTarget::Forward(PreparedDestination {
        original: None,
        target: requested,
        origin,
    }))
}

fn replace_target<L: RouteEndpoint>(
    requested: ResolvedEndpoint<L>,
    endpoint: Endpoint,
    origin: DestinationOrigin,
) -> IngressTarget<L> {
    IngressTarget::Forward(PreparedDestination {
        original: Some(requested.into_endpoint()),
        target: ResolvedEndpoint::new(endpoint.into()),
        origin,
    })
}

fn validate_real_target<L: RouteEndpoint, E: TargetEffects>(
    effects: &E,
    target: &ResolvedEndpoint<L>,
) -> Result<(), E::Error> {
    validate_target_endpoint(effects, target.endpoint().as_endpoint())?;
    if let Some(address) = target.resolved_addr() {
        validate_address(effects, address.ip())?;
    }
    Ok(())
}

pub fn validate_target_endpoint<E: TargetEffects>(
    effects: &E,
    target: &Endpoint,
) -> Result<(), E::Error> {
    if let Some(address) = target.socket_addr() {
        validate_address(effects, address.ip())?;
    }
    Ok(())
}

fn validate_address<E: TargetEffects>(effects: &E, ip: IpAddr) -> Result<(), E::Error> {
    effects.check_outbound(ip)?;
    if effects.is_synthetic(ip) {
        return Err(effects.destination_error(DestinationError::SyntheticOutbound));
    }
    Ok(())
}

pub struct MatchFacts<'a, T> {
    pub hostname: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub connection_target: &'a Endpoint,
    pub traffic: T,
}

pub trait RouteEffects<L, T>: TargetEffects + Sync {
    fn rule_count(&self) -> usize;
    fn evaluate_rule(&self, index: usize, facts: MatchFacts<'_, T>) -> RuleEvaluation;
    fn resolve_target<'a>(
        &'a self,
        target: &'a L,
    ) -> impl Future<Output = Result<SocketAddr, Self::Error>> + Send + 'a;
    fn cached_rule(&self, endpoint: &L) -> Option<RuleKey>;
    fn remember_rule(&self, endpoint: &L, rule: RuleKey);
    fn action(&self, rule_index: usize) -> RuleAction<'_>;
}

#[derive(Debug)]
pub enum RoutingDecision<L> {
    Block,
    Forward {
        rule_index: usize,
        target: ResolvedEndpoint<L>,
    },
}

#[derive(Debug)]
pub struct RoutedDestination<L> {
    pub wire_destination: L,
    pub decision: RoutingDecision<L>,
}

pub async fn route<L, T, E>(
    effects: &E,
    cache: CachePolicy,
    prepared: PreparedDestination<L>,
    hostname_hint: Option<&str>,
    traffic: T,
) -> Result<RoutedDestination<L>, E::Error>
where
    L: RouteEndpoint + Send + Sync,
    T: Copy + Send,
    E: RouteEffects<L, T>,
{
    let hint = hostname_hint.and_then(|name| effects.normalize(name).ok());
    if hint.is_some() && !prepared.origin.allows_hostname_hint() {
        return Err(effects.destination_error(DestinationError::SniffedHostnameRequiresIpOrigin));
    }
    let PreparedDestination {
        original,
        mut target,
        ..
    } = prepared;
    let key = select(
        effects,
        cache,
        &mut target,
        hint.as_ref().map(AsRef::as_ref),
        traffic,
    )
    .await?;
    apply_action(effects, key, original, target)
}

async fn select<L, T, E>(
    effects: &E,
    cache: CachePolicy,
    target: &mut ResolvedEndpoint<L>,
    hint: Option<&str>,
    traffic: T,
) -> Result<RuleKey, E::Error>
where
    L: RouteEndpoint + Sync,
    T: Copy + Send,
    E: RouteEffects<L, T>,
{
    let endpoint = target.endpoint();
    let cacheable = cache.use_for(endpoint.as_endpoint(), hint.is_some());
    if cacheable && let Some(key) = effects.cached_rule(endpoint) {
        return Ok(key);
    }
    let (key, pin) = select_uncached(effects, target, hint, traffic).await?;
    if cacheable {
        effects.remember_rule(endpoint, key);
    }
    if let Some(pin) = pin {
        target.set_resolved(pin);
    }
    Ok(key)
}

async fn select_uncached<L, T, E>(
    effects: &E,
    target: &ResolvedEndpoint<L>,
    hint: Option<&str>,
    traffic: T,
) -> Result<(RuleKey, Option<SocketAddr>), E::Error>
where
    L: RouteEndpoint + Sync,
    T: Copy + Send,
    E: RouteEffects<L, T>,
{
    let endpoint = target.endpoint();
    let normalized = if hint.is_none() {
        endpoint
            .as_endpoint()
            .address()
            .hostname()
            .map(|name| effects.normalize(name))
            .transpose()?
    } else {
        None
    };
    let hostname = hint.or_else(|| normalized.as_ref().map(AsRef::as_ref));
    let pinned = target.resolved_addr();
    let ip = pinned
        .or_else(|| endpoint.as_endpoint().socket_addr())
        .map(|address| address.ip().to_canonical());
    let mut attempt = RuleAttempt {
        effects,
        endpoint,
        hostname,
        pinned,
        ip,
        traffic,
    };
    let key = match_rule(&mut attempt).await?.into();
    Ok((key, attempt.pinned))
}

struct RuleAttempt<'a, L, E, T> {
    effects: &'a E,
    endpoint: &'a L,
    hostname: Option<&'a str>,
    pinned: Option<SocketAddr>,
    ip: Option<IpAddr>,
    traffic: T,
}

impl<L, E, T> RouteContext for RuleAttempt<'_, L, E, T>
where
    L: RouteEndpoint + Sync,
    E: RouteEffects<L, T>,
    T: Copy + Send,
{
    type Error = E::Error;

    fn rule_count(&self) -> usize {
        self.effects.rule_count()
    }

    fn evaluate_rule(&mut self, index: usize) -> RuleEvaluation {
        let endpoint = self.endpoint.as_endpoint();
        self.effects.evaluate_rule(
            index,
            MatchFacts {
                hostname: self.hostname,
                ip: self.ip,
                connection_target: endpoint,
                traffic: self.traffic,
            },
        )
    }

    async fn resolve_target(&mut self) -> Result<(), Self::Error> {
        if self.pinned.is_none() {
            let resolved = self.effects.resolve_target(self.endpoint).await?;
            self.ip = Some(resolved.ip().to_canonical());
            self.pinned = Some(resolved);
        }
        Ok(())
    }
}

fn apply_action<L: RouteEndpoint, T, E: RouteEffects<L, T>>(
    effects: &E,
    key: RuleKey,
    original: Option<L>,
    target: ResolvedEndpoint<L>,
) -> Result<RoutedDestination<L>, E::Error> {
    if let RuleKey::Match(rule_index) = key
        && let RuleAction::Forward {
            override_target: replacement,
        } = effects.action(rule_index)
    {
        let (wire_destination, target) = match replacement {
            Some(replacement) => {
                let replacement = override_target(target.endpoint(), replacement);
                (
                    original.unwrap_or_else(|| target.into_endpoint()),
                    replacement,
                )
            }
            None => (
                original.unwrap_or_else(|| target.endpoint().clone()),
                target,
            ),
        };
        validate_real_target(effects, &target)?;
        return Ok(RoutedDestination {
            wire_destination,
            decision: RoutingDecision::Forward { rule_index, target },
        });
    }
    Ok(RoutedDestination {
        wire_destination: original.unwrap_or_else(|| target.into_endpoint()),
        decision: RoutingDecision::Block,
    })
}

#[cfg(test)]
mod tests;
