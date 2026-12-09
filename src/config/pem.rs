//! PEM file handling - loading certificates and converting file paths to inline data.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;

use log::debug;

use super::types::{
    ClientChainHop, ClientConfig, ClientConfigGroup, ClientProxyConfig, Config, NamedPem,
    PemSource, RuleActionConfig, ServerConfig, ServerProxyConfig, ShadowTlsServerConfig,
    ShadowTlsServerHandshakeConfig, TlsServerConfig,
};
use crate::config::ConfigSelection;

/// Converts all PEM file references to inline data.
///
/// This function:
/// - Loads all named PEMs that point to files into data-backed PEMs
/// - Converts inline file paths in cert/key fields to new named PEM items
///
/// Returns the converted configs and the count of PEM files loaded.
/// Requires a Tokio runtime.
pub async fn convert_cert_paths(configs: Vec<Config>) -> std::io::Result<(Vec<Config>, usize)> {
    // Both live certificate configuration and named PEM expansion read disk files.
    tokio::task::spawn_blocking(move || load_pem_files(configs))
        .await
        .map_err(io::Error::other)?
}

pub(super) fn convert_cert_paths_blocking(configs: Vec<Config>) -> io::Result<Vec<Config>> {
    load_pem_files(configs).map(|(configs, _)| configs)
}

fn load_pem_files(configs: Vec<Config>) -> io::Result<(Vec<Config>, usize)> {
    let configs = plan_cert_paths(configs)?;
    read_named_pems(configs, super::input::MAX_NAMED_PEM_BYTES)
}

fn read_named_pems(mut configs: Vec<Config>, limit: usize) -> io::Result<(Vec<Config>, usize)> {
    let mut remaining = limit;
    for pem in named_pems_mut(&mut configs) {
        if let PemSource::Data(data) = &pem.source {
            remaining = remaining
                .checked_sub(data.len())
                .ok_or_else(named_pem_limit_error)?;
        }
    }
    let mut loaded = 0;
    for pem in named_pems_mut(&mut configs) {
        if let PemSource::Path(path) = &pem.source {
            debug!("Reading PEM file: {path}");
            let data = super::input::read_named_pem_file(Path::new(path), remaining)
                .map_err(|error| pem_read_error(path, error))?;
            remaining -= data.len();
            pem.source = PemSource::Data(data);
            loaded += 1;
        }
    }
    Ok((configs, loaded))
}

fn named_pem_limit_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        super::input::NAMED_PEM_LIMIT_MESSAGE,
    )
}

fn named_pems_mut(configs: &mut [Config]) -> impl Iterator<Item = &mut NamedPem> {
    configs.iter_mut().filter_map(|config| match config {
        Config::NamedPem(pem) => Some(pem),
        _ => None,
    })
}

fn plan_cert_paths(mut all_configs: Vec<Config>) -> io::Result<Vec<Config>> {
    crate::rule_set::validate_remote_paths(&mut all_configs, &[])?;
    crate::certificates::configure(&mut all_configs)?;
    let mut path_pem_names: HashMap<String, String> = HashMap::new();
    let mut pem_configs = vec![];
    let mut server_configs = vec![];
    let mut client_group_configs = vec![];
    let mut other_configs = vec![];

    for config in all_configs {
        match config {
            Config::NamedPem(pem) => {
                if let PemSource::Path(path) = &pem.source {
                    path_pem_names.insert(path.clone(), pem.pem.clone());
                }
                pem_configs.push(pem);
            }
            Config::Server(server_config) => {
                server_configs.push(Config::Server(server_config));
            }
            Config::ClientConfigGroup(client_group_config) => {
                client_group_configs.push(client_group_config);
            }
            _ => other_configs.push(config),
        }
    }

    let known_pem_names: HashSet<_> = pem_configs.iter().map(|pem| pem.pem.as_str()).collect();
    let mut unknown_pem_paths = HashMap::new();
    let mut generated_names = HashSet::new();

    let mut collect = |pem: &mut String, _| {
        process_pem_path(
            pem,
            &path_pem_names,
            &known_pem_names,
            &mut unknown_pem_paths,
            &mut generated_names,
        );
    };

    // Resolve references and collect file paths before loading PEM data.
    for config in server_configs.iter_mut() {
        visit_config_pems(config, &mut collect)?;
    }

    for config in client_group_configs.iter_mut() {
        gather_pem_file_paths_from_client_config_group(config, &mut collect);
    }

    for config in &mut other_configs {
        visit_config_pems(config, &mut collect)?;
    }

    let mut updated_configs: Vec<_> = pem_configs.into_iter().map(Config::NamedPem).collect();
    updated_configs.extend(unknown_pem_paths.into_iter().map(|(path, pem)| {
        Config::NamedPem(NamedPem {
            pem,
            source: PemSource::Path(path),
        })
    }));

    updated_configs.append(&mut other_configs);

    for client_group_config in client_group_configs.into_iter() {
        updated_configs.push(Config::ClientConfigGroup(client_group_config));
    }

    updated_configs.append(&mut server_configs);

    Ok(updated_configs)
}

#[derive(Clone, Copy)]
enum PemUsage {
    ServerIdentity,
    Reload,
}

type PemVisitor<'a> = dyn FnMut(&mut String, PemUsage) + 'a;

/// Discover reload-only PEM dependencies before expansion erases file identity.
pub(crate) fn pem_reload_dependencies(
    configs: &mut [Config],
) -> std::io::Result<Vec<std::path::PathBuf>> {
    pem_dependencies(configs, false)
}

pub(crate) fn pem_candidate_dependencies(
    configs: &mut [Config],
) -> std::io::Result<Vec<std::path::PathBuf>> {
    pem_dependencies(configs, true)
}

fn pem_dependencies(
    configs: &mut [Config],
    include_server_identities: bool,
) -> std::io::Result<Vec<std::path::PathBuf>> {
    let named: HashMap<_, _> = configs
        .iter()
        .filter_map(|config| {
            let Config::NamedPem(pem) = config else {
                return None;
            };
            let path = match &pem.source {
                PemSource::Path(path) => Some(std::path::PathBuf::from(path)),
                PemSource::Data(_) => None,
            };
            Some((pem.pem.clone(), path))
        })
        .collect();
    let mut paths = std::collections::BTreeSet::new();
    if include_server_identities {
        paths.extend(named.values().flatten().cloned());
    }
    for config in configs {
        if let Config::CertificateSource(source) = config {
            source.validate_file_paths()?;
            match &source.source {
                crate::certificates::SourceConfig::Files { cert, key }
                    if include_server_identities =>
                {
                    paths.extend([cert.clone(), key.clone()]);
                }
                crate::certificates::SourceConfig::Acme(acme) => {
                    paths.extend(acme.ca_cert.iter().cloned());
                }
                _ => {}
            }
        }
        visit_config_pems(config, &mut |pem, usage| {
            if matches!(usage, PemUsage::ServerIdentity) && !include_server_identities {
                return;
            }
            match named.get(pem) {
                Some(Some(path)) => {
                    paths.insert(path.clone());
                }
                Some(None) => {}
                None if is_pem_file_path(pem) => {
                    paths.insert(std::path::PathBuf::from(pem.as_str()));
                }
                None => {}
            }
        })?;
    }
    Ok(paths.into_iter().collect())
}

fn visit_config_pems(config: &mut Config, visitor: &mut PemVisitor<'_>) -> std::io::Result<()> {
    crate::rule_set::visit_sources(std::slice::from_mut(config), &mut |source| {
        if let Some(download) = &mut source.download {
            for hop in download.client_chain.hops.iter_mut() {
                gather_pem_file_paths_from_chain_hop(hop, visitor);
            }
        }
        Ok(())
    })?;
    match config {
        Config::GlobalSettings(settings) => {
            if let Some(dns) = &mut settings.default_dns {
                gather_dns_pem_paths(&mut dns.servers, visitor);
            }
        }
        Config::Server(server) => gather_pem_file_paths_from_server_config(server, visitor)?,
        Config::ClientConfigGroup(group) => {
            gather_pem_file_paths_from_client_config_group(group, visitor)
        }
        Config::TunServer(tun) => {
            for rule in tun.rules.iter_mut().chain(tun.packet_rules.iter_mut()) {
                gather_pem_file_paths_from_rule(rule, visitor);
            }
            if let Some(dns) = &mut tun.dns {
                gather_dns_pem_paths(&mut dns.servers, visitor);
            }
        }
        Config::DnsConfigGroup(group) => {
            gather_dns_pem_paths(&mut group.dns_servers, visitor);
        }
        Config::RuleConfigGroup(group) => {
            for rule in group.rules.iter_mut() {
                if let RuleActionConfig::Allow { client_chains, .. } = &mut rule.action {
                    for chain in client_chains.iter_mut() {
                        for hop in chain.hops.iter_mut() {
                            gather_pem_file_paths_from_chain_hop(hop, visitor);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn gather_pem_file_paths_from_server_config(
    server_config: &mut ServerConfig,
    visitor: &mut PemVisitor<'_>,
) -> std::io::Result<()> {
    // Check QUIC settings
    if let Some(ref mut quic_settings) = server_config.quic_settings {
        visitor(&mut quic_settings.cert, PemUsage::ServerIdentity);
        visitor(&mut quic_settings.key, PemUsage::ServerIdentity);
        for cert in quic_settings.client_ca_certs.iter_mut() {
            visitor(cert, PemUsage::Reload);
        }
    }

    // Recursively check the protocol
    gather_pem_file_paths_from_server_proxy(&mut server_config.protocol, visitor)?;

    // Check rules
    for rule in server_config.rules.iter_mut() {
        gather_pem_file_paths_from_rule(rule, visitor);
    }
    if let Some(dns) = &mut server_config.dns {
        gather_dns_pem_paths(&mut dns.servers, visitor);
    }
    Ok(())
}

fn gather_dns_pem_paths(
    specs: &mut crate::option_util::NoneOrSome<super::DnsServerSpec>,
    visitor: &mut PemVisitor<'_>,
) {
    for spec in specs.iter_mut() {
        if let super::DnsServerSpec::WithOptions { client_chain, .. } = spec {
            for chain in client_chain.iter_mut() {
                for hop in chain.hops.iter_mut() {
                    gather_pem_file_paths_from_chain_hop(hop, visitor);
                }
            }
        }
    }
}

fn gather_pem_file_paths_from_client_config_group(
    client_group_config: &mut ClientConfigGroup,
    visitor: &mut PemVisitor<'_>,
) {
    for selection in client_group_config.client_chains.iter_mut() {
        match selection {
            super::ClientGroupMember::Client(ConfigSelection::Config(client)) => {
                gather_pem_file_paths_from_client_config(client, visitor)
            }
            super::ClientGroupMember::Chain { chain, .. } => {
                for hop in chain.hops.iter_mut() {
                    gather_pem_file_paths_from_chain_hop(hop, visitor);
                }
            }
            _ => {}
        }
        // GroupName selections are resolved later, skip here
    }
}

/// Validates that Vision is only enabled when the inner protocol is VLESS.
///
/// Vision (XTLS-RPRX-Vision) is a TLS-in-TLS optimization protocol that requires
/// VLESS as the inner protocol to function correctly.
fn validate_vision_protocol(
    vision_enabled: bool,
    protocol: &ServerProxyConfig,
    config_type: &str,
) -> std::io::Result<()> {
    if !vision_enabled {
        return Ok(());
    }

    match protocol {
        ServerProxyConfig::Vless { .. } => Ok(()),
        other_protocol => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} config has vision=true but inner protocol is {} (not VLESS). \
                 Vision (XTLS-RPRX-Vision) requires VLESS as the inner protocol. \
                 Either set vision=false or change the inner protocol to VLESS.",
                config_type, other_protocol
            ),
        )),
    }
}

fn gather_pem_file_paths_from_server_proxy(
    server_proxy: &mut ServerProxyConfig,
    visitor: &mut PemVisitor<'_>,
) -> std::io::Result<()> {
    match server_proxy {
        ServerProxyConfig::Wireguard(config) => {
            if let Some(chain) = &mut config.peer_client_chain {
                for hop in chain.hops.iter_mut() {
                    gather_pem_file_paths_from_chain_hop(hop, visitor);
                }
            }
        }
        ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => {
            for (sni, tls_config) in tls_targets.iter_mut() {
                gather_pem_file_paths_from_tls_target(
                    tls_config,
                    &format!("TLS target '{}'", sni),
                    visitor,
                )?;
            }
            if let Some(tls_config) = default_tls_target {
                gather_pem_file_paths_from_tls_target(tls_config, "default TLS target", visitor)?;
            }

            // Process ShadowTLS targets
            for shadowtls_config in shadowtls_targets.values_mut() {
                gather_pem_file_paths_from_shadowtls_target(shadowtls_config, visitor)?;
            }

            // Process Reality targets
            for (sni, reality_config) in reality_targets.iter_mut() {
                for hop in reality_config.dest_client_chain.iter_mut() {
                    gather_pem_file_paths_from_chain_hop(hop, visitor);
                }
                // Validate Vision configuration
                validate_vision_protocol(
                    reality_config.vision,
                    &reality_config.protocol,
                    &format!("Reality target '{}'", sni),
                )?;

                // Recurse into inner protocol
                gather_pem_file_paths_from_server_proxy(&mut reality_config.protocol, visitor)?;
                // Check override rules
                for rule in reality_config.override_rules.iter_mut() {
                    gather_pem_file_paths_from_rule(rule, visitor);
                }
            }
        }
        ServerProxyConfig::Websocket { targets } => {
            for websocket_config in targets.iter_mut() {
                // Recurse into inner protocol
                gather_pem_file_paths_from_server_proxy(&mut websocket_config.protocol, visitor)?;
                // Check override rules
                for rule in websocket_config.override_rules.iter_mut() {
                    gather_pem_file_paths_from_rule(rule, visitor);
                }
            }
        }
        ServerProxyConfig::SudokuMask(config) => {
            gather_pem_file_paths_from_server_proxy(&mut config.protocol, visitor)?;
        }
        ServerProxyConfig::Xhttp(config) => {
            gather_pem_file_paths_from_server_proxy(&mut config.protocol, visitor)?;
        }
        _ => {}
    }
    Ok(())
}

fn gather_pem_file_paths_from_shadowtls_target(
    shadowtls_config: &mut ShadowTlsServerConfig,
    visitor: &mut PemVisitor<'_>,
) -> std::io::Result<()> {
    if let ShadowTlsServerHandshakeConfig::Local(ref mut handshake) = shadowtls_config.handshake {
        visitor(&mut handshake.cert, PemUsage::Reload);
        visitor(&mut handshake.key, PemUsage::Reload);
        for cert in handshake.client_ca_certs.iter_mut() {
            visitor(cert, PemUsage::Reload);
        }
    } else if let ShadowTlsServerHandshakeConfig::Remote(handshake) =
        &mut shadowtls_config.handshake
    {
        for hop in handshake.client_chain.iter_mut() {
            gather_pem_file_paths_from_chain_hop(hop, visitor);
        }
    }
    // Recurse into inner protocol
    gather_pem_file_paths_from_server_proxy(&mut shadowtls_config.protocol, visitor)?;
    // Check override rules
    for rule in shadowtls_config.override_rules.iter_mut() {
        gather_pem_file_paths_from_rule(rule, visitor);
    }
    Ok(())
}

fn gather_pem_file_paths_from_tls_target(
    target: &mut TlsServerConfig,
    label: &str,
    visitor: &mut PemVisitor<'_>,
) -> std::io::Result<()> {
    visitor(&mut target.cert, PemUsage::ServerIdentity);
    visitor(&mut target.key, PemUsage::ServerIdentity);
    for cert in target.client_ca_certs.iter_mut() {
        visitor(cert, PemUsage::Reload);
    }
    validate_vision_protocol(target.vision, &target.protocol, label)?;
    gather_pem_file_paths_from_server_proxy(&mut target.protocol, visitor)?;
    for rule in target.override_rules.iter_mut() {
        gather_pem_file_paths_from_rule(rule, visitor);
    }
    Ok(())
}

fn gather_pem_file_paths_from_rule(
    rule_selection: &mut ConfigSelection<super::types::RuleConfig>,
    visitor: &mut PemVisitor<'_>,
) {
    if let ConfigSelection::Config(rule) = rule_selection
        && let RuleActionConfig::Allow {
            ref mut client_chains,
            ..
        } = rule.action
    {
        for chain in client_chains.iter_mut() {
            for hop in chain.hops.iter_mut() {
                gather_pem_file_paths_from_chain_hop(hop, visitor);
            }
        }
    }
}

fn gather_pem_file_paths_from_chain_hop(hop: &mut ClientChainHop, visitor: &mut PemVisitor<'_>) {
    match hop {
        ClientChainHop::Single(selection) => {
            if let ConfigSelection::Config(client_config) = selection {
                gather_pem_file_paths_from_client_config(client_config, visitor);
            }
            // GroupName selections are resolved later, skip here
        }
        ClientChainHop::Pool(selections) => {
            for selection in selections.iter_mut() {
                if let ConfigSelection::Config(client_config) = selection {
                    gather_pem_file_paths_from_client_config(client_config, visitor);
                }
                // GroupName selections are resolved later, skip here
            }
        }
    }
}

fn gather_pem_file_paths_from_client_config(
    client_config: &mut ClientConfig,
    visitor: &mut PemVisitor<'_>,
) {
    // Check QUIC settings
    if let Some(ref mut quic_config) = client_config.quic_settings {
        visit_optional_pem(&mut quic_config.cert, visitor);
        visit_optional_pem(&mut quic_config.key, visitor);
    }

    // Recurse into client proxy config
    gather_pem_file_paths_from_client_proxy(&mut client_config.protocol, visitor);
}

fn gather_pem_file_paths_from_client_proxy(
    client_proxy: &mut ClientProxyConfig,
    visitor: &mut PemVisitor<'_>,
) {
    match client_proxy {
        ClientProxyConfig::Wireguard(config) => {
            if let Some(chain) = &mut config.peer_client_chain {
                for hop in chain.hops.iter_mut() {
                    gather_pem_file_paths_from_chain_hop(hop, visitor);
                }
            }
        }
        ClientProxyConfig::Tls(tls_config) => {
            visit_optional_pem(&mut tls_config.cert, visitor);
            visit_optional_pem(&mut tls_config.key, visitor);
            // Recurse into inner protocol
            gather_pem_file_paths_from_client_proxy(&mut tls_config.protocol, visitor);
        }
        ClientProxyConfig::Reality { protocol, .. } => {
            // Reality doesn't have cert/key PEM files, but recurse into inner protocol
            gather_pem_file_paths_from_client_proxy(protocol, visitor);
        }
        ClientProxyConfig::ShadowTls { protocol, .. } => {
            gather_pem_file_paths_from_client_proxy(protocol, visitor);
        }
        ClientProxyConfig::Websocket(ws_config) => {
            gather_pem_file_paths_from_client_proxy(&mut ws_config.protocol, visitor);
        }
        ClientProxyConfig::SudokuMask(config) => {
            gather_pem_file_paths_from_client_proxy(&mut config.protocol, visitor);
        }
        ClientProxyConfig::Xhttp(config) => {
            if let Some(download) = &mut config.download_settings {
                if let Some(quic) = &mut download.quic_settings {
                    visit_optional_pem(&mut quic.cert, visitor);
                    visit_optional_pem(&mut quic.key, visitor);
                }
                if let Some(security) = &mut download.security {
                    gather_pem_file_paths_from_client_proxy(security, visitor);
                }
            }
            gather_pem_file_paths_from_client_proxy(&mut config.protocol, visitor);
        }
        _ => {}
    }
}

pub(crate) fn is_pem_file_path(s: &str) -> bool {
    !s.trim_start().starts_with("-----BEGIN")
        && (s.contains('/')
            || s.contains('\\')
            || s.ends_with(".pem")
            || s.ends_with(".crt")
            || s.ends_with(".key"))
}

fn pem_read_error(path: &str, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("Failed to read PEM file '{path}': {error}"),
    )
}

fn process_pem_path(
    pem: &mut String,
    known_pem_paths: &HashMap<String, String>,
    known_pem_names: &HashSet<&str>,
    unknown_pem_paths: &mut HashMap<String, String>,
    generated_names: &mut HashSet<String>,
) {
    if known_pem_names.contains(pem.as_str()) || !is_pem_file_path(pem) {
        return;
    }
    if let Some(name) = known_pem_paths.get(pem) {
        pem.clone_from(name);
        return;
    }
    let name = unknown_pem_paths
        .entry(pem.clone())
        .or_insert_with_key(|path| allocate_pem_name(path, known_pem_names, generated_names));
    pem.clone_from(name);
}

fn allocate_pem_name(
    path: &str,
    known_pem_names: &HashSet<&str>,
    generated_names: &mut HashSet<String>,
) -> String {
    let base = format!("inlined-{path}");
    let mut name = base.clone();
    let mut suffix = 1;
    while known_pem_names.contains(name.as_str()) || !generated_names.insert(name.clone()) {
        name = format!("{base}-{suffix}");
        suffix += 1;
    }
    name
}

fn visit_optional_pem(pem: &mut Option<String>, visitor: &mut PemVisitor<'_>) {
    if let Some(pem) = pem {
        visitor(pem, PemUsage::Reload);
    }
}

pub(super) fn embed_pem_from_map(pem: &mut String, named_pems: &NamedPems) -> io::Result<()> {
    if let Some(pem_data) = named_pems.get(pem) {
        named_pems.charge_expansion(pem_data.len())?;
        pem.clone_from(pem_data);
    } else if is_pem_file_path(pem) {
        return Err(unprepared_pem_path(pem));
    }
    Ok(())
}

pub(super) fn embed_optional_pem_from_map(
    pem: &mut Option<String>,
    named_pems: &NamedPems,
) -> io::Result<()> {
    if let Some(pem) = pem {
        embed_pem_from_map(pem, named_pems)?;
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct PemExpansionBudget(Cell<usize>);

impl Default for PemExpansionBudget {
    fn default() -> Self {
        Self(Cell::new(64 * 1024 * 1024))
    }
}

impl PemExpansionBudget {
    pub(crate) fn charge(&self, bytes: usize) -> io::Result<()> {
        let remaining = self.remaining().checked_sub(bytes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expanded named PEM data exceeds 64 MiB",
            )
        })?;
        self.0.set(remaining);
        Ok(())
    }

    fn remaining(&self) -> usize {
        self.0.get()
    }
}

#[derive(Default)]
pub(super) struct NamedPems {
    data: HashMap<String, String>,
    expansion: PemExpansionBudget,
}

impl NamedPems {
    #[cfg(test)]
    pub(super) fn with_expansion_limit(bytes: usize) -> Self {
        Self {
            expansion: PemExpansionBudget(Cell::new(bytes)),
            ..Self::default()
        }
    }

    pub(super) fn insert(&mut self, name: String, data: String) -> Option<String> {
        self.data.insert(name, data)
    }

    pub(super) fn get(&self, name: &str) -> Option<&String> {
        self.data.get(name)
    }

    pub(super) fn charge_expansion(&self, bytes: usize) -> io::Result<()> {
        self.expansion.charge(bytes)
    }

    pub(super) fn expansion_remaining(&self) -> usize {
        self.expansion.remaining()
    }
}

pub(super) fn unprepared_pem_path(path: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("PEM file path '{path}' was not prepared"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

    #[test]
    fn named_pem_read_budget_counts_inline_and_duplicate_path_declarations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.pem");
        std::fs::write(&path, "four").unwrap();
        let configs: Vec<Config> = serde_json::from_value(json!([
            {"pem": "first", "path": path},
            {"pem": "second", "path": path},
            {"pem": "inline", "data": "two"}
        ]))
        .unwrap();
        // The inline entry's actual contents are three bytes.
        assert_eq!(read_named_pems(configs.clone(), 11).unwrap().1, 2);
        let error = read_named_pems(configs, 10).unwrap_err();
        assert!(
            error.to_string().contains("combined named PEM data"),
            "{error}"
        );
        assert!(error.to_string().contains("shared.pem"), "{error}");
    }

    #[test]
    fn named_pem_expansion_budget_rejects_before_replacing_a_reference() {
        let mut pems = NamedPems::with_expansion_limit(5);
        pems.insert("shared".into(), "data".into());
        let mut first = "shared".into();
        embed_pem_from_map(&mut first, &pems).unwrap();
        let mut second = "shared".into();
        assert!(
            embed_pem_from_map(&mut second, &pems)
                .unwrap_err()
                .to_string()
                .contains("expanded named PEM")
        );
        assert_eq!(first, "data");
        assert_eq!(second, "shared");
        assert_eq!(pems.expansion_remaining(), 1);
    }

    #[test]
    fn pem_path_classification_preserves_legacy_rules() {
        for (value, is_path) in [
            ("chain", false),
            ("", false),
            ("server.pem", true),
            ("server.crt", true),
            ("server.key", true),
            ("server.PEM", false),
            ("certs/server", true),
            (r"certs\server", true),
            ("  -----BEGIN CERTIFICATE-----\nabc/def", false),
        ] {
            assert_eq!(is_pem_file_path(value), is_path, "{value:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn remote_download_pem_paths_in_server_rules_and_overrides_are_embedded() {
        use std::os::unix::fs::PermissionsExt;
        let dir = blazecore_test_support::isolated::private_temp_dir().unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = certificate.cert.pem();
        let key = certificate.signing_key.serialize_pem();
        let cert_path = dir.path().join("client.crt");
        let key_path = dir.path().join("client.key");
        let cache_dir = dir.path().join("cache");
        std::fs::create_dir(&cache_dir).unwrap();
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cache = cache_dir.join("rules.json");
        std::fs::write(&cert_path, &cert).unwrap();
        std::fs::write(&key_path, &key).unwrap();
        std::fs::write(
            &cache,
            r#"{"version":1,"rules":[{"domain":["example.com"]}]}"#,
        )
        .unwrap();
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o600)).unwrap();
        let rule = json!({
            "url": "https://remote.invalid/rules.json", "path": cache,
            "download": {"bootstrap_url": "system", "client_chain": {
                "address": "127.0.0.1:443", "protocol": {"type": "tls",
                    "cert": cert_path, "key": key_path, "protocol": {"type": "socks"}}
            }}, "action": "block"
        });
        for override_rule in [false, true] {
            let server = if override_rule {
                json!({"address": "127.0.0.1:0", "protocol": {"type": "websocket", "targets": [
                    {"protocol": {"type": "socks"}, "override_rules": [rule.clone()]}
                ]}})
            } else {
                json!({"address": "127.0.0.1:0", "protocol": {"type": "socks"}, "rules": [rule.clone()]})
            };
            let configs = serde_json::from_value(
                json!([{"global_settings": {"rule_cache_dir": cache_dir}}, server]),
            )
            .unwrap();
            let (configs, loaded) = convert_cert_paths(configs).await.unwrap();
            assert_eq!(loaded, 2);
            let validated = crate::config::compile_configs(configs).await.unwrap();
            let download = validated.remote_rules[0].download.as_ref().unwrap();
            let crate::config::ResolvedClientHop::Single(client) =
                download.client_chain.hops.iter().next().unwrap()
            else {
                panic!("expected inline client")
            };
            let crate::config::ResolvedClientProxyConfig::Tls(tls) = &client.protocol else {
                panic!("expected TLS")
            };
            assert_eq!(tls.cert.as_deref(), Some(cert.as_str()));
            assert_eq!(tls.key.as_deref(), Some(key.as_str()));
        }
    }

    #[tokio::test]
    async fn named_pem_files_accept_exact_limit_and_reject_larger_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bounded.pem");
        let configs: Vec<Config> =
            serde_json::from_value(json!([{"pem": "bounded", "path": path}])).unwrap();
        let mut bytes = vec![b'X'; super::super::input::MAX_PEM_BYTES as usize];
        std::fs::write(&path, &bytes).unwrap();
        let (loaded, count) = convert_cert_paths(configs.clone()).await.unwrap();
        assert_eq!(count, 1);
        assert!(matches!(&loaded[0], Config::NamedPem(pem)
            if matches!(&pem.source, PemSource::Data(data) if data.as_bytes() == bytes)));
        bytes.push(b'X');
        std::fs::write(&path, bytes).unwrap();
        let async_error = convert_cert_paths(configs.clone()).await.unwrap_err();
        let blocking_error = super::convert_cert_paths_blocking(configs).unwrap_err();
        for error in [async_error, blocking_error] {
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("PEM file exceeds 1 MiB"));
            assert!(error.to_string().contains("bounded.pem"));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn named_pem_follows_symlinks_and_rejects_fifo_targets_without_waiting() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{OpenOptionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("current.pem");
        let target = dir.path().join("first.pem");
        std::fs::write(&target, "fixture").unwrap();
        symlink(&target, &path).unwrap();
        let configs: Vec<Config> =
            serde_json::from_value(json!([{"pem": "current", "path": path}])).unwrap();
        assert_eq!(convert_cert_paths(configs.clone()).await.unwrap().1, 1);

        let pipe = dir.path().join("pipe.pem");
        let name = std::ffi::CString::new(pipe.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let replacement = dir.path().join("replacement.pem");
        symlink(&pipe, &replacement).unwrap();
        std::fs::rename(replacement, path).unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            convert_cert_paths(configs),
        )
        .await;
        if result.is_err() {
            // Release a reader left behind if blocking FIFO I/O regresses.
            drop(
                std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&pipe),
            );
        }
        let error = result
            .expect("reject a FIFO without waiting for a writer")
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("PEM source must be a regular file")
        );
    }

    #[tokio::test]
    async fn duplicate_path_aliases_preserve_declarations_and_last_name_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.pem");
        std::fs::write(&path, "fixture PEM data").unwrap();
        let configs = serde_yaml::from_value(
            serde_yaml::to_value(json!([
                {"pem": "first", "path": path},
                {"pem": "second", "path": path},
                {"client_group": "outbound", "client_chains": {
                    "address": "127.0.0.1:443", "protocol": {
                        "type": "tls", "cert": path, "key": path, "protocol": {"type": "socks"}
                    }
                }}
            ]))
            .unwrap(),
        )
        .unwrap();
        let (configs, loaded) = convert_cert_paths(configs).await.unwrap();
        assert_eq!(loaded, 2);
        assert_eq!(configs.len(), 3);
        for (config, name) in configs[..2].iter().zip(["first", "second"]) {
            let Config::NamedPem(pem) = config else {
                panic!()
            };
            assert_eq!(pem.pem, name);
            assert!(matches!(&pem.source, PemSource::Data(data) if data == "fixture PEM data"));
        }
        let Config::ClientConfigGroup(group) = &configs[2] else {
            panic!()
        };
        let crate::config::ClientGroupMember::Client(ConfigSelection::Config(client)) =
            group.client_chains.iter().next().unwrap()
        else {
            panic!()
        };
        let ClientProxyConfig::Tls(tls) = &client.protocol else {
            panic!()
        };
        assert_eq!(tls.cert.as_deref(), Some("second"));
        assert_eq!(tls.key.as_deref(), Some("second"));
    }

    #[test]
    fn tls_pem_traversal_preserves_roles_order_and_vision_labels() {
        let target = |prefix: &str| {
            json!({
                "cert": format!("{prefix}.crt"), "key": format!("{prefix}.key"),
                "client_ca_certs": format!("{prefix}-ca.crt"), "vision": false,
                "protocol": {"type": "socks"}
            })
        };
        let expected = [
            ("named.crt", true),
            ("named.key", true),
            ("named-ca.crt", false),
            ("default.crt", true),
            ("default.key", true),
            ("default-ca.crt", false),
        ];
        for (vision_pointer, visit_count, error_label) in [
            (None, 6, None),
            (
                Some("/protocol/tls_targets/proxy.test/vision"),
                3,
                Some("TLS target 'proxy.test'"),
            ),
            (
                Some("/protocol/default_tls_target/vision"),
                6,
                Some("default TLS target"),
            ),
        ] {
            let mut value = json!({"address": "127.0.0.1:8443", "protocol": {
                "type": "tls", "tls_targets": {"proxy.test": target("named")},
                "default_tls_target": target("default")
            }});
            if let Some(pointer) = vision_pointer {
                *value.pointer_mut(pointer).unwrap() = true.into();
            }
            let mut config: Config =
                serde_yaml::from_value(serde_yaml::to_value(value).unwrap()).unwrap();
            let mut visited = Vec::new();
            let result = visit_config_pems(&mut config, &mut |pem, usage| {
                visited.push((pem.clone(), matches!(usage, PemUsage::ServerIdentity)));
            });
            assert_eq!(
                visited,
                expected[..visit_count]
                    .iter()
                    .copied()
                    .map(|(pem, identity)| (pem.to_owned(), identity))
                    .collect::<Vec<_>>()
            );
            match error_label {
                None => result.unwrap(),
                Some(label) => {
                    assert_eq!(
                        result.unwrap_err().to_string(),
                        format!(
                            "{label} config has vision=true but inner protocol is SOCKS (not VLESS). \
                             Vision (XTLS-RPRX-Vision) requires VLESS as the inner protocol. \
                             Either set vision=false or change the inner protocol to VLESS."
                        )
                    );
                }
            }
        }
    }

    #[test]
    fn reload_dependencies_cover_pem_roles_without_live_server_identities() {
        let client = |name: &str| {
            json!({
                "address": "127.0.0.1:443",
                "protocol": {"type": "tls", "cert": format!("{name}.crt"),
                    "key": format!("{name}.key"), "protocol": {"type": "socks"}}
            })
        };
        let value = json!([
            {"pem": "named-ca", "path": "ca.crt"},
            {"pem": "inline.pem", "data": "-----BEGIN CERTIFICATE-----\ninline"},
            {"address": "127.0.0.1:8443", "transport": "quic",
                "quic_settings": {"cert": "live.crt", "key": "live.key", "client_ca_certs": "quic-ca.crt"},
                "protocol": {"type": "tls", "default_tls_target": {
                    "cert": "live.crt", "key": "live.key", "client_ca_certs": ["named-ca", "inline.pem"],
                    "protocol": {"type": "socks"}
                }, "shadowtls_targets": {"proxy.test": {
                    "password": "test", "handshake": {"cert": "shadow.crt", "key": "shadow.key", "client_ca_certs": "shadow-ca.crt"},
                    "protocol": {"type": "socks"},
                    "override_rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": [client("override")]}]
                }}},
                "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": [client("rule")]}]},
            {"client_group": "outbound", "client_chains": {
                "address": "127.0.0.1:443", "transport": "quic",
                "quic_settings": {"cert": "client-quic.crt", "key": "client-quic.key"},
                "protocol": {"type": "tls", "cert": "live.crt", "key": "outbound.key", "protocol": {"type": "socks"}}
            }},
            {"dns_group": "dns", "dns_servers": [{"url": "udp://127.0.0.1:53", "client_chain": [client("dns")]}]},
            {"device_fd": 42, "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": [client("tun")]}]},
            {"rule_group": "rules", "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": [client("group")]}]},
            {"certificate_source": "acme", "type": "acme", "domains": ["proxy.test"],
                "directory_url": "http://127.0.0.1:9/directory", "state_dir": "unused", "ca_cert": "acme-ca.crt",
                "challenge": {"type": "http01", "listen": ["127.0.0.1:18080"]}}
        ]);
        let mut configs: Vec<Config> =
            serde_yaml::from_value(serde_yaml::to_value(value).unwrap()).unwrap();
        let before = serde_yaml::to_string(&configs).unwrap();
        let paths = pem_reload_dependencies(&mut configs).unwrap();
        let mut expected: Vec<_> = [
            "ca.crt",
            "quic-ca.crt",
            "shadow.crt",
            "shadow.key",
            "shadow-ca.crt",
            "override.crt",
            "override.key",
            "rule.crt",
            "rule.key",
            "client-quic.crt",
            "client-quic.key",
            "live.crt",
            "outbound.key",
            "dns.crt",
            "dns.key",
            "tun.crt",
            "tun.key",
            "group.crt",
            "group.key",
            "acme-ca.crt",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        expected.sort();
        assert_eq!(paths, expected);
        assert_eq!(serde_yaml::to_string(&configs).unwrap(), before);
    }

    #[tokio::test]
    async fn local_shadowtls_ca_paths_are_loaded_before_validation() {
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
        let ca = dir.path().join("ca.crt");
        std::fs::write(&ca, cert.cert.pem()).unwrap();
        let value = json!([{"address": "127.0.0.1:8443", "protocol": {
            "type": "tls", "shadowtls_targets": {"proxy.test": {
                "password": "test", "handshake": {"cert": cert.cert.pem(),
                    "key": cert.signing_key.serialize_pem(), "client_ca_certs": ca},
                "protocol": {"type": "socks"}
            }}
        }}]);
        let configs = serde_yaml::from_value(serde_yaml::to_value(value).unwrap()).unwrap();
        let (configs, loaded) = convert_cert_paths(configs).await.unwrap();
        assert_eq!(loaded, 1);
        super::super::create_server_configs(configs).unwrap();
    }
}
