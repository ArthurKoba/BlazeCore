//! Factory functions for creating TCP client handlers from config.

use std::sync::Arc;

use log::debug;

use crate::address::NetLocation;
use crate::anytls::{AnyTlsClientHandler, PaddingFactory};
use crate::client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule};
use crate::config::{
    ResolvedClientProxyConfig, ResolvedRuleActionConfig, ResolvedRuleConfig,
    ResolvedWebsocketClientConfig, ShadowsocksConfig,
};
use crate::h2mux::H2MuxClientHandler;
use crate::http_handler::HttpTcpClientHandler;
use crate::naiveproxy::NaiveProxyTcpClientHandler;
use crate::port_forward_handler::PortForwardClientHandler;
use crate::reality::RealityClientHandler;
use crate::resolver::Resolver;
pub(crate) use crate::rustls_config_util::tls_verification_name;
use crate::rustls_config_util::{
    ClientTls, ClientTlsSettings, PreparedClientTls, try_create_client_config_at,
};
use crate::shadow_tls::ShadowTlsClientHandler;
use crate::shadowsocks::ShadowsocksTcpHandler;
use crate::snell::snell_handler::SnellClientHandler;
use crate::socks_handler::SocksTcpClientHandler;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::tcp_handler::TcpClientHandler;
#[cfg(test)]
use crate::thread_util::WorkerCount;
use crate::tls_client_handler::TlsClientHandler;
use crate::trojan_handler::TrojanTcpHandler;
use crate::uuid_util::parse_uuid;
use crate::vless::vless_client_handler::VlessTcpClientHandler;
use crate::vmess::VmessTcpClientHandler;
use crate::websocket::WebsocketTcpClientHandler;

fn create_auth_credentials(
    username: Option<String>,
    password: Option<String>,
) -> Option<(String, String)> {
    match (&username, &password) {
        (None, None) => None,
        _ => Some((username.unwrap_or_default(), password.unwrap_or_default())),
    }
}

#[cfg(test)]
pub fn create_tcp_client_handler(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    create_tcp_client_handler_at(
        client_proxy_config,
        hop_location,
        resolver,
        ClientTls::new(&Arc::new(crate::clock::RuntimeClock::default()), None),
    )
}

pub(crate) fn create_tcp_client_handler_at(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    resolver: Arc<dyn Resolver>,
    client_tls: ClientTls<'_>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let default_sni_hostname = hop_location.address().hostname().map(str::to_owned);
    create_with_hop_context(
        client_proxy_config,
        hop_location,
        default_sni_hostname,
        resolver,
        client_tls,
    )
}

pub(crate) fn create_with_hop_context(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    default_sni_hostname: Option<String>,
    resolver: Arc<dyn Resolver>,
    client_tls: ClientTls<'_>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let clock = client_tls.clock();
    Ok(match client_proxy_config {
        ResolvedClientProxyConfig::Hysteria2(_) | ResolvedClientProxyConfig::Tuic(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "native QUIC requires an outermost first-hop connector",
            ));
        }
        ResolvedClientProxyConfig::SudokuMask(config) => {
            let prepared = config.prepare()?;
            Box::new(crate::sudoku_mask::handler::ClientHandler {
                config: prepared,
                inner: create_with_hop_context(
                    *config.protocol,
                    hop_location,
                    default_sni_hostname,
                    resolver,
                    client_tls,
                )?,
            })
        }
        ResolvedClientProxyConfig::Xhttp(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "XHTTP requires a connector-level carrier dialer",
            ));
        }
        ResolvedClientProxyConfig::Wireguard(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "WireGuard is a network connector and is only supported at hop 0",
            ));
        }
        ResolvedClientProxyConfig::Direct { .. } => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "direct cannot be used as an inner proxy protocol",
            ));
        }
        ResolvedClientProxyConfig::Http {
            username,
            password,
            resolve_hostname,
            http_version,
        } => {
            let http_resolver = if resolve_hostname {
                Some(resolver.clone())
            } else {
                None
            };
            Box::new(HttpTcpClientHandler::new(
                create_auth_credentials(username, password),
                http_resolver,
                http_version,
            ))
        }
        ResolvedClientProxyConfig::Socks { username, password } => Box::new(
            SocksTcpClientHandler::new(create_auth_credentials(username, password)),
        ),
        ResolvedClientProxyConfig::Shadowsocks {
            config,
            udp_enabled,
        } => match config {
            ShadowsocksConfig::Legacy { cipher, password } => Box::new(
                ShadowsocksTcpHandler::new_client(cipher, &password, udp_enabled),
            ),
            ShadowsocksConfig::Aead2022 {
                cipher,
                key_bytes,
                identity_keys,
            } => Box::new(ShadowsocksTcpHandler::new_aead2022_client(
                cipher,
                &key_bytes,
                identity_keys,
                udp_enabled,
                clock.clone(),
            )),
        },
        ResolvedClientProxyConfig::Snell {
            config: ShadowsocksConfig::Legacy { cipher, password },
            udp_enabled,
        } => Box::new(SnellClientHandler::new(cipher, &password, udp_enabled)),
        ResolvedClientProxyConfig::Snell {
            config: ShadowsocksConfig::Aead2022 { .. },
            ..
        } => {
            panic!(
                "Snell does not support shadowsocks 2022 ciphers (checked during config validation)"
            )
        }
        ResolvedClientProxyConfig::Vless {
            user_id,
            udp_enabled,
            h2mux,
            encryption,
            vision,
            ..
        } => {
            if vision && h2mux.is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Native VLESS Vision does not support H2MUX",
                ));
            }
            let encryption = if encryption.is_disabled() {
                None
            } else {
                Some(crate::vless::encryption::ClientEncryption::new(
                    encryption.as_str(),
                )?)
            };
            let handler: Box<dyn TcpClientHandler> = Box::new(VlessTcpClientHandler::new(
                &user_id,
                udp_enabled,
                encryption,
                vision,
            )?);
            if let Some(h2mux_config) = h2mux {
                Box::new(H2MuxClientHandler::new(
                    Arc::from(handler),
                    h2mux_config.to_options(),
                ))
            } else {
                handler
            }
        }
        ResolvedClientProxyConfig::Trojan {
            password,
            shadowsocks,
            h2mux,
        } => {
            let handler: Box<dyn TcpClientHandler> =
                Box::new(TrojanTcpHandler::new_client(&password, &shadowsocks));
            if let Some(h2mux_config) = h2mux {
                Box::new(H2MuxClientHandler::new(
                    Arc::from(handler),
                    h2mux_config.to_options(),
                ))
            } else {
                handler
            }
        }
        ResolvedClientProxyConfig::Tls(mut tls) => {
            tls.key_exchange_groups.validate_vision(tls.vision)?;
            crate::config::validate_resolved_client_vision_protocol(
                tls.vision,
                &tls.protocol,
                "TLS",
            )?;

            let configured_sni = std::mem::take(&mut tls.sni_hostname);
            let sni = if configured_sni.is_unspecified() {
                if let Some(ref hostname) = default_sni_hostname {
                    debug!(
                        "Using default sni hostname for TLS client connection: {}",
                        hostname
                    );
                }
                default_sni_hostname
            } else {
                configured_sni.into_option()
            };
            let alpn = std::mem::take(&mut tls.alpn_protocols).into_vec();
            let PreparedClientTls {
                config: client_config,
                name: server_name,
                buffer_size: tls_buffer_size,
            } = client_tls.prepare(&tls, hop_location, sni, alpn)?;
            let protocol = tls.protocol;
            let vision = tls.vision;

            if vision {
                let ResolvedClientProxyConfig::Vless {
                    user_id,
                    udp_enabled,
                    ..
                } = protocol.as_ref()
                else {
                    // Validated when loading config
                    unreachable!();
                };
                let user_id_bytes = parse_uuid(user_id)
                    .expect("Invalid user_id UUID")
                    .into_boxed_slice();
                Box::new(TlsClientHandler::new_vision_vless(
                    client_config,
                    tls_buffer_size,
                    server_name,
                    user_id_bytes,
                    *udp_enabled,
                ))
            } else {
                let handler = create_with_hop_context(
                    *protocol,
                    hop_location,
                    None,
                    resolver.clone(),
                    client_tls,
                )?;

                Box::new(TlsClientHandler::new(
                    client_config,
                    tls_buffer_size,
                    server_name,
                    handler,
                ))
            }
        }
        ResolvedClientProxyConfig::Reality {
            fingerprint,
            public_key,
            mldsa65_verify,
            short_id,
            sni_hostname,
            cipher_suites,
            vision,
            protocol,
        } => {
            crate::config::validate_resolved_client_vision_protocol(vision, &protocol, "REALITY")?;
            let public_key_bytes =
                crate::reality::decode_public_key(&public_key).map_err(std::io::Error::other)?;
            let mldsa65_verify = mldsa65_verify
                .as_deref()
                .map(crate::reality::decode_mldsa65_verify)
                .transpose()?;
            let short_id_bytes =
                crate::reality::decode_short_id(&short_id).map_err(std::io::Error::other)?;
            let Some(sni_hostname) = sni_hostname.or(default_sni_hostname) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "REALITY client requires sni_hostname",
                ));
            };
            let server_name = crate::reality::parse_server_name(&sni_hostname)?;

            let cipher_suites = cipher_suites.into_vec();

            if vision {
                let ResolvedClientProxyConfig::Vless {
                    user_id,
                    udp_enabled,
                    ..
                } = protocol.as_ref()
                else {
                    unreachable!("Vision requires VLESS (should be validated during config load)")
                };
                let user_id_bytes = parse_uuid(user_id)
                    .expect("Invalid user_id UUID")
                    .into_boxed_slice();
                Box::new(
                    RealityClientHandler::vision_with_clock(
                        public_key_bytes,
                        short_id_bytes,
                        server_name,
                        cipher_suites,
                        user_id_bytes,
                        *udp_enabled,
                        clock.clone(),
                    )
                    .with_mldsa65_verify(mldsa65_verify)
                    .with_fingerprint(fingerprint),
                )
            } else {
                let inner_handler = create_with_hop_context(
                    *protocol,
                    hop_location,
                    None,
                    resolver.clone(),
                    client_tls,
                )?;
                Box::new(
                    RealityClientHandler::with_clock(
                        public_key_bytes,
                        short_id_bytes,
                        server_name,
                        cipher_suites,
                        inner_handler,
                        clock.clone(),
                    )
                    .with_mldsa65_verify(mldsa65_verify)
                    .with_fingerprint(fingerprint),
                )
            }
        }
        ResolvedClientProxyConfig::ShadowTls {
            password,
            sni_hostname,
            protocol,
        } => {
            let sni_hostname = sni_hostname.or(default_sni_hostname);
            let enable_sni = sni_hostname.is_some();

            let server_name = match sni_hostname {
                Some(s) => {
                    rustls::pki_types::ServerName::try_from(s).map_err(std::io::Error::other)?
                }
                None => "example.com".try_into().unwrap(), // Fallback
            };

            // Create TLS config for ShadowTLS - must be TLS 1.3 only.
            // ShadowTLS v3 requires TLS 1.3: we modify the ClientHello session_id to embed
            // an HMAC tag, and rustls doesn't validate session_id echo for TLS 1.3 ServerHello.
            // TLS 1.2 would fail anyway (no supported_versions extension), but restricting
            // here provides defense in depth and fails fast at the TLS level.
            let client_config = Arc::new(try_create_client_config_at(
                ClientTlsSettings {
                    verify_webpki: false,
                    server_fingerprints: Vec::new(),
                    alpn_protocols: Vec::new(),
                    enable_sni,
                    client_key_and_cert: None,
                    tls13_only: true,
                    key_exchange_groups: &Default::default(),
                },
                clock.time_provider(),
            )?);

            let handler = create_with_hop_context(
                *protocol,
                hop_location,
                None,
                resolver.clone(),
                client_tls,
            )?;

            Box::new(ShadowTlsClientHandler::new(
                password,
                client_config,
                server_name,
                handler,
            ))
        }
        ResolvedClientProxyConfig::Vmess {
            cipher,
            user_id,
            udp_enabled,
            h2mux,
        } => {
            let handler: Box<dyn TcpClientHandler> = Box::new(VmessTcpClientHandler::with_clock(
                &cipher,
                &user_id,
                udp_enabled,
                clock.clone(),
            )?);
            if let Some(h2mux_config) = h2mux {
                Box::new(H2MuxClientHandler::new(
                    Arc::from(handler),
                    h2mux_config.to_options(),
                ))
            } else {
                handler
            }
        }
        ResolvedClientProxyConfig::Websocket(websocket_client_config) => {
            crate::websocket::validate_early_data(
                websocket_client_config.matching_path.as_deref(),
                websocket_client_config.matching_headers.as_ref(),
                websocket_client_config.max_early_data,
                websocket_client_config.early_data_header_name.as_deref(),
                false,
            )?;
            let authority = crate::http2::client::format_authority(hop_location);
            let ResolvedWebsocketClientConfig {
                matching_path,
                matching_headers,
                max_early_data,
                early_data_header_name,
                ping_type,
                protocol,
            } = websocket_client_config;

            let handler = create_with_hop_context(
                *protocol,
                hop_location,
                None,
                resolver.clone(),
                client_tls,
            )?;

            Box::new(
                WebsocketTcpClientHandler::new(
                    authority,
                    matching_path,
                    matching_headers.map(|h| h.into_iter().collect()),
                    ping_type,
                    handler,
                )
                .with_early_data(max_early_data, early_data_header_name.as_deref()),
            )
        }
        ResolvedClientProxyConfig::PortForward => Box::new(PortForwardClientHandler),
        ResolvedClientProxyConfig::Anytls {
            password,
            udp_enabled,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            disable_reuse,
        } => {
            let padding = match padding_scheme {
                Some(lines) => {
                    let scheme = lines.join("\n");
                    Arc::new(PaddingFactory::new(scheme.as_bytes()).map_err(std::io::Error::other)?)
                }
                None => PaddingFactory::default_factory(),
            };
            Box::new(AnyTlsClientHandler::with_options(
                password,
                padding,
                udp_enabled,
                crate::anytls::PoolOptions {
                    idle_session_check_interval_secs,
                    idle_session_timeout_secs,
                    min_idle_session,
                    disable_reuse,
                },
            ))
        }
        ResolvedClientProxyConfig::Naiveproxy {
            username,
            password,
            padding,
        } => Box::new(NaiveProxyTcpClientHandler::new(
            &username, &password, padding,
        )),
    })
}

pub(crate) fn create_tcp_client_proxy_selector_for_workers(
    rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<ClientProxySelector> {
    let rules = rules
        .into_iter()
        .map(|rule_config| {
            let ResolvedRuleConfig {
                criteria, action, ..
            } = rule_config;
            let connect_action = match action {
                ResolvedRuleActionConfig::Allow {
                    override_address,
                    client_chains,
                } => {
                    let profiles = criteria
                        .anti_dpi
                        .as_deref()
                        .map(crate::config::AntiDpiProfileRef::strategies)
                        .transpose()?
                        .cloned();
                    let auto = criteria
                        .anti_dpi_auto
                        .as_deref()
                        .map(|settings| {
                            settings.plan().map(|plan| {
                                crate::outbound_selection::AutoProfile::new(
                                    plan,
                                    factory.resources().clone(),
                                    factory.egress().clone(),
                                )
                            })
                        })
                        .transpose()?;
                    let chain_group = factory
                        .build_group(
                            client_chains,
                            resolver.clone(),
                            factory.resources().limits(),
                        )?
                        .with_description(criteria.description.clone())
                        .with_anti_dpi(profiles)
                        .with_anti_dpi_auto(auto);
                    ConnectAction::new_allow(override_address, chain_group)
                }
                ResolvedRuleActionConfig::Block => ConnectAction::new_block(),
            };
            Ok(ConnectRule::compiled(
                criteria.compiled.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "routing predicates must be compiled during config preparation",
                    )
                })?,
                criteria.no_resolve,
                connect_action,
            ))
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    ClientProxySelector::new(rules)
        .with_egress(factory.egress())
        .with_fake_dns_context(resolver.fake_dns_context())
}

#[cfg(test)]
fn create_tcp_client_proxy_selector(
    rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<ClientProxySelector> {
    create_tcp_client_proxy_selector_for_workers(
        rules,
        resolver,
        &ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            &Arc::default(),
            &crate::socket_util::EgressSockets::Standalone,
        ),
    )
}

#[cfg(test)]
pub(crate) fn create_test_selector(
    mut rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<ClientProxySelector> {
    for rule in &mut rules {
        rule.compile(&mut crate::rules::Compiler::default())?;
    }
    create_tcp_client_proxy_selector(rules, resolver, resources)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_requires_precompiled_rules() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let mut rule = ResolvedRuleConfig::default();
        let error =
            create_tcp_client_proxy_selector(vec![rule.clone()], resolver.clone(), &resources)
                .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "routing predicates must be compiled during config preparation"
        );
        rule.compile(&mut crate::rules::Compiler::default())
            .unwrap();
        create_tcp_client_proxy_selector(vec![rule], resolver, &resources).unwrap();
    }
}
