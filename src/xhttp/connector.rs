use std::{io, sync::Arc};

use super::client::Client;
use crate::{
    address::NetLocation,
    async_stream::AsyncStream,
    config::xhttp::{
        ResolvedXhttpClientConfig, XhttpDownloadSettings, XhttpMode, XhttpVersion, invalid,
    },
    config::{GlobalLimits, ResolvedClientConfig, ResolvedClientProxyConfig, Transport},
    crypto::{CryptoTlsStream, TlsConnection, TlsReadMode},
    resolver::Resolver,
    tcp::{socket_connector_impl::SocketConnectorImpl, tcp_handler::TcpClientHandler},
};

#[derive(Debug)]
pub enum Security {
    Plain,
    Tls {
        config: Arc<rustls::ClientConfig>,
        name: rustls::pki_types::ServerName<'static>,
        buffer_size: Option<usize>,
    },
    Reality(Box<dyn TcpClientHandler>),
}

impl Security {
    pub async fn wrap(
        &self,
        stream: Box<dyn AsyncStream>,
        endpoint: &NetLocation,
        version: XhttpVersion,
    ) -> io::Result<Box<dyn AsyncStream>> {
        match self {
            Self::Plain => Ok(stream),
            Self::Reality(handler) => Ok(handler
                .setup_client_tcp_stream(stream, endpoint.into())
                .await?
                .client_stream),
            Self::Tls {
                config,
                name,
                buffer_size,
            } => {
                let mut connection = rustls::ClientConnection::new(config.clone(), name.clone())
                    .map_err(io::Error::other)?;
                if let Some(size) = buffer_size {
                    connection.set_buffer_limit(Some(*size));
                }
                let stream = CryptoTlsStream::handshake(
                    stream,
                    TlsConnection::new(connection),
                    TlsReadMode::Stream,
                    &[],
                )
                .await?;
                let expected: &[u8] = if version == XhttpVersion::H1 {
                    b"http/1.1"
                } else {
                    b"h2"
                };
                if stream.alpn_protocol().is_some_and(|alpn| alpn != expected)
                    || (version == XhttpVersion::H2 && stream.alpn_protocol().is_none())
                {
                    return Err(invalid(
                        "XHTTP TLS ALPN does not match selected HTTP version",
                    ));
                }
                Ok(Box::new(stream))
            }
        }
    }
}

pub fn contains(config: &ResolvedClientProxyConfig) -> bool {
    xhttp_config(config).is_some()
}

pub(crate) fn download_endpoint(config: &ResolvedClientProxyConfig) -> Option<&NetLocation> {
    xhttp_config(config)?
        .download_settings
        .as_ref()
        .map(|settings| &settings.address)
}

pub(crate) fn keep_alive(
    config: &ResolvedClientProxyConfig,
) -> Option<Option<std::time::Duration>> {
    let profile = xhttp_config(config)?;
    if let Some(period) = profile
        .quic_params
        .as_ref()
        .and_then(|params| params.keep_alive())
    {
        return Some(Some(period));
    }
    Some(crate::config::xhttp::XhttpXmux::keep_alive(
        profile.xmux.as_ref(),
        10,
    ))
}

pub(crate) fn quic_params(
    config: &ResolvedClientProxyConfig,
) -> Option<&crate::config::xhttp::XhttpQuicParams> {
    xhttp_config(config)?.quic_params.as_ref()
}

fn xhttp_config(config: &ResolvedClientProxyConfig) -> Option<&ResolvedXhttpClientConfig> {
    match config {
        ResolvedClientProxyConfig::SudokuMask(config) => xhttp_config(&config.protocol),
        ResolvedClientProxyConfig::Xhttp(config) => Some(config),
        ResolvedClientProxyConfig::Tls(tls) => xhttp_config(&tls.protocol),
        ResolvedClientProxyConfig::Reality { protocol, .. }
        | ResolvedClientProxyConfig::ShadowTls { protocol, .. } => xhttp_config(protocol),
        ResolvedClientProxyConfig::Websocket(ws) => xhttp_config(&ws.protocol),
        _ => None,
    }
}

type ClientTransport = (Arc<Client>, Box<dyn TcpClientHandler>);

struct CarrierSettings {
    xhttp: Box<ResolvedXhttpClientConfig>,
    authority: String,
    version: XhttpVersion,
    security: Security,
    reality: bool,
    masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
}

pub(super) struct DownloadCarrier {
    pub authority: String,
    pub version: XhttpVersion,
    pub security: Security,
    pub masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
    pub socket: Option<DownloadSocket>,
}

pub(super) struct DownloadSocket {
    config: ResolvedClientConfig,
    limits: GlobalLimits,
    socket: tokio::sync::OnceCell<SocketConnectorImpl>,
}

impl DownloadSocket {
    pub(super) async fn get(&self) -> io::Result<&SocketConnectorImpl> {
        self.socket
            .get_or_try_init(|| async {
                SocketConnectorImpl::from_config_with_limits(
                    &self.config,
                    Some(&self.config.address),
                    self.limits,
                )
            })
            .await
    }
}

pub fn build(
    config: &ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
) -> io::Result<Option<ClientTransport>> {
    // DNS preparation can build connectors before candidate limits replace the live policy.
    // Candidate capacity is checked separately during full-config validation.
    build_with_limits(config, resolver, GlobalLimits::default())
}

pub(crate) fn build_with_limits(
    config: &ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    global_limits: GlobalLimits,
) -> io::Result<Option<ClientTransport>> {
    if !contains(&config.protocol) {
        return Ok(None);
    }
    let CarrierSettings {
        xhttp,
        authority,
        version,
        security,
        reality,
        masks,
    } = carrier_settings(config, resolver.clone())?;
    xhttp.validate()?;
    if contains(&xhttp.protocol) {
        return Err(invalid("nested XHTTP is not supported"));
    }
    let download = prepare_download(config, &xhttp, version, resolver.clone(), global_limits)?;
    let mode = match xhttp.mode {
        XhttpMode::Auto if reality && xhttp.download_settings.is_some() => XhttpMode::StreamUp,
        XhttpMode::Auto if reality => XhttpMode::StreamOne,
        XhttpMode::Auto => XhttpMode::PacketUp,
        mode => mode,
    };
    let download_version = download
        .as_ref()
        .map_or(version, |download| download.version);
    validate_split_capacity(&xhttp, version, download_version, mode, global_limits)?;
    // Inner protocols keep the hop identity for verification, not default wire SNI.
    let inner = crate::tcp::tcp_client_handler_factory::create_with_hop_context(
        *xhttp.protocol.clone(),
        &config.address,
        None,
        resolver,
    )?;
    let client = Client::new(
        *xhttp,
        config.address.clone(),
        authority,
        version,
        mode,
        security,
    )?
    .with_masks(masks)
    .with_download_carrier(download);
    Ok(Some((Arc::new(client), inner)))
}

fn carrier_settings(
    config: &ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
) -> io::Result<CarrierSettings> {
    crate::sudoku_mask::validate_resolved_client(&config.protocol, &config.transport)?;
    if config.transport == Transport::Udp {
        return Err(invalid("XHTTP requires TCP or QUIC transport"));
    }
    let mut protocol = &config.protocol;
    let mut masks = Vec::new();
    while let ResolvedClientProxyConfig::SudokuMask(mask) = protocol {
        masks.push(mask.prepare()?);
        protocol = &mask.protocol;
    }
    let mut outer = protocol.clone();
    let default_sni = config.address.address().hostname().map(str::to_owned);
    let (xhttp, effective_sni, security, tls_alpn, reality) = match &mut outer {
        ResolvedClientProxyConfig::Xhttp(xhttp) => (
            xhttp.clone(),
            match config.quic_settings.as_ref() {
                Some(q) if !q.sni_hostname.is_unspecified() => q.sni_hostname.clone().into_option(),
                _ => default_sni,
            },
            Security::Plain,
            None,
            false,
        ),
        ResolvedClientProxyConfig::Tls(tls) => {
            let ResolvedClientProxyConfig::Xhttp(xhttp) = tls.protocol.as_ref() else {
                return Err(invalid("XHTTP must be directly inside TLS"));
            };
            if tls.vision {
                return Err(invalid("Vision cannot wrap XHTTP"));
            }
            let xhttp = xhttp.clone();
            let sni = if tls.sni_hostname.is_unspecified() {
                default_sni
            } else {
                tls.sni_hostname.clone().into_option()
            };
            let explicit_alpn = tls.alpn_protocols.clone().into_vec();
            let version = match xhttp.http_version {
                XhttpVersion::Auto if explicit_alpn == ["http/1.1"] => XhttpVersion::H1,
                XhttpVersion::Auto => XhttpVersion::H2,
                v => v,
            };
            let alpn = match version {
                XhttpVersion::H1 => "http/1.1",
                XhttpVersion::H2 => "h2",
                _ => return Err(invalid("H3 cannot be wrapped in TLS")),
            };
            if !explicit_alpn.is_empty() && explicit_alpn != [alpn] {
                return Err(invalid(
                    "XHTTP TLS ALPN must select the configured HTTP version",
                ));
            }
            let mut client = crate::rustls_config_util::try_create_client_config(
                tls.verify,
                tls.server_fingerprints.clone().into_vec(),
                vec![alpn.into()],
                sni.is_some(),
                tls.key
                    .clone()
                    .zip(tls.cert.clone())
                    .map(|(k, c)| (k.into_bytes(), c.into_bytes())),
                false,
                &tls.key_exchange_groups,
            )?;
            if let Some(fingerprint) = tls.fingerprint {
                fingerprint.apply(&mut client);
            }
            let name = crate::tcp::tcp_client_handler_factory::tls_verification_name(
                sni.clone(),
                &config.address,
            )?;
            (
                xhttp,
                sni,
                Security::Tls {
                    config: Arc::new(client),
                    name,
                    buffer_size: tls.tls_buffer_size,
                },
                Some(version),
                false,
            )
        }
        ResolvedClientProxyConfig::Reality {
            protocol,
            sni_hostname,
            vision,
            ..
        } => {
            let ResolvedClientProxyConfig::Xhttp(xhttp) =
                std::mem::replace(protocol.as_mut(), ResolvedClientProxyConfig::PortForward)
            else {
                return Err(invalid("XHTTP must be directly inside REALITY"));
            };
            if *vision {
                return Err(invalid("Vision cannot wrap XHTTP"));
            }
            let sni = sni_hostname.clone().or(default_sni.clone());
            let handler = crate::tcp::tcp_client_handler_factory::create_tcp_client_handler(
                outer,
                &config.address,
                resolver.clone(),
            )?;
            if !matches!(xhttp.http_version, XhttpVersion::Auto | XhttpVersion::H2) {
                return Err(invalid("REALITY XHTTP requires H2"));
            }
            (
                xhttp,
                sni,
                Security::Reality(handler),
                Some(XhttpVersion::H2),
                true,
            )
        }
        _ => return Err(invalid("unsupported wrapper outside XHTTP")),
    };
    let version = match (config.transport.clone(), tls_alpn, xhttp.http_version) {
        (Transport::Quic, None, XhttpVersion::Auto | XhttpVersion::H3) => XhttpVersion::H3,
        (Transport::Quic, _, _) => return Err(invalid("QUIC XHTTP requires top-level H3")),
        (_, Some(version), _) => version,
        (_, None, XhttpVersion::Auto) => XhttpVersion::H1,
        (_, None, XhttpVersion::H3) => return Err(invalid("H3 requires QUIC transport")),
        (_, None, version) => version,
    };
    if let Some(params) = &xhttp.quic_params {
        params.validate(version == XhttpVersion::H3)?;
    }
    if version == XhttpVersion::H3
        && config.quic_settings.as_ref().is_some_and(|q| {
            !q.alpn_protocols.is_unspecified() && q.alpn_protocols.clone().into_vec() != ["h3"]
        })
    {
        return Err(invalid("XHTTP QUIC ALPN must be h3"));
    }
    let authority = xhttp
        .host
        .clone()
        .filter(|host| !host.is_empty())
        .or(effective_sni)
        .unwrap_or_else(|| {
            if config.address.address().is_ipv6() {
                format!("[{}]:{}", config.address.address(), config.address.port())
            } else {
                config.address.to_string()
            }
        });
    let _: http::uri::Authority = authority.parse().map_err(io::Error::other)?;
    Ok(CarrierSettings {
        xhttp,
        authority,
        version,
        security,
        reality,
        masks,
    })
}

fn validate_split_capacity(
    xhttp: &ResolvedXhttpClientConfig,
    upload: XhttpVersion,
    download: XhttpVersion,
    mode: XhttpMode,
    global_limits: GlobalLimits,
) -> io::Result<()> {
    if mode == XhttpMode::StreamOne
        || (upload == XhttpVersion::H1) != (download == XhttpVersion::H1)
    {
        return Ok(());
    }
    let max_connections = xhttp.pool.max_connections.unwrap_or(usize::MAX);
    let capacity = if upload == XhttpVersion::H1 {
        xhttp.pool.max_h1_connections
    } else if xhttp.download_settings.is_some() {
        max_connections
    } else {
        max_connections.saturating_mul(xhttp.limits.request_limit_with(global_limits))
    };
    if capacity < 2 {
        return Err(invalid(
            "XHTTP split modes require at least two request lanes",
        ));
    }
    Ok(())
}

type DownloadSettings = XhttpDownloadSettings<ResolvedClientProxyConfig>;

fn download_transport(upload: &Transport, settings: &DownloadSettings) -> Transport {
    settings
        .transport
        .clone()
        .unwrap_or_else(|| match settings.http_version {
            Some(XhttpVersion::H3) => Transport::Quic,
            Some(XhttpVersion::H1 | XhttpVersion::H2) => Transport::Tcp,
            _ => upload.clone(),
        })
}

pub(crate) fn download_needs_native_socket(hop: &ResolvedClientConfig) -> bool {
    xhttp_config(&hop.protocol).is_some_and(|xhttp| {
        xhttp
            .download_settings
            .as_ref()
            .is_some_and(|settings| needs_socket(&hop.transport, xhttp, settings))
    })
}

fn needs_socket(
    upload: &Transport,
    xhttp: &ResolvedXhttpClientConfig,
    settings: &DownloadSettings,
) -> bool {
    use crate::config::xhttp::XhttpXmux;
    let transport = download_transport(upload, settings);
    &transport != upload
        || settings.quic_settings.is_some()
        || settings.quic_params.is_some()
        || settings.tcp_settings.is_some()
        || (transport == Transport::Quic
            && (xhttp.quic_params.is_some()
                || XhttpXmux::keep_alive(xhttp.xmux.as_ref(), 10)
                    != XhttpXmux::keep_alive(settings.xmux.as_ref(), 10)))
}

fn prepare_download(
    upload: &ResolvedClientConfig,
    xhttp: &ResolvedXhttpClientConfig,
    upload_version: XhttpVersion,
    resolver: Arc<dyn Resolver>,
    limits: GlobalLimits,
) -> io::Result<Option<DownloadCarrier>> {
    let Some(settings) = xhttp.download_settings.as_ref() else {
        return Ok(None);
    };
    let native_socket = needs_socket(&upload.transport, xhttp, settings);
    if !native_socket && settings.http_version.is_none() && settings.security.is_none() {
        return Ok(None);
    }

    let mut config = upload.clone();
    config.address = settings.address.clone();
    config.transport = download_transport(&upload.transport, settings);
    config.tcp_settings = settings
        .tcp_settings
        .clone()
        .or_else(|| upload.tcp_settings.clone())
        .filter(|_| config.transport == Transport::Tcp);
    config.quic_settings = settings
        .quic_settings
        .clone()
        .or_else(|| upload.quic_settings.clone())
        .filter(|_| config.transport == Transport::Quic);
    if settings.quic_settings.is_some() && config.transport != Transport::Quic
        || settings.tcp_settings.is_some() && config.transport != Transport::Tcp
    {
        return Err(invalid(
            "XHTTP download socket settings must match its transport",
        ));
    }
    let mut profile = xhttp.clone();
    profile.download_settings = None;
    profile.xmux.clone_from(&settings.xmux);
    profile.quic_params.clone_from(&settings.quic_params);
    profile.host = settings.host.clone().or_else(|| xhttp.host.clone());
    profile.http_version = settings.http_version.unwrap_or_else(|| {
        if upload.transport != config.transport || settings.security.is_some() {
            XhttpVersion::Auto
        } else {
            upload_version
        }
    });
    let outer = settings.security.as_deref().unwrap_or(&upload.protocol);
    config.protocol = install_profile(outer, profile)?;
    let CarrierSettings {
        authority,
        version,
        security,
        masks,
        ..
    } = carrier_settings(&config, resolver)?;
    config.validate_quic_key_exchange(true)?;
    let socket = native_socket.then(|| DownloadSocket {
        config,
        limits,
        socket: tokio::sync::OnceCell::new(),
    });
    Ok(Some(DownloadCarrier {
        authority,
        version,
        security,
        masks,
        socket,
    }))
}

fn install_profile(
    outer: &ResolvedClientProxyConfig,
    profile: ResolvedXhttpClientConfig,
) -> io::Result<ResolvedClientProxyConfig> {
    let mut result = outer.clone();
    let mut layer = &mut result;
    loop {
        layer = match layer {
            ResolvedClientProxyConfig::SudokuMask(mask) => &mut mask.protocol,
            ResolvedClientProxyConfig::Tls(tls) => &mut tls.protocol,
            ResolvedClientProxyConfig::Reality { protocol, .. } => protocol,
            ResolvedClientProxyConfig::Xhttp(_)
            | ResolvedClientProxyConfig::Direct
            | ResolvedClientProxyConfig::PortForward => {
                *layer = ResolvedClientProxyConfig::Xhttp(Box::new(profile));
                return Ok(result);
            }
            _ => return Err(invalid("invalid XHTTP download security")),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn xhttp_rejects_masks_inside_security_and_logical_sessions() {
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let mask = |protocol| json!({"type":"sudoku_mask","protocol":protocol});
        let xhttp = json!({"type":"xhttp","protocol":{"type":"socks"}});
        for protocol in [
            json!({"type":"tls","protocol":mask(xhttp.clone())}),
            json!({"type":"reality","public_key":"unused","protocol":mask(xhttp)}),
            json!({"type":"xhttp","protocol":mask(json!({"type":"socks"}))}),
        ] {
            for protocol in [protocol.clone(), mask(protocol)] {
                let config = crate::config::test_support::from_json(json!({
                    "address":"localhost:443","protocol":protocol
                }))
                .unwrap();
                let error = build(&config, resolver.clone()).unwrap_err();
                assert!(
                    error.to_string().contains("outermost protocol layer"),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn ipv6_literal_endpoints_do_not_require_a_host_override() {
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        for transport in ["tcp", "quic"] {
            let config = crate::config::test_support::from_json(json!({
                "address": "[::1]:443",
                "transport": transport,
                "protocol": {"type": "xhttp", "protocol": {"type": "socks"}}
            }))
            .unwrap();
            assert!(build(&config, resolver.clone()).unwrap().is_some());
        }
    }

    #[test]
    fn split_modes_require_two_effective_lanes_after_auto_resolution() {
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let public_key =
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [1; 32]);
        for carrier in [
            "plain-auto",
            "h1",
            "h2",
            "h3",
            "tls-auto",
            "tls-h1",
            "reality",
        ] {
            for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
                for (connections, h1_connections, requests) in
                    [(1, 1, 1), (2, 1, 1), (1, 2, 1), (1, 1, 2)]
                {
                    let version = match carrier {
                        "h1" | "h2" | "h3" => carrier,
                        _ => "auto",
                    };
                    let mut protocol = json!({
                        "type": "xhttp", "mode": mode, "http_version": version,
                        "pool": {"max_connections": connections, "max_h1_connections": h1_connections},
                        "limits": {"max_requests_per_connection": requests},
                        "protocol": {"type": "socks"}
                    });
                    protocol = match carrier {
                        "tls-auto" => json!({"type": "tls", "protocol": protocol}),
                        "tls-h1" => {
                            json!({"type": "tls", "alpn_protocols": ["http/1.1"], "protocol": protocol})
                        }
                        "reality" => {
                            json!({"type": "reality", "public_key": public_key, "protocol": protocol})
                        }
                        _ => protocol,
                    };
                    let config = crate::config::test_support::from_json(json!({
                        "address": "localhost:443",
                        "transport": if carrier == "h3" { "quic" } else { "tcp" },
                        "protocol": protocol
                    }))
                    .unwrap();
                    let single = mode == "stream-one" || (mode == "auto" && carrier == "reality");
                    for stream_limit in [None, Some(1), Some(2)] {
                        let global_limits = GlobalLimits {
                            max_streams_per_connection: stream_limit,
                            ..Default::default()
                        };
                        let capacity = if matches!(carrier, "plain-auto" | "h1" | "tls-h1") {
                            h1_connections
                        } else {
                            connections * requests.min(stream_limit.unwrap_or(requests))
                        };
                        let result = build_with_limits(&config, resolver.clone(), global_limits);
                        assert_eq!(
                            result.is_ok(),
                            single || capacity >= 2,
                            "carrier={carrier}, mode={mode}, pool=({connections}, {h1_connections}, {requests}), stream_limit={stream_limit:?}: {result:?}"
                        );
                        if let Err(error) = result {
                            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                            assert!(error.to_string().contains("at least two request lanes"));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn xhttp_rejects_invalid_wrappers_carriers_and_headers() {
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let inner = json!({"type":"xhttp","protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}});
        for protocol in [
            json!({"type":"xhttp","protocol":{"type":"direct"}}),
            json!({"type":"xhttp","protocol":inner}),
            json!({"type":"websocket","protocol":inner}),
            json!({"type":"tls","vision":true,"protocol":inner}),
            json!({"type":"xhttp","http_version":"h3","protocol":{"type":"socks"}}),
            json!({"type":"xhttp","headers":{"Connection":"keep-alive"},"protocol":{"type":"socks"}}),
            json!({"type":"xhttp","pool":{"max_h1_connections":usize::MAX},"protocol":{"type":"socks"}}),
        ] {
            let config = crate::config::test_support::from_json(
                json!({"address":"localhost:443","protocol":protocol}),
            )
            .unwrap();
            assert!(build(&config, resolver.clone()).is_err());
        }
        for alpn in [json!([]), json!(["h2"]), json!(["h3", "h2"])] {
            let config = crate::config::test_support::from_json(json!({"address":"localhost:443","transport":"quic", "quic_settings":{"alpn_protocols":alpn},"protocol":inner})).unwrap();
            assert!(build(&config, resolver.clone()).is_err());
        }
    }
}
