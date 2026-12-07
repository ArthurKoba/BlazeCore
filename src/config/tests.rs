use std::path::Path;

use serde_json::json;

use super::input::YamlBudget;
use super::{
    Config, ResolvedClientHop, ResolvedClientProxyConfig, ResolvedConfig, ResolvedRuleActionConfig,
    ValidatedConfigs, compile_configs, convert_cert_paths, create_server_configs, load_configs,
    parse_config_yaml,
};

fn parse_config_json(text: &str) -> Result<Vec<Config>, String> {
    super::parse_config_file(text, true, &mut YamlBudget::default())
}

#[test]
fn malformed_proxy_passwords_are_redacted_when_decoding_yaml_and_json() {
    let marker = 7315802492301441u64;
    for (client, protocol) in [
        (false, "socks"),
        (false, "http"),
        (false, "mixed"),
        (true, "socks"),
        (true, "http"),
    ] {
        let server = |protocol| json!({"address": "127.0.0.1:1080", "protocol": protocol});
        let entry = |protocol| {
            if client {
                json!({"client_group": "outbound", "client_chains": server(protocol)})
            } else {
                server(protocol)
            }
        };
        let invalid = json!([entry(json!({"type": protocol, "password": marker}))]);
        let yaml = serde_yaml::to_string(&invalid).unwrap();
        let yaml_error = parse_config_yaml(&yaml).unwrap_err().to_string();
        let json_error = parse_config_json(&invalid.to_string()).unwrap_err();
        for error in [yaml_error, json_error] {
            assert!(error.contains("config[0]"), "{error}");
            if !client {
                assert!(
                    error.contains("password must be a string or null"),
                    "{error}"
                );
            }
            assert!(!error.contains(&marker.to_string()), "{error}");
        }
        for valid in [
            json!({"type": protocol}),
            json!({"type": protocol, "password": null}),
            json!({"type": protocol, "password": marker.to_string()}),
        ] {
            let config = json!([entry(valid)]);
            assert!(parse_config_json(&config.to_string()).is_ok());
            assert!(parse_config_yaml(&serde_yaml::to_string(&config).unwrap()).is_ok());
        }
    }
}

#[test]
fn malformed_shadowsocks_and_hysteria2_passwords_are_redacted() {
    let marker = 7315802492301441u64;
    let cipher = "2022-blake3-aes-128-gcm";
    for (client, protocol, diagnostic) in [
        (
            false,
            json!({"type": "shadowsocks", "cipher": cipher, "password": marker}),
            "password",
        ),
        (
            true,
            json!({"type": "shadowsocks", "cipher": cipher, "password": marker}),
            "",
        ),
        (
            false,
            json!({"type": "shadowsocks", "cipher": cipher, "password": "AAAAAAAAAAAAAAAAAAAAA_=="}),
            "base64",
        ),
        (
            false,
            json!({"type": "hysteria2", "password": marker}),
            "password",
        ),
        (true, json!({"type": "hy2", "password": marker}), ""),
        (
            true,
            json!({"type": "hy2", "password": "valid", "obfs": {"type": "salamander", "password": marker}}),
            "",
        ),
    ] {
        let entry = |protocol| {
            let endpoint = json!({"address": "127.0.0.1:1080", "protocol": protocol});
            if client {
                json!([{"client_group": "outbound", "client_chains": endpoint}])
            } else {
                json!([endpoint])
            }
        };
        let config = entry(protocol.clone());
        for error in [
            parse_config_yaml(&serde_yaml::to_string(&config).unwrap()).unwrap_err(),
            parse_config_json(&config.to_string()).unwrap_err(),
        ] {
            assert!(error.contains("config[0]"), "{error}");
            assert!(error.contains(diagnostic), "{error}");
            assert!(!error.contains(&marker.to_string()), "{error}");
            assert!(!error.contains("symbol 95"), "{error}");
        }

        if client {
            // An untagged client group can collapse a field error. Check the
            // client protocol's diagnostic as well as the production loader.
            let error = serde_yaml::from_value::<super::ClientProxyConfig>(
                serde_yaml::to_value(&protocol).unwrap(),
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("password must be a string"), "{error}");
            assert!(!error.contains(&marker.to_string()), "{error}");
        }

        let mut valid = protocol;
        if let Some(password) = valid.pointer_mut("/obfs/password") {
            *password = "valid".into();
        } else {
            valid["password"] = "AAAAAAAAAAAAAAAAAAAAAA==".into();
        }
        let valid = entry(valid);
        assert!(parse_config_yaml(&serde_yaml::to_string(&valid).unwrap()).is_ok());
        assert!(parse_config_json(&valid.to_string()).is_ok());
    }
}

#[tokio::test]
async fn configuration_yaml_budget_is_shared_across_files() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.yaml");
    let second = dir.path().join("second.yaml");
    std::fs::write(&first, "[]").unwrap();
    std::fs::write(&second, "[]").unwrap();
    let paths = [first, second].map(|path| path.to_str().unwrap().to_owned());
    let budget = YamlBudget { nodes: 2, bytes: 0 };
    assert!(
        super::load_config_files_with_budget(&paths, budget)
            .await
            .unwrap()
            .is_empty()
    );
    let error = super::load_config_files_with_budget(&paths, YamlBudget { nodes: 1, ..budget })
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("second.yaml"), "{error}");
    assert!(error.contains("node budget"), "{error}");
}

#[test]
fn configuration_yaml_preserves_protocol_aliases() {
    let config = parse_config_yaml(
        "- address: '127.0.0.1:1080'\n  protocol: &proxy {type: socks}\n\
         - address: '127.0.0.1:1081'\n  protocol: *proxy\n",
    )
    .unwrap();
    assert_eq!(config.len(), 2);
}

#[test]
fn socks_client_configuration_requires_both_credentials() {
    for (fields, valid) in [
        (json!({}), true),
        (
            json!({"username": "credential-marker", "password": "valid"}),
            true,
        ),
        (json!({"username": "credential-marker"}), false),
        (json!({"password": "credential-marker"}), false),
        (
            json!({"username": "", "password": "credential-marker"}),
            false,
        ),
    ] {
        let mut protocol = fields;
        protocol["type"] = "socks".into();
        let configs = serde_json::from_value(json!([{
            "client_group": "outbound",
            "client_chains": {"address": "127.0.0.1:1080", "protocol": protocol}
        }]))
        .unwrap();
        let result = create_server_configs(configs);
        assert_eq!(result.is_ok(), valid);
        if let Err(error) = result {
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(!error.to_string().contains("credential-marker"), "{error}");
        }
    }
}

#[tokio::test]
async fn configuration_file_and_batch_byte_limits_are_inclusive() {
    use super::input::{MAX_CONFIG_BATCH_BYTES, MAX_CONFIG_FILE_BYTES};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bounded.yaml");
    let path_str = path.to_str().unwrap().to_owned();
    let mut bytes = vec![b' '; MAX_CONFIG_FILE_BYTES as usize];
    bytes[..3].copy_from_slice(b"[]\n");
    std::fs::write(&path, &bytes).unwrap();
    let mut paths =
        vec![path_str.clone(); (MAX_CONFIG_BATCH_BYTES / MAX_CONFIG_FILE_BYTES) as usize];
    assert!(load_configs(&paths).await.unwrap().is_empty());

    let extra = dir.path().join("extra.yaml");
    std::fs::write(&extra, "[]\n").unwrap();
    paths.push(extra.to_str().unwrap().into());
    let error = load_configs(&paths).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("combined configuration files exceed 32 MiB")
    );
    assert!(error.to_string().contains("extra.yaml"));

    bytes.push(b' ');
    std::fs::write(path, bytes).unwrap();
    let error = load_configs(&[path_str]).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("configuration file exceeds 8 MiB")
    );
}

#[cfg(any(target_os = "android", target_os = "ios", feature = "ffi"))]
#[test]
fn mobile_configuration_uses_the_same_password_decoding_and_byte_limit() {
    let mut config = "[]\n".to_string();
    config.extend(std::iter::repeat_n(
        ' ',
        super::input::MAX_CONFIG_FILE_BYTES as usize - config.len(),
    ));
    assert!(super::load_config_str(&config).unwrap().is_empty());
    config.push(' ');
    let error = super::load_config_str(&config).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("configuration string exceeds 8 MiB")
    );

    let error = super::load_config_str(
        "- address: '127.0.0.1:1080'\n  protocol: {type: mixed, password: 7315802492301441}\n",
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("config[0]"));
    assert!(error.contains("password must be a string or null"));
    assert!(!error.contains("7315802492301441"));
}

#[tokio::test]
async fn nested_parse_errors_include_source_and_field_context_without_credentials() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("nested.yaml");
    let prefix = r#"- clash_api_address: '127.0.0.1:9090'
  secret: CONTROLLER_SECRET_SENTINEL
- pem: private
  data: |
    -----BEGIN PRIVATE KEY-----
    PEM_SECRET_SENTINEL
    -----END PRIVATE KEY-----
"#;
    for (entry, context) in [
        (
            r#"- rule_source_group: imported
  rules:
    - path: [VALUE_SECRET_SENTINEL]
"#,
            "rules[0]",
        ),
        (
            r#"- rule_source_group: imported
  rules:
    - first.srs
    - path: second.srs
      unsupported_policy: VALUE_SECRET_SENTINEL
"#,
            "rules[1]",
        ),
        (
            r#"- rule_source_group: imported
  rules:
    path: second.srs
    unsupported_policy: VALUE_SECRET_SENTINEL
"#,
            "rules:",
        ),
        (
            r#"- rule_group: policy
  rules:
    - masks: example.com
    - action: [VALUE_SECRET_SENTINEL]
"#,
            "rules[1]",
        ),
        (
            r#"- rule_group: policy
  rules:
    action: [VALUE_SECRET_SENTINEL]
"#,
            "rules:",
        ),
        (
            r#"- global_settings:
    unsupported_policy: VALUE_SECRET_SENTINEL
"#,
            "unknown field `unsupported_policy`",
        ),
        (
            r#"- address: '127.0.0.1:1080'
  protocol: {type: socks, password: PASSWORD_SECRET_SENTINEL}
  tcp_settings:
    no_delay: [VALUE_SECRET_SENTINEL]
"#,
            "tcp_settings",
        ),
        (
            r#"- address: '127.0.0.1:1080'
  protocol: {type: socks, password: PASSWORD_SECRET_SENTINEL}
  tcp_settings:
    unsupported_policy: VALUE_SECRET_SENTINEL
"#,
            "unknown field `unsupported_policy`",
        ),
    ] {
        std::fs::write(&path, format!("{prefix}{entry}")).unwrap();
        let Err(error) = load_configs(&[path.to_str().unwrap().into()]).await else {
            panic!("invalid configuration must reject");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        let diagnostic = error.to_string();
        assert!(diagnostic.contains(path.to_str().unwrap()), "{diagnostic}");
        assert!(diagnostic.contains(context), "{diagnostic}");
        assert!(diagnostic.contains("config[2]"), "{diagnostic}");
        assert!(!diagnostic.contains("SECRET_SENTINEL"), "{diagnostic}");
        assert!(!diagnostic.contains("BEGIN PRIVATE KEY"), "{diagnostic}");
    }
}

#[test]
fn loader_preserves_strict_document_structure() {
    for invalid in [
        r#"address: '127.0.0.1:1080'
protocol: {type: socks}"#,
        r#"[]
---
[]"#,
        "- 42",
        r#"- global_settings: {}
  global_settings: {}"#,
        r#"- pem: private
  data: SECRET_SENTINEL
  unsupported_policy: true"#,
        r#"- pem: private
  path: private.pem
  unsupported_policy: true"#,
    ] {
        let Err(error) = parse_config_yaml(invalid) else {
            panic!("invalid document must reject");
        };
        let error = error.to_string();
        assert!(!error.contains("SECRET_SENTINEL"), "{error}");
    }
    assert!(parse_config_yaml("[]").unwrap().is_empty());
}

#[test]
fn loader_preserves_yaml_error_locations() {
    for prefix in ["# lead\n", "---\n", "\n", ""] {
        for invalid in [
            "- address: '127.0.0.1:1080'\n  tcp_settings: [\n",
            "- global_settings: {}\n  global_settings: {}\n",
            "- global_settings: {}\n- global_settings: {}\n  global_settings: {}\n",
        ] {
            let yaml = format!("{prefix}{invalid}");
            let Err(expected) = serde_yaml::from_str::<Vec<super::Config>>(&yaml) else {
                panic!("invalid YAML must reject");
            };
            let Err(error) = parse_config_yaml(&yaml) else {
                panic!("invalid YAML must reject");
            };
            let expected = expected.location().unwrap();
            assert!(
                error.contains(&format!("line {}", expected.line())),
                "{error}"
            );
            assert!(
                error.contains(&format!("column {}", expected.column())),
                "{error}"
            );
        }
    }
}

#[test]
fn loader_reports_first_invalid_entry_before_decoding_later_entries() {
    let yaml = r#"- global_settings: {unsupported_policy: true}
- global_settings: {}
  global_settings: {}
"#;
    let Err(error) = parse_config_yaml(yaml) else {
        panic!("invalid configuration must reject");
    };
    let diagnostic = error.to_string();
    assert!(diagnostic.contains("config[0]"), "{diagnostic}");
    assert!(
        diagnostic.contains("unknown field `unsupported_policy`"),
        "{diagnostic}"
    );
}

#[test]
fn tcp_settings_reject_unknown_fields_for_servers_and_clients() {
    for yaml in [
        r#"- address: '127.0.0.1:1080'
  protocol: {type: socks}
  tcp_settings: {unsupported_policy: true}"#,
        r#"- client_group: proxy
  client_chains:
    address: '127.0.0.1:1080'
    protocol: {type: socks}
    tcp_settings: {unsupported_policy: true}"#,
    ] {
        assert!(parse_config_yaml(yaml).is_err());
        assert!(parse_config_yaml(&yaml.replace("unsupported_policy", "no_delay")).is_ok());
    }
}

#[tokio::test]
async fn representative_examples_pass_native_validation() {
    for example in [
        "quickstart_socks.yaml",
        "socks_basic.yaml",
        "snell.yaml",
        "snell_forward_rules.yaml",
        "http_through_socks.yaml",
        "multi_hop_chain.yaml",
        "chain_groups.yaml",
        "clash_api.yaml",
        "url_test.yaml",
        "rule_sources.yaml",
        "rule_conditions.yaml",
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples")
            .join(example);
        let configs = load_configs(&[path.to_str().unwrap().into()])
            .await
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        let (configs, _) = convert_cert_paths(configs)
            .await
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        let validated = compile_configs(configs)
            .await
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        if validated.catalog.is_some() {
            crate::control::validation::validate_resources(
                &validated,
                &crate::socket_util::EgressSockets::Standalone,
            )
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        }
        assert!(!validated.configs.is_empty(), "{example}");
    }
}

enum OutboundCertificate<'a> {
    File(&'a Path),
    NamedFile(&'a Path),
    NamedData { name: &'a str, pem: &'a str },
}

async fn load_outbound_tls_config(
    config_path: &Path,
    outbounds: &[(OutboundCertificate<'_>, &Path)],
) -> Vec<Config> {
    let mut entries = Vec::new();
    let mut rules = Vec::new();
    for (index, (certificate, key_path)) in outbounds.iter().enumerate() {
        let cert = match certificate {
            OutboundCertificate::File(path) => json!(path),
            OutboundCertificate::NamedFile(path) => {
                entries.push(json!({"pem": "outbound-cert", "path": path}));
                json!("outbound-cert")
            }
            OutboundCertificate::NamedData { name, pem } => {
                entries.push(json!({"pem": name, "data": pem}));
                json!(name)
            }
        };
        rules.push(json!({
            "masks": format!("192.0.2.{}", index + 1),
            "action": "allow",
            "client_chain": {
                "address": "127.0.0.1:443",
                "protocol": {
                    "type": "tls", "cert": cert, "key": key_path, "protocol": {"type": "socks"}
                }
            }
        }));
    }
    entries.push(json!({
        "address": "127.0.0.1:0",
        "protocol": {"type": "socks"},
        "rules": rules
    }));
    std::fs::write(config_path, serde_yaml::to_string(&entries).unwrap()).unwrap();
    load_configs(&[config_path.to_str().unwrap().into()])
        .await
        .unwrap()
}

fn assert_outbound_pems(configs: &ValidatedConfigs, expected_pairs: &[(&[u8], &[u8])]) {
    let [ResolvedConfig::Server(server)] = configs.configs.as_slice() else {
        panic!("expected one resolved server");
    };
    let rules: Vec<_> = server.rules.iter().collect();
    assert_eq!(rules.len(), expected_pairs.len());
    for (index, (rule, &(cert, key))) in rules.iter().zip(expected_pairs).enumerate() {
        let ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action else {
            panic!("expected allow rule");
        };
        let chain = client_chains.iter().next().unwrap();
        let ResolvedClientHop::Single(client) = chain.hops.iter().next().unwrap() else {
            panic!("expected one outbound hop");
        };
        let ResolvedClientProxyConfig::Tls(tls) = &client.protocol else {
            panic!("expected outbound TLS");
        };
        assert!(
            tls.cert.as_deref().map(str::as_bytes) == Some(cert),
            "rule {index}: resolved outbound certificate differs from the fixture"
        );
        assert!(
            tls.key.as_deref().map(str::as_bytes) == Some(key),
            "rule {index}: resolved outbound key differs from the fixture"
        );
    }
}

#[tokio::test]
async fn public_config_compilers_embed_named_and_inline_pem_paths() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("outbound.yaml");
    let cert_path = directory.path().join("outbound.crt");
    let key_path = directory.path().join("outbound.key");
    let (cert, key) = blazecore_test_support::certs::generate_test_cert().unwrap();
    std::fs::write(&cert_path, &cert).unwrap();
    std::fs::write(&key_path, &key).unwrap();

    for certificate in [
        OutboundCertificate::NamedFile(&cert_path),
        OutboundCertificate::File(&cert_path),
    ] {
        let configs = load_outbound_tls_config(&config_path, &[(certificate, &key_path)]).await;
        let sync = create_server_configs(configs.clone()).unwrap();
        let asynchronous = compile_configs(configs).await.unwrap();
        for validated in [sync, asynchronous] {
            assert_outbound_pems(&validated, &[(&cert, &key)]);
            assert_eq!(validated.reload_files.len(), 2);
            assert!(validated.reload_files.contains(&cert_path));
            assert!(validated.reload_files.contains(&key_path));
        }
    }
}

#[tokio::test]
async fn public_config_compilers_report_missing_pem_paths() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("outbound.yaml");
    let (cert_path, key_path) = blazecore_test_support::certs::generate_test_cert_files().unwrap();

    let missing_cert = directory.path().join("missing.crt");
    let missing_key = directory.path().join("missing.key");
    for (certificate, key_path, missing) in [
        (
            OutboundCertificate::NamedFile(&missing_cert),
            key_path.as_ref(),
            "missing.crt",
        ),
        (
            OutboundCertificate::File(cert_path.as_ref()),
            missing_key.as_path(),
            "missing.key",
        ),
    ] {
        let configs = load_outbound_tls_config(&config_path, &[(certificate, key_path)]).await;
        let sync = create_server_configs(configs.clone());
        let asynchronous = compile_configs(configs).await;
        for (entry_point, result) in [
            ("create_server_configs", sync),
            ("compile_configs", asynchronous),
        ] {
            let error = result.err().expect("missing PEM must reject");
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::NotFound,
                "{entry_point}: {error}"
            );
            assert!(
                error.to_string().contains(missing),
                "{entry_point}: {error}"
            );
        }
    }
}

#[tokio::test]
async fn public_config_compilers_preserve_path_like_named_pem() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("outbound.yaml");
    let name = directory.path().join("named-certificate.pem");
    let key_path = directory.path().join("outbound.key");
    let (cert, key) = blazecore_test_support::certs::generate_test_cert().unwrap();
    std::fs::write(&key_path, &key).unwrap();

    let certificate = OutboundCertificate::NamedData {
        name: name.to_str().unwrap(),
        pem: std::str::from_utf8(&cert).unwrap(),
    };
    let configs = load_outbound_tls_config(&config_path, &[(certificate, &key_path)]).await;
    let (configs, loaded) = convert_cert_paths(configs).await.unwrap();
    assert_eq!(loaded, 1, "only the key is a file");
    assert_outbound_pems(&compile_configs(configs).await.unwrap(), &[(&cert, &key)]);
}

#[tokio::test]
async fn public_config_compilers_keep_colliding_pem_sources_distinct() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("outbound.yaml");
    let cert_path = directory.path().join("a.crt");
    let key_a_path = directory.path().join("a.key");
    let key_b_path = directory.path().join("b.key");
    let (cert_a, key_a) = blazecore_test_support::certs::generate_test_cert().unwrap();
    let (cert_b, key_b) = blazecore_test_support::certs::generate_test_cert().unwrap();
    std::fs::write(&cert_path, &cert_a).unwrap();
    std::fs::write(&key_a_path, &key_a).unwrap();
    std::fs::write(&key_b_path, &key_b).unwrap();

    let name = format!("inlined-{}", cert_path.to_str().unwrap());
    let named = OutboundCertificate::NamedData {
        name: &name,
        pem: std::str::from_utf8(&cert_b).unwrap(),
    };
    let configs = load_outbound_tls_config(
        &config_path,
        &[
            (OutboundCertificate::File(&cert_path), &key_a_path),
            (named, &key_b_path),
        ],
    )
    .await;
    let validated = compile_configs(configs).await.unwrap();
    assert_outbound_pems(&validated, &[(&cert_a, &key_a), (&cert_b, &key_b)]);
}

async fn load_xhttp_carrier_config(path: &Path, protocol: serde_json::Value) -> Vec<Config> {
    let entries = json!([{
        "address": "127.0.0.1:0",
        "protocol": {"type": "socks"},
        "rules": [{
            "masks": "0.0.0.0/0",
            "action": "allow",
            "client_chain": {"address": "upload.example:443", "protocol": protocol}
        }]
    }]);
    std::fs::write(path, serde_yaml::to_string(&entries).unwrap()).unwrap();
    load_configs(&[path.to_str().unwrap().into()])
        .await
        .expect("XHTTP carrier fixture must deserialize")
}

fn xhttp_tls_carrier(
    version: &str,
    fingerprint: Option<&str>,
    alpn: Option<&str>,
) -> serde_json::Value {
    let mut tls = json!({
        "type": "tls",
        "protocol": {
            "type": "xhttp",
            "mode": "packet-up",
            "http_version": version,
            "protocol": {"type": "socks"}
        }
    });
    if let Some(fingerprint) = fingerprint {
        tls["fingerprint"] = json!(fingerprint);
    }
    if let Some(alpn) = alpn {
        tls["alpn_protocols"] = json!([alpn]);
    }
    tls
}

#[tokio::test]
async fn xhttp_tls_validation_rejects_native_h2_fingerprints_without_alpn() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("xhttp.yaml");
    let check = async |case: &str, protocol: serde_json::Value, rejects: bool| {
        let configs = load_xhttp_carrier_config(&path, protocol).await;
        let result = compile_configs(configs).await;
        if rejects {
            let error = result
                .err()
                .unwrap_or_else(|| panic!("{case}: compiled a TLS H2 carrier without ALPN"));
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{case}");
            assert_eq!(
                error.to_string(),
                "XHTTP H2 over TLS requires ALPN, but the TLS fingerprint suppresses it",
                "{case}"
            );
        } else {
            let configs = result.unwrap_or_else(|error| panic!("{case}: {error}"));
            assert_eq!(configs.configs.len(), 1, "{case}");
        }
    };

    for fingerprint in ["hellorandomizednoalpn", "randomizednoalpn", "android"] {
        for (version, alpn, rejects) in [
            ("h2", None, true),
            ("auto", None, true),
            ("h1", None, false),
            ("auto", Some("http/1.1"), false),
        ] {
            check(
                &format!("{fingerprint} upload version={version}, ALPN={alpn:?}"),
                xhttp_tls_carrier(version, Some(fingerprint), alpn),
                rejects,
            )
            .await;
        }
    }

    for fingerprint in [None, Some("chrome")] {
        check(
            &format!("ALPN-capable H2 upload with fingerprint {fingerprint:?}"),
            xhttp_tls_carrier("h2", fingerprint, None),
            false,
        )
        .await;
    }

    for (version, rejects) in [("h2", true), ("h1", false)] {
        let protocol = json!({
            "type": "xhttp",
            "mode": "packet-up",
            "http_version": "h1",
            "protocol": {"type": "socks"},
            "download_settings": {
                "address": "download.example:443",
                "http_version": version,
                "security": {
                    "type": "tls",
                    "fingerprint": "hellorandomizednoalpn",
                    "protocol": {"type": "noop"}
                }
            }
        });
        check(
            &format!("H1 upload with TLS {version} download"),
            protocol,
            rejects,
        )
        .await;
    }
}

#[tokio::test]
async fn xhttp_tls_validation_preserves_browser_h2_with_no_alpn_native_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("xhttp.yaml");
    let configs = load_xhttp_carrier_config(
        &path,
        xhttp_tls_carrier("h2", Some("hellorandomizednoalpn"), None),
    )
    .await;
    let validated = super::compile_for_runtime(
        configs,
        None,
        false,
        crate::thread_util::WorkerCount::STANDALONE,
        crate::xhttp::browser::Dialer::Check,
    )
    .await
    .expect("browser-delegated packet-up TLS H2 must compile in check mode");
    let [ResolvedConfig::Server(server)] = validated.configs.as_slice() else {
        panic!("expected one resolved listener");
    };
    let rule = server.rules.iter().next().unwrap();
    let ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action else {
        panic!("expected one outbound rule");
    };
    let chain = client_chains.iter().next().unwrap();
    let ResolvedClientHop::Single(client) = chain.hops.iter().next().unwrap() else {
        panic!("expected a single outbound hop");
    };
    let ResolvedClientProxyConfig::Tls(tls) = &client.protocol else {
        panic!("expected a TLS carrier");
    };
    let ResolvedClientProxyConfig::Xhttp(xhttp) = tls.protocol.as_ref() else {
        panic!("expected XHTTP inside TLS");
    };
    assert!(matches!(
        &xhttp.browser,
        crate::xhttp::browser::Route::PacketUp(crate::xhttp::browser::Dialer::Check)
    ));
}
