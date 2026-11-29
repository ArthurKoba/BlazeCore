use super::AmneziaConfig;

#[test]
fn invalid_profile_fields_are_redacted() {
    for field in [
        "header_protection_key: sensitive-value",
        "sensitive-value: true",
        "h1: sensitive-value",
        "version: sensitive-value",
    ] {
        let yaml = if field.starts_with("version:") {
            field.to_owned()
        } else {
            format!("version: \"3.1\"\n{field}")
        };
        let error = serde_yaml::from_str::<AmneziaConfig>(&yaml).unwrap_err();
        assert!(!error.to_string().contains("sensitive-value"));
    }
}

#[test]
fn profile_uses_a_mapping() {
    for yaml in ["null", "[]", "[\"3.1\"]", "\"3.1\""] {
        assert!(serde_yaml::from_str::<AmneziaConfig>(yaml).is_err());
    }
}

#[test]
fn missing_profiles_are_omitted_and_explicit_null_is_invalid() {
    use crate::config::types::wireguard::{WireguardClientRecord, WireguardServerRecord};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;

    let mut client = json!({
        "private_key": STANDARD.encode([7; 32]),
        "public_key": STANDARD.encode([8; 32]),
        "addresses": ["10.77.0.1/32"],
    });
    let mut server = json!({
        "private_key": STANDARD.encode([7; 32]),
        "addresses": ["10.77.0.1/32"],
        "peers": [],
    });
    let plain_client = serde_json::from_value::<WireguardClientRecord<()>>(client.clone()).unwrap();
    let plain_server = serde_json::from_value::<WireguardServerRecord<()>>(server.clone()).unwrap();
    assert!(
        serde_json::to_value(plain_client)
            .unwrap()
            .get("amnezia")
            .is_none()
    );
    assert!(
        serde_json::to_value(plain_server)
            .unwrap()
            .get("amnezia")
            .is_none()
    );
    client["amnezia"] = serde_json::Value::Null;
    server["amnezia"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<WireguardClientRecord<()>>(client).is_err());
    assert!(serde_json::from_value::<WireguardServerRecord<()>>(server).is_err());
}

#[cfg(all(any(unix, windows), feature = "amneziawg"))]
#[test]
fn converts_and_redacts_the_complete_profile() {
    let key = "ac".repeat(32);
    let yaml = format!(
        "version: \"3.1\"\n\
         jc: 2\njmin: 12\njmax: 34\n\
         s1: 12\ns2: 13\ns3: 14\ns4: 15\n\
         h1: 101-103\nh2: 201-203\nh3: 301\nh4: 401-403\n\
         i1: '<b 0xabad1dea>'\ni2: '<r 5>'\ni3: '<r 6>'\ni4: '<r 7>'\ni5: '<r 8>'\n\
         header_protection_key: \"{key}\"\ncontent_padding_addition: 10-20\n\
         rekey_after_time: 80-100\nrekey_timeout: 2-4\nreject_after_time: 150-160\n\
         keepalive_timeout: 7-9\nmax_handshake_attempts: 12-15\n\
         persistent_keepalive_interval: 20-30\nrandom_trailers: true\ndisable_cookies: true"
    );
    let profile: AmneziaConfig = serde_yaml::from_str(&yaml).unwrap();
    let debug = format!("{profile:?}");
    assert!(!debug.contains(&key));
    assert!(!debug.contains("abad1dea"));

    // Compare against the provider's own UAPI parser.
    let uapi = yaml
        .lines()
        .skip(1)
        .map(|line| {
            let (field, value) = line.split_once(": ").unwrap();
            format!("{field}={}\n", value.trim_matches(['\'', '"']))
        })
        .collect::<String>();
    let expected = awgtun::amnezia::Amnezia3Config::parse(&(uapi + "mtu=1408\n")).unwrap();
    let config = profile.provider_config(1408).unwrap();
    assert!(config == expected);
    assert_eq!(config.init_packets.active_chains().count(), 5);
}

#[cfg(all(any(unix, windows), feature = "amneziawg"))]
#[test]
fn provider_rejects_invalid_or_oversized_profiles_without_echoing_fields() {
    for field in [
        "h1: 2",
        "jc: 2\njmin: 30\njmax: 20",
        "jc: 1\njmax: 2049",
        "jc: 256\njmax: 2048",
        "s1: 1901",
        "s2: 1957",
        "s3: 1985",
        "s4: 609",
        "i5: '<r 2049>'",
        "i5: '<r 1024><r 1025>'",
        "i5: '<r sensitive-value>'",
    ] {
        let profile: AmneziaConfig =
            serde_yaml::from_str(&format!("version: \"3.1\"\n{field}")).unwrap();
        let error = profile.validate(1408).unwrap_err();
        assert!(!error.to_string().contains("sensitive-value"));
    }

    let profile: AmneziaConfig = serde_yaml::from_str(
        "version: \"3.1\"\njc: 1\njmax: 2048\ns1: 1900\ns2: 1956\ns3: 1984\ns4: 608\ni5: '<r 2048>'",
    )
    .unwrap();
    profile.validate(1408).unwrap();
}

#[cfg(not(any(unix, windows)))]
#[test]
fn profile_requires_unix_or_windows() {
    let profile: AmneziaConfig = serde_yaml::from_str("version: \"3.1\"").unwrap();
    assert_eq!(
        profile.validate(1408).unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
}
