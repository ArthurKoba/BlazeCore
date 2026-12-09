use super::*;
use crate::tun::TunTask;
use serde_json::json;

mod fallback;
mod outbound_profile;

const KERNEL_TEST_ARGS: [&str; 5] = [
    "--exact",
    "desktop::linux::tests::managed_kernel_capture_and_cleanup",
    "--ignored",
    "--nocapture",
    "--test-threads=1",
];

async fn stop_fixture_tasks(tasks: &mut Vec<TunTask>) {
    for task in tasks.iter_mut() {
        task.request_stop();
    }
    for task in tasks.drain(..) {
        let _ = task.wait().await;
    }
}

fn configuration(redirect: bool) -> crate::config::TunConfig {
    serde_json::from_value(json!({
        "device_name":"blazecore0", "auto_route":true, "auto_redirect":redirect,
        "auto_dns":false, "dns_hijack":false, "addresses":["10.233.0.1/30", "fd73::1/126"],
        "bootstrap_dns":["192.0.2.53:53"], "rules":"allow-all-direct"
    }))
    .unwrap()
}

fn spec(redirect: bool) -> Spec {
    Spec::from_configs(&[crate::config::Config::TunServer(configuration(redirect))])
        .unwrap()
        .unwrap()
}

fn validated_configuration(
    config: crate::config::TunConfig,
) -> io::Result<(crate::config::ResolvedTunConfig, Spec)> {
    let mut validated =
        crate::config::create_server_configs(vec![crate::config::Config::TunServer(config)])?;
    let spec = Spec::from_resolved_configs(&validated.configs)?.unwrap();
    let crate::config::ResolvedConfig::TunServer(config) = validated.configs.remove(0) else {
        unreachable!()
    };
    Ok((config, spec))
}

fn uncompiled_redirect_configuration() -> crate::config::ResolvedTunConfig {
    crate::config::test_support::from_json(json!({
        "device_name":"unused", "rules":[{"masks":"0.0.0.0/0","action":"allow"}]
    }))
    .unwrap()
}

#[test]
fn redirect_short_circuit_fixture_rejects_selector_construction() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = uncompiled_redirect_configuration();
    let error = crate::tun::proxy_selector_for_workers(
        &config,
        Arc::new(crate::resolver::NativeResolver::new()),
        &crate::tcp::chain_builder::ClientTransportFactory::new(
            &resources,
            crate::thread_util::WorkerCount::STANDALONE,
            &Arc::new(crate::clock::RuntimeClock::default()),
            &crate::socket_util::EgressSockets::Standalone,
        ),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "routing predicates must be compiled during config preparation"
    );
}

#[test]
fn managed_configuration_is_explicit_dual_stack_and_restart_identifiable() {
    let base = configuration(false);
    let validate = |config| Spec::from_configs(&[crate::config::Config::TunServer(config)]);
    assert!(validate(base.clone()).is_ok());
    for field in [
        "device_fd",
        "address",
        "netmask",
        "destination",
        "packet_information",
    ] {
        let mut config = serde_json::to_value(&base).unwrap();
        config[field] = match field {
            "device_fd" => json!(42),
            "packet_information" => json!(true),
            _ => json!("10.233.0.1"),
        };
        assert!(
            validate(serde_json::from_value(config).unwrap()).is_err(),
            "{field}"
        );
    }
    let mut config = base.clone();
    config.addresses.pop();
    assert!(validate(config.clone()).is_err());
    config.route_address = vec!["0.0.0.0/0".parse().unwrap()];
    assert!(validate(config).is_ok());
    for endpoint in [
        "127.0.0.53:53",
        "[::1]:53",
        "10.233.0.2:53",
        "0.0.0.0:53",
        "192.0.2.53:0",
    ] {
        let mut config = base.clone();
        config.bootstrap_dns = vec![endpoint.parse().unwrap()];
        assert!(validate(config).is_err(), "{endpoint}");
    }
    let mut config = base.clone();
    config.auto_dns = Some(true);
    assert!(validate(config.clone()).is_err());
    config.dns_hijack = Some(true);
    let spec = validate(config).unwrap().unwrap();
    assert_eq!(
        spec.dns_addresses().unwrap(),
        vec![
            "10.233.0.2".parse::<std::net::IpAddr>().unwrap(),
            "fd73::2".parse().unwrap()
        ]
    );
    assert_eq!(
        serde_json::from_slice::<Spec>(&serde_json::to_vec(&spec).unwrap()).unwrap(),
        spec
    );
    assert!(
        Spec::from_configs(&[
            crate::config::Config::TunServer(base.clone()),
            crate::config::Config::TunServer(base)
        ])
        .is_err()
    );
}

#[test]
fn managed_configuration_accepts_at_most_one_address_per_family() {
    let length_error = "managed TUN requires one address per configured IP family";
    let family_error = "managed TUN permits at most one address per IP family";
    for (addresses, expected_error) in [
        (vec![], Some(length_error)),
        (vec!["10.233.0.1/30"], None),
        (vec!["fd73::1/126"], None),
        (vec!["10.233.0.1/30", "10.234.0.1/30"], Some(family_error)),
        (vec!["fd73::1/126", "fd74::1/126"], Some(family_error)),
        (vec!["10.233.0.1/30", "fd73::1/126"], None),
        (vec!["fd73::1/126", "10.233.0.1/30"], None),
        (
            vec!["10.233.0.1/30", "10.234.0.1/30", "fd73::1/126"],
            Some(length_error),
        ),
        (vec!["127.0.0.1/8", "10.233.0.1/30"], Some(family_error)),
    ] {
        let mut config = configuration(false);
        config.addresses = addresses
            .iter()
            .map(|address| address.parse().unwrap())
            .collect();
        config.route_address = config.addresses.clone();
        let result = Spec::from_configs(&[crate::config::Config::TunServer(config)]);
        assert_eq!(
            result.err().map(|error| (error.kind(), error.to_string())),
            expected_error.map(|message| (io::ErrorKind::InvalidInput, message.to_owned())),
            "{addresses:?}",
        );
    }
}

#[test]
fn managed_firewall_omits_unavailable_redirect_families_not_capture() {
    for ports in [[Some(12345), None], [None, Some(12346)], [None, None]] {
        let policy = nft::install(&spec(true), "blazecore_test", "token", &[], ports, true);
        let rules: Vec<_> = policy["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|command| command["add"].get("rule"))
            .collect();
        let redirected: Vec<_> = rules
            .iter()
            .filter(|rule| rule["chain"] == "redirect")
            .collect();
        assert_eq!(redirected.len(), ports.iter().flatten().count());
        for (family, port) in ["ip", "ip6"].into_iter().zip(ports) {
            let has_redirect = redirected
                .iter()
                .flat_map(|rule| rule["expr"].as_array().unwrap())
                .any(|expr| expr["match"]["left"]["rt"]["family"] == family);
            assert_eq!(has_redirect, port.is_some());
            assert!(rules.iter().any(|rule| {
                rule["comment"] == "token:selected-address"
                    && rule["expr"][0]["match"]["left"]["payload"]["protocol"] == family
            }));
        }
        assert_eq!(
            rules.iter().filter(|rule| rule["chain"] == "guard").count(),
            2 * redirected.len(),
        );
        assert!(rules.iter().any(|rule| rule["comment"] == "token:mark"));
    }
}

#[test]
fn managed_firewall_schema_preserves_masks_and_reply_exemption() {
    let mut spec = spec(true);
    spec.auto_dns = true;
    spec.dns_hijack = true;
    let policy = nft::install(
        &spec,
        "blazecore_test",
        "token",
        &[
            "192.0.2.0/24".parse().unwrap(),
            "192.0.2.64/26".parse().unwrap(),
        ],
        [Some(12345), Some(12346)],
        true,
    );
    let text = String::from_utf8(checked_nft_bytes(policy)).unwrap();
    assert!(text.contains("reply"));
    assert!(text.contains(&(!spec.linux.mark_mask).to_string()));
    assert!(!text.contains("192.0.2.64"));
}

fn checked_nft_bytes(batch: serde_json::Value) -> Vec<u8> {
    let bytes = command::encode_nft(batch.clone()).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        batch
    );
    let typed: nftables::schema::Nftables<'_> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::to_value(typed).unwrap(), batch);
    bytes
}

#[test]
fn managed_firewall_batches_preserve_json_and_match_schema() {
    let on_link = [
        "192.0.2.0/24".parse().unwrap(),
        "2001:db8::/64".parse().unwrap(),
    ];
    for enabled in [false, true] {
        let mut spec = spec(true);
        spec.auto_dns = enabled;
        spec.dns_hijack = enabled;
        spec.icmp = enabled;
        for active in [false, true] {
            for ports in [
                [None, None],
                [Some(12345), None],
                [None, Some(12346)],
                [Some(12345), Some(12346)],
            ] {
                let policy =
                    nft::install(&spec, "blazecore_test", "token", &on_link, ports, active);
                checked_nft_bytes(policy.clone());
                checked_nft_bytes(nft::replace("blazecore_test", policy));
            }
        }
    }
    for networks in [&[][..], &on_link[..1], &on_link[1..], &on_link[..]] {
        checked_nft_bytes(nft::update_onlink("blazecore_test", networks));
    }
    checked_nft_bytes(nft::remove("blazecore_test"));
}

#[test]
fn managed_routing_rule_matches_bypass_never_even_after_native_lookup_fails() {
    use rtnetlink::packet_route::rule::RuleAttribute;
    let spec = spec(false);
    for ipv6 in [false, true] {
        let expected = routes::rule(&spec, ipv6);
        assert_ne!(
            spec.linux.bypass_mark & spec.linux.mark_mask,
            spec.linux.capture_mark
        );
        assert_ne!(
            (spec.linux.bypass_mark | spec.linux.capture_mark) & spec.linux.mark_mask,
            spec.linux.capture_mark
        );
        let mut actual = expected.clone();
        actual.attributes.reverse();
        actual
            .attributes
            .push(RuleAttribute::SuppressPrefixLen(u32::MAX));
        assert!(routes::same_rule(&actual, &expected));
        actual
            .attributes
            .push(RuleAttribute::Oifname("foreign".into()));
        assert!(!routes::same_rule(&actual, &expected));
    }
}

#[test]
fn managed_fallback_rule_is_local_zero_mark_and_dump_stable() {
    use rtnetlink::packet_route::rule::RuleAttribute;
    let spec = spec(false);
    for ipv6 in [false, true] {
        let expected = routes::fallback_rule(&spec, ipv6);
        for attribute in [
            RuleAttribute::Priority(32768),
            RuleAttribute::Iifname("lo".into()),
            RuleAttribute::FwMask(u32::MAX),
        ] {
            assert!(expected.attributes.contains(&attribute), "{attribute:?}");
        }
        assert!(
            !expected
                .attributes
                .iter()
                .any(|attribute| matches!(attribute, RuleAttribute::FwMark(_)))
        );
        assert!(!routes::same_rule(&expected, &routes::rule(&spec, ipv6)));
        let mut actual = expected.clone();
        actual.header.table = 252;
        actual
            .attributes
            .push(RuleAttribute::SuppressPrefixLen(u32::MAX));
        assert!(routes::same_rule(&actual, &expected));
        actual.attributes.push(RuleAttribute::FwMark(7));
        assert!(!routes::same_rule(&actual, &expected));
    }
}

#[test]
fn managed_mark_reservation_checks_masks_including_zero_and_inverted_values() {
    use rtnetlink::packet_route::rule::{RuleAttribute, RuleFlags};
    let spec = spec(false);
    for ipv6 in [false, true] {
        for flags in [RuleFlags::empty(), RuleFlags::Invert] {
            for mark in [0, 1, spec.linux.capture_mark, spec.linux.bypass_mark] {
                for (mask, conflicts) in [
                    (None, mark != 0),
                    (Some(0), false),
                    (Some(0xff), false),
                    (Some(spec.linux.capture_mark), true),
                    (Some(spec.linux.bypass_mark), true),
                    (Some(spec.linux.mark_mask), true),
                ] {
                    let mut rule = routes::rule(&spec, ipv6);
                    rule.header.flags = flags;
                    rule.attributes = vec![RuleAttribute::FwMark(mark)];
                    if let Some(mask) = mask {
                        rule.attributes.push(RuleAttribute::FwMask(mask));
                    }
                    assert_eq!(
                        routes::check_mark_reservation(&rule, &spec).is_err(),
                        conflicts
                    );
                    if mark == 0 {
                        rule.attributes
                            .retain(|attribute| !matches!(attribute, RuleAttribute::FwMark(_)));
                        assert_eq!(
                            routes::check_mark_reservation(&rule, &spec).is_err(),
                            conflicts
                        );
                    }
                }
            }
        }
        let mut rule = routes::rule(&spec, ipv6);
        rule.attributes.clear();
        assert!(routes::check_mark_reservation(&rule, &spec).is_ok());
    }
}

#[test]
fn managed_default_route_comparison_preserves_selectors_and_attributes() {
    use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RoutePreference};
    for redirect in [false, true] {
        for ipv6 in [false, true] {
            let expected = routes::default_route(&spec(redirect), 42, ipv6);
            let mut actual = expected.clone();
            actual.header.table = 0;
            actual.attributes.reverse();
            if ipv6 {
                actual.attributes.extend([
                    RouteAttribute::Priority(1024),
                    RouteAttribute::Preference(RoutePreference::Medium),
                ]);
            }
            assert!(routes::same_route(&actual, &expected));
            let mut changed = actual.clone();
            changed.header.source_prefix_length = 64;
            assert!(!routes::same_route(&changed, &expected));
            let mut changed = actual.clone();
            changed.header.tos = 16;
            assert!(!routes::same_route(&changed, &expected));
            let address = if ipv6 {
                RouteAddress::Inet6("fd00:1::1".parse().unwrap())
            } else {
                RouteAddress::Inet("192.0.2.1".parse().unwrap())
            };
            for attribute in [
                RouteAttribute::Source(address.clone()),
                RouteAttribute::PrefSource(address),
                RouteAttribute::Priority(99),
                RouteAttribute::Iif(7),
                RouteAttribute::Expires(1),
            ] {
                let mut changed = actual.clone();
                changed.attributes.push(attribute);
                assert!(!routes::same_route(&changed, &expected));
            }
        }
    }
}

#[test]
fn redirect_gateways_are_reserved_in_every_native_next_hop_form() {
    use rtnetlink::packet_route::route::{
        RouteAddress, RouteAttribute, RouteMessage, RouteNextHop, RouteVia,
    };
    let peer4 = "10.233.0.2".parse().unwrap();
    let peer6 = "fd73::2".parse().unwrap();
    let mut hop = RouteNextHop::default();
    hop.attributes
        .push(RouteAttribute::Gateway(RouteAddress::Inet(peer4)));
    for attribute in [
        RouteAttribute::Gateway(RouteAddress::Inet(peer4)),
        RouteAttribute::Gateway(RouteAddress::Inet6(peer6)),
        RouteAttribute::Via(RouteVia::Inet(peer4)),
        RouteAttribute::Via(RouteVia::Inet6(peer6)),
        RouteAttribute::MultiPath(vec![hop]),
        RouteAttribute::NhId(42),
    ] {
        let mut route = RouteMessage::default();
        route.header.table = 254;
        route.attributes.push(attribute);
        assert!(routes::check_redirect_gateways(&[route.clone()], &spec(true)).is_err());
        assert!(routes::check_redirect_gateways(&[route], &spec(false)).is_ok());
    }
    let mut route = RouteMessage::default();
    route.header.table = 254;
    route
        .attributes
        .push(RouteAttribute::Gateway(RouteAddress::Inet(
            "192.0.2.2".parse().unwrap(),
        )));
    assert!(routes::check_redirect_gateways(&[route], &spec(true)).is_ok());

    let mut config = configuration(true);
    config.addresses = vec![
        "10.233.0.1/32".parse().unwrap(),
        "fd73::1/128".parse().unwrap(),
    ];
    assert!(Spec::from_configs(&[crate::config::Config::TunServer(config)]).is_err());
    let peers: Vec<_> = configuration(true).virtual_dns_addresses().collect();
    assert_eq!(
        peers,
        vec![std::net::IpAddr::V4(peer4), std::net::IpAddr::V6(peer6)]
    );
}

fn run(program: &str, arguments: &[&str]) -> io::Result<String> {
    let output = std::process::Command::new(program)
        .args(arguments)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program} {arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[test]
#[ignore = "requires sudo, nft, iproute2, util-linux and /dev/net/tun; runs only inside disposable namespaces"]
fn managed_kernel_capture_and_cleanup() -> io::Result<()> {
    const PARENT: &str = "BLAZECORE_MANAGED_PARENT_NETNS";
    const MOUNT: &str = "BLAZECORE_MANAGED_PARENT_MOUNTNS";
    const AUTO_H3: &str = "BLAZECORE_MANAGED_AUTO_H3";
    let auto_h3 = std::env::var(AUTO_H3).as_deref() == Ok("1");
    let namespace = std::fs::read_link("/proc/self/ns/net")?;
    if std::env::var_os("BLAZECORE_ORPHAN_HELPER").is_some() {
        assert_ne!(namespace.as_os_str(), std::env::var_os(PARENT).unwrap());
        return tokio::runtime::Builder::new_current_thread().enable_all().build()?
            .block_on(async {
                let resources = crate::resources::test_support::new_scope(Default::default());
                let mut session = Session::prepare(spec(false), &resources).await?;
                session.prepare_network().await?;
                let batch = serde_json::to_vec(&nft::replace(
                    &session.record.table(), session.firewall_policy(true),
                ))?;
                command::run(session.journal.lease(), "/bin/sh", &["-c",
                    "cat > /run/helper.batch; echo $$ > /run/helper.pid; kill -STOP $$; exec nft -j -f /run/helper.batch"], &batch).await?;
                Ok(())
            });
    }
    if let Some(config) = std::env::var_os("BLAZECORE_MANAGED_PROCESS_CONFIG") {
        assert_ne!(namespace.as_os_str(), std::env::var_os(PARENT).unwrap());
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(crate::process::run(
                vec![config.to_string_lossy().into_owned()],
                false,
                true,
                crate::thread_util::WorkerCount::STANDALONE,
                crate::xhttp::browser::Dialer::Native,
            ));
    }
    if std::env::var_os("BLAZECORE_RESOLVED_FOREIGN").is_some() {
        assert_ne!(namespace.as_os_str(), std::env::var_os(PARENT).unwrap());
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let mut spec = spec(true);
                spec.auto_dns = true;
                let resources = crate::resources::test_support::new_scope(Default::default());
                let mut session = Session::prepare(spec, &resources).await?;
                assert!(session.resolved.is_none());
                session.prepare_network().await?;
                assert_eq!(session.record.ifindex, Some(3));
                session.activate().await?;
                assert!(!session.record.dns_pending);
                session.deactivate().await?;
                session.record.dns_pending = true;
                session.journal.save(&session.record)?;
                let retained = session.ingress().unwrap();
                drop(session);
                cleanup().await?;
                assert!(Journal::lock()?.load()?.is_none());
                let links: serde_json::Value =
                    serde_json::from_str(&run("ip", &["-j", "link", "show"])?)?;
                assert!(
                    !links
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|link| link["ifname"] == "blazecore0")
                );
                drop(retained);
                Ok(())
            });
    }
    if let Some(parent) = std::env::var_os(PARENT) {
        assert_ne!(
            namespace.as_os_str(),
            parent,
            "refusing to alter host networking"
        );
        assert_ne!(
            std::fs::read_link("/proc/self/ns/mnt")?.as_os_str(),
            std::env::var_os(MOUNT).unwrap()
        );
        let links: serde_json::Value = serde_json::from_str(&run("ip", &["-j", "link", "show"])?)?;
        assert_eq!(links.as_array().unwrap().len(), 1);
        assert_eq!(links[0]["ifname"], "lo");
        run(
            "mount",
            &["-t", "tmpfs", "-o", "size=16m,mode=755", "tmpfs", "/run"],
        )?;
        run("ip", &["link", "set", "lo", "up"])?;
        run("ip", &["netns", "add", "peer"])?;
        run(
            "ip",
            &[
                "link", "add", "native0", "type", "veth", "peer", "name", "remote0",
            ],
        )?;
        run("ip", &["link", "set", "remote0", "netns", "peer"])?;
        run("ip", &["link", "set", "native0", "up"])?;
        run("ip", &["addr", "add", "192.0.2.1/24", "dev", "native0"])?;
        run(
            "ip",
            &[
                "-6",
                "addr",
                "add",
                "fd00:1::1/64",
                "dev",
                "native0",
                "nodad",
            ],
        )?;
        run("ip", &["route", "add", "default", "via", "192.0.2.2"])?;
        run("ip", &["-6", "route", "add", "default", "via", "fd00:1::2"])?;
        for arguments in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", "remote0", "up"],
            vec!["addr", "add", "192.0.2.2/24", "dev", "remote0"],
            vec![
                "-6",
                "addr",
                "add",
                "fd00:1::2/64",
                "dev",
                "remote0",
                "nodad",
            ],
            vec!["addr", "add", "198.51.100.2/32", "dev", "lo"],
            vec!["-6", "addr", "add", "fd00:2::2/128", "dev", "lo", "nodad"],
        ] {
            let mut args = vec!["-n", "peer"];
            args.extend(arguments);
            run("ip", &args)?;
        }
        if auto_h3 {
            return tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(outbound_profile::automatic_http3());
        }
        let disabled = std::env::var("BLAZECORE_MANAGED_IPV6_DEFAULT_DISABLED").unwrap();
        std::fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6", disabled)?;
        let loopback_disabled = std::env::var("BLAZECORE_MANAGED_IPV6_LOOPBACK_DISABLED").unwrap();
        std::fs::write(
            "/proc/sys/net/ipv6/conf/lo/disable_ipv6",
            &loopback_disabled,
        )?;
        if loopback_disabled == "1" {
            let addresses: serde_json::Value =
                serde_json::from_str(&run("ip", &["-6", "-j", "addr", "show", "lo"])?)?;
            assert!(
                addresses
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|link| link["addr_info"].as_array().unwrap().is_empty())
            );
        }
        let ipv6_settings = host_ipv6_settings()?;
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                readonly_ipv6_configuration().await?;
                owned_tun_ipv6_setting().await?;
                redirect_loopback_changes().await?;
                let missing =
                    std::env::var("BLAZECORE_MANAGED_IPV6_LOOPBACK_MISSING").unwrap() == "1";
                let nonlocal = std::fs::read_to_string("/proc/sys/net/ipv6/ip_nonlocal_bind")?;
                if missing {
                    std::fs::write("/proc/sys/net/ipv6/ip_nonlocal_bind", "1")?;
                    run("ip", &["-6", "addr", "del", "::1/128", "dev", "lo"])?;
                    drop(tokio::net::TcpListener::bind("[::1]:0").await?);
                }
                let mut daemons = resolved_fixture().await?;
                let result =
                    tokio::time::timeout(Duration::from_secs(90), kernel_capture()).await?;
                for child in &mut daemons {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
                if missing {
                    assert_eq!(
                        std::fs::read_to_string("/proc/sys/net/ipv6/ip_nonlocal_bind")?.trim(),
                        "1"
                    );
                    run(
                        "ip",
                        &["-6", "addr", "add", "::1/128", "dev", "lo", "nodad"],
                    )?;
                    std::fs::write("/proc/sys/net/ipv6/ip_nonlocal_bind", nonlocal)?;
                }
                assert_eq!(host_ipv6_settings()?, ipv6_settings);
                result
            });
    }
    for (disabled, loopback_disabled, missing) in [
        ("0", "0", "0"),
        ("1", "0", "0"),
        ("0", "1", "0"),
        ("1", "1", "0"),
        ("0", "0", "1"),
        ("1", "0", "1"),
    ] {
        let output = std::process::Command::new("sudo")
            .args([
                "-n",
                "--",
                "timeout",
                "--kill-after=5s",
                "120s",
                "unshare",
                "--net",
                "--mount",
                "--propagation",
                "private",
                "--pid",
                "--mount-proc",
                "--fork",
                "--kill-child",
                "--",
                "env",
            ])
            .arg(format!("{PARENT}={}", namespace.display()))
            .arg(format!(
                "BLAZECORE_MANAGED_IPV6_DEFAULT_DISABLED={disabled}"
            ))
            .arg(format!(
                "BLAZECORE_MANAGED_IPV6_LOOPBACK_DISABLED={loopback_disabled}"
            ))
            .arg(format!("BLAZECORE_MANAGED_IPV6_LOOPBACK_MISSING={missing}"))
            .arg(format!(
                "{MOUNT}={}",
                std::fs::read_link("/proc/self/ns/mnt")?.display()
            ))
            .args(auto_h3.then(|| format!("{AUTO_H3}=1")))
            .args(
                std::env::var("BLAZECORE_RESOLVED_ROOT")
                    .ok()
                    .map(|root| format!("BLAZECORE_RESOLVED_ROOT={root}")),
            )
            .arg(std::env::current_exe()?)
            .args(KERNEL_TEST_ARGS)
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "managed kernel test failed (default.disable_ipv6={disabled}, lo.disable_ipv6={loopback_disabled}, missing ::1={missing}): {}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        if auto_h3 {
            print!("{stdout}");
            eprint!("{}", String::from_utf8_lossy(&output.stderr));
            return Ok(());
        }
    }
    Ok(())
}

fn host_ipv6_settings() -> io::Result<Vec<String>> {
    ["all", "default", "lo", "native0"]
        .map(|name| std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6")))
        .into_iter()
        .collect()
}

async fn readonly_ipv6_configuration() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    const DEFAULT: &str = "/proc/sys/net/ipv6/conf/default/disable_ipv6";
    let inherited = std::fs::read_to_string(DEFAULT)?;
    std::fs::write(DEFAULT, "0")?;
    let mut spec = spec(false);
    spec.addresses.retain(ipnetwork::IpNetwork::is_ipv6);
    spec.routes.retain(ipnetwork::IpNetwork::is_ipv6);
    let mut session = Session::prepare(spec, &resources).await?;
    run("mount", &["--bind", "/proc/sys", "/proc/sys"])?;
    run("mount", &["-o", "remount,bind,ro", "/proc/sys"])?;
    assert_eq!(
        std::fs::write(DEFAULT, "0").unwrap_err().raw_os_error(),
        Some(libc::EROFS),
    );
    let result = session.prepare_network().await;
    run("umount", &["/proc/sys"])?;
    std::fs::write(DEFAULT, inherited)?;
    result?;
    session.activate().await?;
    session.reconcile().await?;
    session.close().await?;
    Ok(())
}

async fn owned_tun_ipv6_setting() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let inherited = std::fs::read_to_string("/proc/sys/net/ipv6/conf/default/disable_ipv6")?;
    for ipv6 in [false, true] {
        let mut spec = spec(false);
        if !ipv6 {
            spec.addresses.retain(ipnetwork::IpNetwork::is_ipv4);
            spec.routes.retain(ipnetwork::IpNetwork::is_ipv4);
        }
        let mut session = Session::prepare(spec, &resources).await?;
        session.prepare_network().await?;
        assert_eq!(
            std::fs::read_to_string("/proc/sys/net/ipv6/conf/blazecore0/disable_ipv6")?.trim(),
            if ipv6 { "0" } else { inherited.trim() },
        );
        session.close().await?;
        assert!(!std::path::Path::new("/proc/sys/net/ipv6/conf/blazecore0").exists());
    }
    Ok(())
}

async fn prepared_session(
    spec: Spec,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<Session> {
    let mut session = Session::prepare(spec, resources).await?;
    session.prepare_network().await?;
    Ok(session)
}

async fn active_session(
    spec: Spec,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<Session> {
    let mut session = prepared_session(spec, resources).await?;
    session.activate().await?;
    Ok(session)
}

async fn redirect_loopback_changes() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    const LOOPBACK: &str = "/proc/sys/net/ipv6/conf/lo/disable_ipv6";
    const NONLOCAL: &str = "/proc/sys/net/ipv6/ip_nonlocal_bind";
    const NONLOCAL4: &str = "/proc/sys/net/ipv4/ip_nonlocal_bind";
    let original = std::fs::read_to_string(LOOPBACK)?;
    let nonlocal = std::fs::read_to_string(NONLOCAL)?;
    let nonlocal4 = std::fs::read_to_string(NONLOCAL4)?;
    std::fs::write(NONLOCAL4, "1")?;
    for (change, active) in [
        ("disable", false),
        ("disable", true),
        ("remove", false),
        ("remove", true),
        ("down", false),
        ("down", true),
        ("remove4", false),
        ("remove4", true),
    ] {
        check_redirect_loopback_change(LOOPBACK, change, active, &resources).await?;
    }
    verify_ipv6_loopback_fallback(LOOPBACK, NONLOCAL, &resources).await?;
    let _session = verify_missing_ipv6_loopback(&resources).await?;
    std::fs::write(NONLOCAL, nonlocal)?;
    assert_eq!(std::fs::read_to_string(NONLOCAL4)?.trim(), "1");
    std::fs::write(NONLOCAL4, nonlocal4)?;
    std::fs::write(LOOPBACK, original)?;
    assert_no_owned_firewall()?;
    Ok(())
}

async fn check_redirect_loopback_change(
    loopback: &str,
    change: &str,
    active: bool,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    run("ip", &["link", "set", "lo", "up"])?;
    std::fs::write(loopback, "0")?;
    run(
        "ip",
        &["-6", "addr", "replace", "::1/128", "dev", "lo", "nodad"],
    )?;
    let mut session = prepared_session(spec(true), resources).await?;
    assert!(session.redirect_ports.iter().all(Option::is_some));
    if active {
        session.activate().await?;
    }
    apply_loopback_change(loopback, change).await?;
    assert_redirect_loopback_error(&mut session, change, active).await;
    session.close().await?;
    assert!(session.journal.load()?.is_none());
    assert_no_owned_firewall()?;
    if change == "remove4" {
        drop(session);
        verify_ipv4_loopback_fallback(resources).await?;
    }
    Ok(())
}

async fn assert_redirect_loopback_error(session: &mut Session, change: &str, active: bool) {
    let error = if active {
        session.reconcile().await.unwrap_err()
    } else {
        session.activate().await.unwrap_err()
    };
    assert!(
        error.to_string().contains("loopback is unavailable"),
        "{error}"
    );
    if change == "remove4" {
        assert!(error.to_string().starts_with("IPv4 loopback"), "{error}");
    }
}

async fn apply_loopback_change(loopback: &str, change: &str) -> io::Result<()> {
    match change {
        "disable" => std::fs::write(loopback, "1")?,
        "remove" => {
            run("ip", &["-6", "addr", "del", "::1/128", "dev", "lo"])?;
        }
        "down" => {
            run("ip", &["link", "set", "lo", "down"])?;
        }
        "remove4" => {
            run("ip", &["addr", "del", "127.0.0.1/8", "dev", "lo"])?;
            drop(tokio::net::TcpListener::bind("127.0.0.1:0").await?);
        }
        _ => unreachable!(),
    }
    Ok(())
}

async fn verify_ipv4_loopback_fallback(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let mut fallback = prepared_session(spec(true), resources).await?;
    assert!(fallback.redirect_ports[0].is_none() && fallback.redirect_ports[1].is_some());
    fallback.activate().await?;
    fallback.reconcile().await?;
    let counters = redirect_counts(&fallback).await?;
    assert!(counters[0].is_none() && counters[1].is_some());
    fallback.close().await?;
    run("ip", &["addr", "add", "127.0.0.1/8", "dev", "lo"])?;
    Ok(())
}

async fn verify_ipv6_loopback_fallback(
    loopback: &str,
    nonlocal: &str,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    run("ip", &["link", "set", "lo", "up"])?;
    std::fs::write(loopback, "1")?;
    std::fs::write(nonlocal, "1")?;
    drop(tokio::net::TcpListener::bind("[::1]:0").await?);
    let mut session = prepared_session(spec(true), resources).await?;
    let ports = session.redirect_ports;
    assert!(ports[0].is_some() && ports[1].is_none());
    std::fs::write(loopback, "0")?;
    session.activate().await?;
    session.reconcile().await?;
    assert_eq!(
        session.redirect_ports, ports,
        "fallback remains fixed until restart"
    );
    session.close().await?;
    drop(session);
    std::fs::write(nonlocal, "0")?;
    Ok(())
}

async fn verify_missing_ipv6_loopback(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<Session> {
    run("ip", &["-6", "addr", "del", "::1/128", "dev", "lo"])?;
    let error = tokio::net::TcpListener::bind("[::1]:0").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    let mut session = prepared_session(spec(true), resources).await?;
    assert!(session.redirect_ports[0].is_some() && session.redirect_ports[1].is_none());
    session.activate().await?;
    session.reconcile().await?;
    session.close().await?;
    run(
        "ip",
        &["-6", "addr", "add", "::1/128", "dev", "lo", "nodad"],
    )?;
    Ok(session)
}

async fn kernel_capture() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    install_strict_rpf()?;
    let (port, tcp_echo, udp_echo) = start_kernel_echo().await?;
    fallback::proxy_delivery().await?;
    for redirect in [false, true] {
        check_kernel_capture_mode(redirect, port, &resources).await?;
    }
    check_managed_delivery_matrix(port).await?;
    orphan_helper_recovery().await?;
    preflight_failures().await?;
    ownership_failures().await?;
    route_ownership_failures().await?;
    interception_validation().await?;
    if std::env::var_os("BLAZECORE_RESOLVED_ROOT").is_some() {
        check_resolved_matrix().await?;
    }
    drop((tcp_echo, udp_echo));
    Ok(())
}

fn install_strict_rpf() -> io::Result<()> {
    run("nft", &["add", "table", "inet", "strict_rpf"])?;
    run(
        "nft",
        &[
            "add",
            "chain",
            "inet",
            "strict_rpf",
            "prerouting",
            "{ type filter hook prerouting priority -150; }",
        ],
    )?;
    run(
        "nft",
        &[
            "add",
            "rule",
            "inet",
            "strict_rpf",
            "prerouting",
            "meta",
            "nfproto",
            "ipv6",
            "fib",
            "saddr",
            ".",
            "mark",
            ".",
            "iif",
            "oif",
            "missing",
            "counter",
            "drop",
        ],
    )?;
    Ok(())
}

async fn start_kernel_echo() -> io::Result<(u16, AbortOnDropHandle<()>, AbortOnDropHandle<()>)> {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = tcp.local_addr()?.port();
    let udp = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    let tcp_echo = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            connections.spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    }));
    let udp_echo = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut packet = [0; 4096];
        loop {
            let (length, peer) = udp.recv_from(&mut packet).await.unwrap();
            udp.send_to(&packet[..length], peer).await.unwrap();
        }
    }));
    Ok((port, tcp_echo, udp_echo))
}

async fn check_kernel_capture_mode(
    redirect: bool,
    port: u16,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let mut native_dns = native_dns_connections().await?;
    if !redirect {
        install_native_tracker()?;
    }
    native_dns.extend(native_dns_connections().await?);
    let unreplied = native_unreplied_udp().await?;
    let (config, spec) = capture_configuration(redirect, port)?;
    let mut session = prepared_session(spec, resources).await?;
    let (ingress, resolver, mut tasks) =
        start_kernel_capture(&mut session, &config, redirect, resources).await?;
    check_existing_capture_flows(&session, redirect, &unreplied, &mut native_dns).await?;
    check_loopback_redirect_ports(&session).await?;
    check_captured_echo_flows(port).await?;
    restart_limited_capture(
        &mut session,
        &config,
        &ingress,
        resolver,
        &mut tasks,
        resources,
        port,
    )
    .await?;
    close_kernel_capture(&mut session, &mut tasks).await?;
    drop(ingress);
    drop(session);
    assert_kernel_capture_removed().await
}

fn install_native_tracker() -> io::Result<()> {
    run("nft", &["add", "table", "inet", "native_tracker"])?;
    run(
        "nft",
        &[
            "add",
            "chain",
            "inet",
            "native_tracker",
            "output",
            "{ type filter hook output priority -200; }",
        ],
    )?;
    run(
        "nft",
        &[
            "add",
            "rule",
            "inet",
            "native_tracker",
            "output",
            "ct",
            "state",
            "established",
            "counter",
        ],
    )?;
    Ok(())
}

fn capture_configuration(
    redirect: bool,
    port: u16,
) -> io::Result<(crate::config::ResolvedTunConfig, Spec)> {
    let mut config = serde_json::to_value(configuration(redirect))?;
    config["dns_hijack"] = json!(true);
    config["rules"] = json!([
        {"masks":["10.233.0.0/30", "fd73::/126"], "action":"allow"},
        {"masks":["0.0.0.0/0", "::/0"], "action":"allow", "override_address":format!("127.0.0.1:{port}")}
    ]);
    validated_configuration(serde_json::from_value(config)?)
}

async fn start_kernel_capture(
    session: &mut Session,
    config: &crate::config::ResolvedTunConfig,
    redirect: bool,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<(
    Arc<Ingress>,
    Arc<dyn crate::resolver::Resolver>,
    Vec<TunTask>,
)> {
    assert_eq!(session.redirect_ports[0].is_some(), redirect);
    assert_eq!(
        session.redirect_ports[1].is_some(),
        redirect
            && std::env::var("BLAZECORE_MANAGED_IPV6_LOOPBACK_MISSING").unwrap() != "1"
            && std::fs::read_to_string("/proc/sys/net/ipv6/conf/lo/disable_ipv6")?.trim() == "0",
    );
    let ingress = session.ingress().unwrap();
    let resolver: Arc<dyn crate::resolver::Resolver> =
        Arc::new(crate::resolver::NativeResolver::new());
    if !redirect {
        let uncompiled = uncompiled_redirect_configuration();
        assert!(
            ingress
                .start_redirects(&uncompiled, resolver.clone(), None, resources)?
                .is_empty()
        );
    }
    let admission = Ingress::tcp_admission(config);
    let mut tasks = Vec::new();
    ingress
        .start(config, resolver.clone(), admission, &mut tasks, resources)
        .await?;
    quiescent_capture_rejected(session).await?;
    if let Err(error) = session.activate().await {
        eprintln!("rules: {}", run("ip", &["-j", "rule", "show"])?);
        eprintln!("firewall: {}", run("nft", &["-j", "list", "ruleset"])?);
        return Err(error);
    }
    Ok((ingress, resolver, tasks))
}

async fn check_existing_capture_flows(
    session: &Session,
    redirect: bool,
    unreplied: &[(tokio::net::UdpSocket, tokio::net::UdpSocket)],
    native_dns: &mut [(tokio::net::TcpStream, tokio::net::TcpStream)],
) -> io::Result<()> {
    dns_ready(&session.record).await?;
    invalid_tcp_rejected()?;
    native_services(session)
        .await
        .map_err(|error| io::Error::other(format!("native services: {error}")))?;
    for (client, peer) in unreplied {
        client.send(b"still-native").await?;
        let mut bytes = [0; 128];
        let length = tokio::time::timeout(Duration::from_secs(3), peer.recv(&mut bytes)).await??;
        assert_eq!(&bytes[..length], b"still-native");
    }
    device_bound_connections(session).await.map_err(|error| {
        io::Error::other(format!("device-bound TCP (redirect={redirect}): {error}"))
    })?;
    for (client, server) in native_dns {
        exchange_native_dns(client, server)
            .await
            .map_err(|error| io::Error::other(format!("established DNS: {error}")))?;
    }
    tun_subnet_rejected(session).await?;
    Ok(())
}

async fn check_loopback_redirect_ports(session: &Session) -> io::Result<()> {
    for (ipv6, port) in session.redirect_ports.iter().enumerate() {
        if let Some(port) = port {
            let address = std::net::SocketAddr::new(
                if ipv6 == 0 { "127.0.0.1" } else { "::1" }.parse().unwrap(),
                *port,
            );
            assert!(!matches!(
                tokio::time::timeout(
                    Duration::from_millis(100),
                    tokio::net::TcpStream::connect(address)
                )
                .await,
                Ok(Ok(_))
            ));
        }
    }
    Ok(())
}

async fn check_captured_echo_flows(port: u16) -> io::Result<()> {
    for (source, destination) in [("192.0.2.1", "198.51.100.2"), ("fd00:1::1", "fd00:2::2")] {
        let source: std::net::IpAddr = source.parse().unwrap();
        let target = std::net::SocketAddr::new(destination.parse().unwrap(), port);
        for bound in [false, true] {
            check_captured_echo(source, target, bound).await?;
        }
    }
    Ok(())
}

async fn check_captured_echo(
    source: std::net::IpAddr,
    target: std::net::SocketAddr,
    bound: bool,
) -> io::Result<()> {
    let bind = std::net::SocketAddr::new(
        if bound {
            source
        } else if source.is_ipv4() {
            "0.0.0.0".parse().unwrap()
        } else {
            "::".parse().unwrap()
        },
        0,
    );
    let _udp = check_captured_udp_echo(bind, target).await?;
    check_captured_tcp_echo(bind, target, bound).await
}

async fn check_captured_udp_echo(
    bind: std::net::SocketAddr,
    target: std::net::SocketAddr,
) -> io::Result<tokio::net::UdpSocket> {
    let socket = tokio::net::UdpSocket::bind(bind).await?;
    socket.send_to(b"captured-udp", target).await?;
    let mut bytes = [0; 128];
    let (length, peer) =
        tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut bytes)).await??;
    assert_eq!(peer, target);
    assert_eq!(&bytes[..length], b"captured-udp");
    Ok(socket)
}

async fn check_captured_tcp_echo(
    bind: std::net::SocketAddr,
    target: std::net::SocketAddr,
    bound: bool,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = if bind.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    if bound {
        socket.bind(bind)?;
    }
    let mut stream = tokio::time::timeout(Duration::from_secs(3), socket.connect(target)).await??;
    stream.write_all(b"captured-tcp").await?;
    let mut answer = [0; 12];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut answer)).await??;
    assert_eq!(&answer, b"captured-tcp");
    Ok(())
}

async fn restart_limited_capture(
    session: &mut Session,
    config: &crate::config::ResolvedTunConfig,
    ingress: &Ingress,
    resolver: Arc<dyn crate::resolver::Resolver>,
    tasks: &mut Vec<TunTask>,
    resources: &Arc<crate::resources::ResourceScope>,
    port: u16,
) -> io::Result<()> {
    session.reconcile().await?;
    let index = session.record.ifindex;
    session.validate(&[crate::config::ResolvedConfig::TunServer(config.clone())])?;
    let mut changed = config.clone();
    changed.mtu += 1;
    assert!(
        session
            .validate(&[crate::config::ResolvedConfig::TunServer(changed)])
            .is_err()
    );
    stop_fixture_tasks(tasks).await;
    assert_eq!(session.record.ifindex, index);
    let mut limited = config.clone();
    limited.resource_limits.max_tcp_connections = Some(1);
    let admission = Ingress::tcp_admission(&limited);
    ingress
        .start(&limited, resolver, admission.clone(), tasks, resources)
        .await?;
    if session.record.spec.redirect {
        redirect_dual_stack_limit(port, session, admission.as_ref().unwrap()).await?;
    }
    session.reconcile().await?;
    Ok(())
}

async fn close_kernel_capture(session: &mut Session, tasks: &mut Vec<TunTask>) -> io::Result<()> {
    session.deactivate().await?;
    stop_fixture_tasks(tasks).await;
    session.close().await?;
    assert_no_owned_firewall()
}

async fn assert_kernel_capture_removed() -> io::Result<()> {
    let (connection, handle, _) = rtnetlink::new_connection().map_err(io::Error::other)?;
    let _connection = AbortOnDropHandle::new(tokio::spawn(connection));
    assert!(routes::link(&handle, "blazecore0").await?.is_none());
    for ipv6 in [false, true] {
        assert!(!routes::rules(&handle, ipv6).await?.iter().any(|rule| {
            rule.attributes
                .contains(&rtnetlink::packet_route::rule::RuleAttribute::Priority(
                    12000,
                ))
        }));
    }
    Ok(())
}

async fn check_managed_delivery_matrix(port: u16) -> io::Result<()> {
    for redirect in [false, true] {
        for ipv6 in [false, true] {
            managed_dns_egress(redirect, ipv6).await.map_err(|error| {
                io::Error::other(format!(
                    "managed DNS (redirect={redirect}, ipv6={ipv6}): {error}"
                ))
            })?;
        }
        process_recovery(port, redirect).await.map_err(|error| {
            io::Error::other(format!(
                "managed process recovery (redirect={redirect}): {error}"
            ))
        })?;
    }
    Ok(())
}

async fn check_resolved_matrix() -> io::Result<()> {
    for redirect in [false, true] {
        for limit in [1, 2] {
            resolved_integration(limit, redirect).await?;
        }
    }
    resolved_foreign_namespace().await?;
    resolved_failures().await?;
    resolved_service_loss().await?;
    Ok(())
}

async fn interception_validation() -> io::Result<()> {
    let target = std::fs::canonicalize("/etc/resolv.conf")?;
    std::fs::write("/run/interception-resolv.conf", "nameserver 10.250.0.1\n")?;
    run(
        "mount",
        &[
            "--bind",
            "/run/interception-resolv.conf",
            target.to_str().unwrap(),
        ],
    )?;
    let mut configs = json!([
        {"dns_group":"fake", "dns_servers":"system", "fake_ip":true},
        {"device_name":"manual", "address":"10.250.0.1", "dns_hijack":true, "rules":"allow-all-direct"}
    ]);
    for fake in [false, true] {
        configs[0]["fake_ip"] = json!(fake);
        std::fs::write(
            "/run/interception-resolv.conf",
            format!(
                "nameserver {}\n",
                if fake { "198.18.0.2" } else { "10.250.0.1" }
            ),
        )?;
        let validated =
            crate::config::create_server_configs(serde_json::from_value(configs.clone())?)?;
        assert!(
            crate::dns::check_interception(
                &validated.configs,
                &validated.dns_groups,
                &crate::socket_util::EgressSockets::Standalone
            )
            .await
            .is_err()
        );
    }
    run("umount", &[target.to_str().unwrap()])?;
    Ok(())
}

async fn dns_ready(record: &journal::Record) -> io::Result<()> {
    use hickory_resolver::proto::op::{Message, MessageType, ResponseCode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // An empty question is rejected locally, without publishing fake answers or querying upstreams.
    let query = Message::query();
    let id = query.id;
    let query = query.to_vec().map_err(io::Error::other)?;
    for address in record.spec.dns_addresses()? {
        let endpoint = std::net::SocketAddr::new(address, 53);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let udp = tokio::net::UdpSocket::bind(if address.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            })
            .await?;
            udp.connect(endpoint).await?;
            let mut bytes = vec![0; 4096];
            let length = loop {
                udp.send(&query).await?;
                if let Ok(result) = tokio::time::timeout(
                    std::time::Duration::from_millis(200),
                    udp.recv(&mut bytes),
                )
                .await
                {
                    break result?;
                }
            };
            let check = |bytes: &[u8]| -> io::Result<()> {
                let response = Message::from_vec(bytes).map_err(io::Error::other)?;
                if response.message_type != MessageType::Response
                    || response.response_code != ResponseCode::FormErr
                    || response.id != id
                {
                    return Err(io::Error::other(
                        "unexpected managed DNS readiness response",
                    ));
                }
                Ok(())
            };
            check(&bytes[..length])?;
            let mut tcp = tokio::net::TcpStream::connect(endpoint).await?;
            tcp.write_u16(query.len() as u16).await?;
            tcp.write_all(&query).await?;
            let length = tcp.read_u16().await? as usize;
            bytes.resize(length, 0);
            tcp.read_exact(&mut bytes).await?;
            check(&bytes)?;
            tcp.shutdown().await?;
            if tcp.read(&mut [0]).await? != 0 {
                return Err(io::Error::other(
                    "unexpected trailing DNS readiness response",
                ));
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("managed DNS endpoint {endpoint} is not ready"),
            )
        })??;
    }
    Ok(())
}

async fn resolved_fixture() -> io::Result<Vec<tokio::process::Child>> {
    let Some(root) = std::env::var_os("BLAZECORE_RESOLVED_ROOT") else {
        return Ok(Vec::new());
    };
    let root = std::path::PathBuf::from(root);
    for name in ["passwd", "group"] {
        let original = format!("/etc/{name}");
        let mut contents = std::fs::read_to_string(&original)?;
        if !contents
            .lines()
            .any(|line| line.starts_with("systemd-resolve:"))
        {
            contents.push_str(if name == "passwd" {
                "systemd-resolve:x:60000:60000:Resolver:/:/usr/sbin/nologin\n"
            } else {
                "systemd-resolve:x:60000:\n"
            });
        }
        let copy = format!("/run/{name}");
        std::fs::write(&copy, contents)?;
        run("mount", &["--bind", &copy, &original])?;
    }
    std::fs::create_dir_all("/run/dbus")?;
    std::fs::create_dir_all("/run/systemd/resolved.conf.d")?;
    std::fs::create_dir_all("/run/systemd/resolve")?;
    run(
        "chown",
        &["systemd-resolve:systemd-resolve", "/run/systemd/resolve"],
    )?;
    std::fs::write(
        "/run/systemd/resolved.conf.d/zz-test.conf",
        "[Resolve]\nDNS=\nFallbackDNS=\nDNSOverTLS=yes\nDNSSEC=yes\nLLMNR=yes\nMulticastDNS=yes\n",
    )?;
    resolved_bus_policy(None)?;
    let bus = tokio::process::Command::new("dbus-daemon")
        .args(["--config-file=/run/managed-bus.conf", "--nofork"])
        .kill_on_drop(true)
        .spawn()?;
    tokio::time::timeout(Duration::from_secs(5), async {
        while tokio::net::UnixStream::connect("/run/dbus/system_bus_socket")
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    let resolver = tokio::process::Command::new(root.join("lib/systemd/systemd-resolved"))
        .kill_on_drop(true)
        .spawn()?;
    let journal = Journal::lock()?;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if resolved::Resolved::preflight(journal.lease()).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    Ok(vec![resolver, bus])
}

fn resolved_bus_policy(denied: Option<&str>) -> io::Result<()> {
    let deny = denied
        .map(|method| format!("<deny send_interface=\"org.freedesktop.resolve1.Manager\" send_member=\"{method}\"/>"))
        .unwrap_or_default();
    std::fs::write(
        "/run/managed-bus.conf",
        format!(
            "<busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><policy context=\"default\"><allow user=\"*\"/><allow own=\"*\"/><allow send_destination=\"*\"/><allow receive_sender=\"*\"/>{deny}</policy></busconfig>"
        ),
    )
}

fn reload_resolved_bus_policy(denied: Option<&str>) -> io::Result<()> {
    resolved_bus_policy(denied)?;
    run(
        "busctl",
        &[
            "--system",
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "ReloadConfig",
        ],
    )?;
    Ok(())
}

async fn resolved_failures() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for (denied, orphan) in [
        ("SetLinkDomains", false),
        ("RevertLink", false),
        ("RevertLink", true),
    ] {
        check_resolved_failure(denied, orphan, &resources).await?;
    }
    reload_resolved_bus_policy(None)
}

async fn check_resolved_failure(
    denied: &str,
    orphan: bool,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    reload_resolved_bus_policy(Some(denied))?;
    let mut spec = spec(true);
    spec.auto_dns = true;
    let mut session = Session::prepare(spec, resources).await?;
    assert!(session.resolved.is_some());
    session.prepare_network().await?;
    session.activate().await?;
    assert!(session.active);
    assert!(session.record.dns_pending);
    let index = session.record.ifindex.unwrap();
    let settings = resolved_link_settings(index)?;
    assert!(!settings["DNS"]["data"].as_array().unwrap().is_empty());
    if denied == "SetLinkDomains" {
        assert_eq!(settings["Domains"]["data"], json!([]));
    }
    session.reconcile().await?;
    let retained = session.ingress().unwrap();
    close_resolved_failure(session, orphan).await?;
    drop(retained);
    Ok(())
}

async fn close_resolved_failure(mut session: Session, orphan: bool) -> io::Result<()> {
    if orphan {
        drop(session);
        cleanup().await?;
    } else {
        session.close().await?;
        assert!(routes::link(&session.handle, "blazecore0").await?.is_none());
        assert!(session.journal.load()?.is_none());
        drop(session);
    }
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    let links: serde_json::Value = serde_json::from_str(&run("ip", &["-j", "link", "show"])?)?;
    assert!(
        !links
            .as_array()
            .unwrap()
            .iter()
            .any(|link| link["ifname"] == "blazecore0")
    );
    Ok(())
}

fn resolved_link_settings(index: u32) -> io::Result<serde_json::Value> {
    let link = run(
        "busctl",
        &[
            "--system",
            "--json=short",
            "call",
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
            "GetLink",
            "i",
            &index.to_string(),
        ],
    )?;
    let link: serde_json::Value = serde_json::from_str(&link)?;
    let settings = run(
        "busctl",
        &[
            "--system",
            "--json=short",
            "call",
            "org.freedesktop.resolve1",
            link["data"][0].as_str().unwrap(),
            "org.freedesktop.DBus.Properties",
            "GetAll",
            "s",
            "org.freedesktop.resolve1.Link",
        ],
    )?;
    let mut settings: serde_json::Value = serde_json::from_str(&settings)?;
    Ok(settings["data"][0].take())
}

async fn resolved_service_loss() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut spec = spec(true);
    spec.auto_dns = true;
    let mut session = Session::prepare(spec.clone(), &resources).await?;
    assert!(session.resolved.is_some());
    session.prepare_network().await?;
    session.activate().await?;
    stop_resolved_service(&session).await?;
    session.reconcile().await?;
    session.close().await?;
    assert!(session.journal.load()?.is_none());
    drop(session);
    let mut session = Session::prepare(spec, &resources).await?;
    assert!(session.resolved.is_none());
    session.prepare_network().await?;
    session.activate().await?;
    session.close().await?;
    assert!(session.journal.load()?.is_none());
    Ok(())
}

async fn stop_resolved_service(session: &Session) -> io::Result<()> {
    let credentials: serde_json::Value = serde_json::from_str(&run(
        "busctl",
        &[
            "--system",
            "--json=short",
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetConnectionUnixProcessID",
            "s",
            "org.freedesktop.resolve1",
        ],
    )?)?;
    let pid = credentials["data"][0].as_u64().unwrap() as i32;
    assert!(pid > 1);
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    tokio::time::timeout(Duration::from_secs(5), async {
        while resolved_link_settings(session.record.ifindex.unwrap()).is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

async fn resolved_foreign_namespace() -> io::Result<()> {
    let native: serde_json::Value =
        serde_json::from_str(&run("ip", &["-j", "link", "show", "native0"])?)?;
    assert_eq!(native[0]["ifindex"], 3);
    for (family, gateway) in [("-4", "192.0.2.1"), ("-6", "fd00:1::1")] {
        run(
            "ip",
            &[
                "-n", "peer", family, "route", "add", "default", "via", gateway,
            ],
        )?;
    }
    run(
        "busctl",
        &[
            "--system",
            "call",
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
            "SetLinkLLMNR",
            "is",
            "3",
            "no",
        ],
    )?;
    let before = resolved_link_settings(3)?;
    assert_eq!(before["DNS"]["data"], json!([]));
    assert_eq!(before["Domains"]["data"], json!([]));
    let output = tokio::process::Command::new("ip")
        .args(["netns", "exec", "peer"])
        .arg(std::env::current_exe()?)
        .args(KERNEL_TEST_ARGS)
        .env("BLAZECORE_RESOLVED_FOREIGN", "1")
        .kill_on_drop(true)
        .output()
        .await?;
    blazecore_test_support::isolated::assert_one_test_passed(&output);
    assert_eq!(resolved_link_settings(3)?, before);
    Ok(())
}

type DnsTranscript = Arc<parking_lot::Mutex<Vec<(String, bool)>>>;

async fn managed_dns_egress(redirect: bool, ipv6: bool) -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let remote: std::net::IpAddr = if ipv6 { "fd00:2::2" } else { "198.51.100.2" }
        .parse()
        .unwrap();
    let target: std::net::IpAddr = if ipv6 { "fd00:2::3" } else { "198.51.100.3" }
        .parse()
        .unwrap();
    let dns_target: std::net::IpAddr = if ipv6 { "fd00:2::53" } else { "198.51.100.53" }
        .parse()
        .unwrap();
    let (port, observed, _dns, _echo) = start_managed_dns_peer(remote).await?;
    let hostname = format!("bootstrap-{redirect}-{ipv6}.test");
    let (config, spec) = managed_dns_configuration(redirect, remote, target, &hostname, port)?;
    let mut session = prepared_session(spec, &resources).await?;
    let (_registry, mut tasks) = start_managed_dns_capture(&session, &config, &resources).await?;
    session.activate().await?;
    check_managed_bootstrap(target, port, &hostname, &observed).await?;
    check_managed_dns_modes(&session, redirect, ipv6, dns_target, &observed).await?;
    session.deactivate().await?;
    stop_fixture_tasks(&mut tasks).await;
    session.close().await?;
    Ok(())
}

async fn start_managed_dns_peer(
    remote: std::net::IpAddr,
) -> io::Result<(
    u16,
    DnsTranscript,
    AbortOnDropHandle<()>,
    AbortOnDropHandle<()>,
)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (udp, tcp, echo) = in_peer(move || {
        let udp = std::net::UdpSocket::bind((remote, 53))?;
        let tcp = std::net::TcpListener::bind((remote, 53))?;
        let echo = std::net::TcpListener::bind((remote, 0))?;
        udp.set_nonblocking(true)?;
        tcp.set_nonblocking(true)?;
        echo.set_nonblocking(true)?;
        Ok((udp, tcp, echo))
    })?;
    let udp = tokio::net::UdpSocket::from_std(udp)?;
    let tcp = tokio::net::TcpListener::from_std(tcp)?;
    let echo = tokio::net::TcpListener::from_std(echo)?;
    let port = echo.local_addr()?.port();
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let dns = spawn_managed_dns_peer(udp, tcp, remote, observed.clone());
    let echo = AbortOnDropHandle::new(tokio::spawn(async move {
        let (mut stream, _) = echo.accept().await.unwrap();
        let mut bytes = [0; 9];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"bootstrap");
        stream.write_all(&bytes).await.unwrap();
    }));
    Ok((port, observed, dns, echo))
}

fn managed_dns_reply(
    bytes: &[u8],
    tcp: bool,
    remote: std::net::IpAddr,
    transcript: &DnsTranscript,
) -> io::Result<Vec<u8>> {
    use hickory_resolver::proto::{
        op::Message,
        rr::{RData, Record, RecordType, rdata},
    };
    let mut reply = Message::from_vec(bytes)
        .map_err(io::Error::other)?
        .into_response();
    let query = reply.queries[0].clone();
    let name = query.name().to_ascii();
    transcript.lock().push((name.clone(), tcp));
    if !tcp && !name.starts_with("udp-only-") {
        reply.metadata.truncation = true;
    } else {
        let data = match (query.query_type(), remote) {
            (RecordType::A, std::net::IpAddr::V4(address)) => Some(RData::A(rdata::A(address))),
            (RecordType::AAAA, std::net::IpAddr::V6(address)) => {
                Some(RData::AAAA(rdata::AAAA(address)))
            }
            (RecordType::TXT, _) => Some(RData::TXT(rdata::TXT::new(vec![
                if tcp { "tcp-only" } else { "udp-only" }.into(),
            ]))),
            _ => None,
        };
        if let Some(data) = data {
            reply.add_answer(Record::from_rdata(query.name().clone(), 0, data));
        }
    }
    reply.to_vec().map_err(io::Error::other)
}

fn spawn_managed_dns_peer(
    udp: tokio::net::UdpSocket,
    tcp: tokio::net::TcpListener,
    remote: std::net::IpAddr,
    observed: DnsTranscript,
) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        let mut bytes = [0; 4096];
        loop {
            tokio::select! {
                _packet = udp.recv_from(&mut bytes) => {
                    let (length, peer) = _packet.unwrap();
                    let answer = managed_dns_reply(&bytes[..length], false, remote, &observed).unwrap();
                    udp.send_to(&answer, peer).await.unwrap();
                }
                _connection = tcp.accept() => {
                    let (stream, _) = _connection.unwrap();
                    connections.spawn(serve_managed_dns_tcp(stream, remote, observed.clone()));
                }
                _result = connections.join_next(), if !connections.is_empty() => {
                    _result.unwrap().unwrap();
                }
            }
        }
    }))
}

async fn serve_managed_dns_tcp(
    mut stream: tokio::net::TcpStream,
    remote: std::net::IpAddr,
    observed: DnsTranscript,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    while let Ok(length) = stream.read_u16().await {
        let mut request = vec![0; usize::from(length)];
        stream.read_exact(&mut request).await.unwrap();
        let response = managed_dns_reply(&request, true, remote, &observed).unwrap();
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
    }
}

fn managed_dns_configuration(
    redirect: bool,
    remote: std::net::IpAddr,
    target: std::net::IpAddr,
    hostname: &str,
    port: u16,
) -> io::Result<(crate::config::ResolvedTunConfig, Spec)> {
    let mut config = serde_json::to_value(configuration(redirect))?;
    config["dns_hijack"] = json!(true);
    config["bootstrap_dns"] = json!([std::net::SocketAddr::new(remote, 53).to_string()]);
    config["rules"] = json!([
        {"masks": [format!("{target}/{}", if target.is_ipv6() { 128 } else { 32 })], "action": "allow",
         "override_address": format!("{hostname}:{port}")},
        {"masks": ["0.0.0.0/0", "::/0"], "action": "allow"}
    ]);
    validated_configuration(serde_json::from_value(config)?)
}

async fn start_managed_dns_capture(
    session: &Session,
    config: &crate::config::ResolvedTunConfig,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<(crate::dns::DnsRegistry, Vec<TunTask>)> {
    let clock = Arc::default();
    let factory = crate::tcp::chain_builder::ClientTransportFactory::new(
        resources,
        crate::thread_util::WorkerCount::STANDALONE,
        &clock,
        session.egress(),
    );
    let mut registry = crate::dns::build_dns_registry_for_workers(
        Vec::new(),
        resources.limits(),
        None,
        crate::dns::TunProtection {
            endpoints: &[],
            protect_endpoints: false,
        },
        &factory,
    )
    .await?;
    let mut tasks = Vec::new();
    session
        .ingress()
        .unwrap()
        .start(
            config,
            registry.get_or_create_default(),
            Ingress::tcp_admission(config),
            &mut tasks,
            resources,
        )
        .await?;
    Ok((registry, tasks))
}

async fn check_managed_bootstrap(
    target: std::net::IpAddr,
    port: u16,
    hostname: &str,
    observed: &DnsTranscript,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = tokio::net::TcpStream::connect((target, port)).await?;
        stream.write_all(b"bootstrap").await?;
        let mut bytes = [0; 9];
        stream.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"bootstrap");
        Ok::<(), io::Error>(())
    })
    .await??;
    for tcp in [false, true] {
        let observed = observed.lock();
        assert!(
            observed.contains(&(format!("{hostname}."), tcp)),
            "{:?}",
            observed
        );
    }
    Ok(())
}

async fn check_managed_dns_modes(
    session: &Session,
    redirect: bool,
    ipv6: bool,
    dns_target: std::net::IpAddr,
    observed: &DnsTranscript,
) -> io::Result<()> {
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::{Name, RData, RecordType, rdata},
    };
    for (label, tcp_client, answer, transports) in [
        ("udp-only", false, "udp-only", vec![false]),
        ("fallback-udp", false, "tcp-only", vec![false, true]),
        ("fallback-tcp", true, "tcp-only", vec![false, true]),
    ] {
        let name = format!("{label}-{redirect}-{ipv6}.test.");
        let mut query = Message::query();
        query.metadata.id = 123;
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii(&name).unwrap(),
            RecordType::TXT,
        ));
        let request = query.to_vec().map_err(io::Error::other)?;
        let counts = redirect_counts(session).await?;
        let response = read_managed_dns_response(dns_target, tcp_client, &request).await?;
        let reply = Message::from_vec(&response).map_err(io::Error::other)?;
        assert_eq!(reply.metadata.id, query.metadata.id);
        assert_eq!(reply.queries, query.queries);
        assert!(!reply.metadata.truncation);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(
            reply.answers[0].data,
            RData::TXT(rdata::TXT::new(vec![answer.into()]))
        );
        let seen: Vec<_> = observed
            .lock()
            .iter()
            .filter(|(question, _)| question == &name)
            .map(|(_, tcp)| *tcp)
            .collect();
        assert_eq!(seen, transports);
        if tcp_client {
            check_managed_dns_redirect(session, ipv6, counts).await?;
        }
    }
    Ok(())
}

async fn read_managed_dns_response(
    dns_target: std::net::IpAddr,
    tcp_client: bool,
    request: &[u8],
) -> io::Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(5), async {
        if tcp_client {
            read_dns_tcp((dns_target, 53), request).await
        } else {
            let socket = tokio::net::UdpSocket::bind(if dns_target.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            })
            .await?;
            socket.send_to(request, (dns_target, 53)).await?;
            let mut bytes = [0; 4096];
            let (length, source) = socket.recv_from(&mut bytes).await?;
            assert_eq!(source, std::net::SocketAddr::new(dns_target, 53));
            Ok(bytes[..length].to_vec())
        }
    })
    .await?
}

async fn read_dns_tcp(
    target: impl tokio::net::ToSocketAddrs,
    request: &[u8],
) -> io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(target).await?;
    stream.write_u16(request.len() as u16).await?;
    stream.write_all(request).await?;
    let length = stream.read_u16().await?;
    let mut response = vec![0; usize::from(length)];
    stream.read_exact(&mut response).await?;
    Ok::<_, io::Error>(response)
}

async fn check_managed_dns_redirect(
    session: &Session,
    ipv6: bool,
    counts: [Option<u64>; 2],
) -> io::Result<()> {
    let family = usize::from(ipv6);
    let after = redirect_counts(session).await?;
    if session.redirect_ports[family].is_some() {
        assert!(after[family].unwrap() > counts[family].unwrap());
    } else {
        assert_eq!(
            after[family], None,
            "DNS fallback must have no REDIRECT rule"
        );
    }
    Ok(())
}

async fn resolved_integration(udp_limit: usize, redirect: bool) -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    use hickory_resolver::proto::{
        op::Message,
        rr::{RData, Record, rdata},
    };
    #[derive(Debug)]
    struct Answer;
    impl crate::resolver::Resolver for Answer {
        fn resolve_location(
            &self,
            _: &crate::address::NetLocation,
        ) -> crate::resolver::ResolveFuture {
            Box::pin(async { Err(io::Error::other("unexpected hostname bootstrap")) })
        }
        fn exchange(&self, request: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
            Box::pin(async move {
                let mut reply = Message::from_vec(&request)
                    .map_err(io::Error::other)?
                    .into_response();
                let texts = if reply.queries[0].name().to_ascii().starts_with("tcp") {
                    vec!["x".repeat(255); 8]
                } else {
                    vec!["real-answer".into()]
                };
                reply.add_answer(Record::from_rdata(
                    reply.queries[0].name().clone(),
                    60,
                    RData::TXT(rdata::TXT::new(texts)),
                ));
                reply.to_vec().map_err(io::Error::other)
            })
        }
    }
    let mut config = configuration(redirect);
    config.dns_hijack = Some(true);
    config.auto_dns = Some(true);
    if udp_limit == 1 {
        config.route_address = vec!["198.51.100.0/24".parse().unwrap()];
    }
    config.route_exclude_address = vec!["10.0.0.0/8".parse().unwrap(), "fc00::/7".parse().unwrap()];
    config.resource_limits.max_udp_destinations = Some(udp_limit);
    config.resource_limits.max_tcp_connections = Some(1);
    let (config, spec) = validated_configuration(config)?;
    let mut session = Session::prepare(spec, &resources).await?;
    session.prepare_network().await?;
    let ingress = session.ingress().unwrap();
    let admission = Ingress::tcp_admission(&config);
    let mut tasks = Vec::new();
    ingress
        .start(&config, Arc::new(Answer), admission, &mut tasks, &resources)
        .await?;
    session.activate().await?;
    let _response_socket = check_resolved_replies(udp_limit, redirect).await?;
    check_external_resolved_domain(&mut session).await?;
    session.deactivate().await?;
    stop_fixture_tasks(&mut tasks).await;
    session.close().await?;
    assert_no_owned_firewall()?;
    Ok(())
}

async fn check_resolved_replies(
    udp_limit: usize,
    redirect: bool,
) -> io::Result<tokio::net::UdpSocket> {
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::{Name, RData, RecordType, rdata},
    };
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii(format!("managed{udp_limit}-{redirect}.example.")).unwrap(),
        RecordType::TXT,
    ));
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    socket
        .send_to(&query.to_vec().unwrap(), "127.0.0.53:53")
        .await?;
    let mut bytes = [0; 4096];
    let (length, _) =
        tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut bytes)).await??;
    let reply = Message::from_vec(&bytes[..length]).map_err(io::Error::other)?;
    assert_eq!(reply.answers.len(), 1, "{reply:?}");
    assert_eq!(
        &reply.answers[0].data,
        &RData::TXT(rdata::TXT::new(vec!["real-answer".into()]))
    );
    if udp_limit == 2 {
        query.queries[0] = Query::query(
            Name::from_ascii(format!("tcp{udp_limit}-{redirect}.example.")).unwrap(),
            RecordType::TXT,
        );
        check_resolved_tcp_reply(query).await?;
    }
    Ok(socket)
}

async fn check_resolved_tcp_reply(query: hickory_resolver::proto::op::Message) -> io::Result<()> {
    use hickory_resolver::proto::{
        op::Message,
        rr::{RData, rdata},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let query = query.to_vec().map_err(io::Error::other)?;
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut tcp = tokio::net::TcpStream::connect("127.0.0.53:53").await?;
        tcp.write_u16(query.len() as u16).await?;
        tcp.write_all(&query).await?;
        let length = tcp.read_u16().await? as usize;
        let mut bytes = vec![0; length];
        tcp.read_exact(&mut bytes).await?;
        let reply = Message::from_vec(&bytes).map_err(io::Error::other)?;
        assert_eq!(reply.answers.len(), 1, "{reply:?}");
        assert_eq!(
            reply.answers[0].data,
            RData::TXT(rdata::TXT::new(vec!["x".repeat(255); 8]))
        );
        Ok::<_, io::Error>(())
    })
    .await?
}

async fn check_external_resolved_domain(session: &mut Session) -> io::Result<()> {
    let index = session.record.ifindex.unwrap();
    run(
        "busctl",
        &[
            "--system",
            "call",
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
            "SetLinkDomains",
            "ia(sb)",
            &index.to_string(),
            "1",
            "external.example",
            "true",
        ],
    )?;
    let changed = resolved_link_settings(index)?;
    assert_eq!(
        changed["Domains"]["data"],
        json!([["external.example", true]])
    );
    session.reconcile().await?;
    assert_eq!(resolved_link_settings(index)?, changed);
    Ok(())
}

async fn orphan_helper_recovery() -> io::Result<()> {
    let mut child = tokio::process::Command::new(std::env::current_exe()?)
        .env("BLAZECORE_ORPHAN_HELPER", "1")
        .args(KERNEL_TEST_ARGS)
        .kill_on_drop(true)
        .spawn()?;
    let pid: i32 = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(pid) = std::fs::read_to_string("/run/helper.pid")
                && let Ok(pid) = pid.trim().parse::<i32>()
            {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    child.kill().await?;
    child.wait().await?;
    assert!(
        cleanup().await.is_err(),
        "recovery raced a surviving helper"
    );
    assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(journal) = Journal::lock() {
                let record = journal.load().unwrap().unwrap();
                run("nft", &["list", "table", "inet", &record.table()]).unwrap();
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    Ok(())
}

async fn exchange_native_dns(
    client: &mut tokio::net::TcpStream,
    server: &mut tokio::net::TcpStream,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(3), async {
        client.write_all(b"native-dns").await?;
        let mut bytes = [0; 10];
        server.read_exact(&mut bytes).await?;
        server.write_all(&bytes).await?;
        client.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"native-dns");
        Ok::<_, io::Error>(())
    })
    .await?
}

async fn native_dns_connections() -> io::Result<Vec<(tokio::net::TcpStream, tokio::net::TcpStream)>>
{
    let mut streams = Vec::new();
    for ip in ["198.51.100.2", "fd00:2::2"] {
        let listener = in_peer(move || {
            let listener = std::net::TcpListener::bind((ip, 53))?;
            listener.set_nonblocking(true)?;
            Ok(listener)
        })?;
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let mut client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let (mut server, _) = listener.accept().await?;
        exchange_native_dns(&mut client, &mut server).await?;
        streams.push((client, server));
    }
    Ok(streams)
}

async fn quiescent_capture_rejected(session: &Session) -> io::Result<()> {
    for address in session.record.spec.dns_addresses()? {
        let socket = tokio::net::UdpSocket::bind(if address.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .await?;
        assert_eq!(
            socket
                .send_to(b"not-active", (address, 53))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied,
        );
    }
    let listing = firewall_listing(session).await?;
    let rules = listing["nftables"].as_array().unwrap();
    assert!(!rules.iter().any(|entry| {
        matches!(
            entry["rule"]["chain"].as_str(),
            Some("output" | "redirect" | "prerouting")
        )
    }));
    Ok(())
}

async fn tun_subnet_rejected(session: &Session) -> io::Result<()> {
    let descriptors = || std::fs::read_dir("/proc/self/fd").map(|entries| entries.count());
    let before = descriptors()?;
    for ip in session.record.spec.dns_addresses()? {
        let _udp = check_virtual_subnet_connections(ip).await?;
        check_protected_virtual_subnet(session, ip).await?;
    }
    assert!(
        descriptors()? <= before + 8,
        "TUN subnet traffic leaked descriptors"
    );
    let listing = firewall_listing(session).await?;
    let guard = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.get("rule"))
        .find(|rule| {
            rule["comment"]
                .as_str()
                .is_some_and(|s| s.ends_with(":recursive-egress"))
        })
        .unwrap();
    assert!(
        guard["expr"]
            .as_array()
            .unwrap()
            .iter()
            .any(|expr| expr["counter"]["packets"].as_u64().is_some_and(|n| n >= 6))
    );
    Ok(())
}

async fn check_virtual_subnet_connections(
    ip: std::net::IpAddr,
) -> io::Result<tokio::net::UdpSocket> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let udp =
        tokio::net::UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    for _ in 0..8 {
        udp.send_to(b"no-recursion", (ip, 9)).await?;
    }
    let connection = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect((ip, 80)),
    )
    .await?;
    match connection {
        Ok(mut stream) => {
            let _ = stream.write_all(b"no-recursion").await;
            let mut bytes = [0; 32];
            assert!(
                !matches!(tokio::time::timeout(Duration::from_secs(2), stream.read(&mut bytes)).await?, Ok(n) if n > 0)
            );
        }
        Err(error) => assert!(matches!(
            error.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
        )),
    }
    Ok(udp)
}

async fn check_protected_virtual_subnet(session: &Session, ip: std::net::IpAddr) -> io::Result<()> {
    let protected = session.egress().udp(ip.is_ipv6(), None)?;
    for port in [9, 53] {
        let _ = protected.send_to(b"guard", (ip, port)).await;
    }
    let dns_peer = std::net::SocketAddr::new(ip, 53);
    let Err(error) = session.egress().tcp_for(None, dns_peer) else {
        panic!("the egress policy accepted the virtual DNS peer");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    let protected = if ip.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    session
        .egress()
        .apply_mark(socket2::SockRef::from(&protected), None)?;
    assert!(
        !matches!(
            tokio::time::timeout(Duration::from_millis(100), protected.connect(dns_peer)).await,
            Ok(Ok(_))
        ),
        "bypass-marked TCP reached the virtual DNS peer",
    );
    Ok(())
}

fn invalid_tcp_rejected() -> io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};
    run("nft", &["add", "table", "inet", "invalid_probe"])?;
    for (name, hook, priority, selectors) in [
        ("invalid", "output", "-151", vec!["ct", "state", "invalid"]),
        ("native", "postrouting", "0", vec!["oifname", "native0"]),
    ] {
        run("nft", &["add", "counter", "inet", "invalid_probe", name])?;
        run(
            "nft",
            &[
                "add",
                "chain",
                "inet",
                "invalid_probe",
                name,
                &format!("{{ type filter hook {hook} priority {priority}; }}"),
            ],
        )?;
        let mut args = vec![
            "add",
            "rule",
            "inet",
            "invalid_probe",
            name,
            "tcp",
            "sport",
            "30001",
            "tcp",
            "dport",
            "30002",
        ];
        args.extend(selectors);
        args.extend(["counter", "name", name]);
        run("nft", &args)?;
    }
    for (index, (remote, builder)) in [
        (
            "198.51.100.2:0",
            etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 2], 64),
        ),
        (
            "[fd00:2::2]:0",
            etherparse::PacketBuilder::ipv6(
                "fd00:1::1".parse::<std::net::Ipv6Addr>().unwrap().octets(),
                "fd00:2::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
                64,
            ),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let remote: std::net::SocketAddr = remote.parse().unwrap();
        let raw = Socket::new(Domain::for_address(remote), Type::RAW, Some(Protocol::TCP))?;
        if remote.is_ipv4() {
            raw.set_header_included_v4(true)?;
        } else {
            raw.set_header_included_v6(true)?;
        }
        let mut packet = Vec::new();
        builder
            .tcp(30001, 30002, 1, 65535)
            .syn()
            .ack(1)
            .write(&mut packet, &[])
            .map_err(io::Error::other)?;
        // The foreign-marked control proves the invalid packet can leave over the native route.
        raw.set_mark(7)?;
        raw.send_to(&packet, &remote.into())?;
        raw.set_mark(0)?;
        if let Err(error) = raw.send_to(&packet, &remote.into()) {
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
        let listing: serde_json::Value = serde_json::from_str(&run(
            "nft",
            &["-j", "list", "table", "inet", "invalid_probe"],
        )?)?;
        for (name, expected) in [("invalid", 2 * (index + 1)), ("native", index + 1)] {
            let counter = listing["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|entry| entry.get("counter"))
                .find(|counter| counter["name"] == name)
                .unwrap();
            assert_eq!(counter["packets"], json!(expected), "{remote}: {name}");
        }
    }
    run("nft", &["delete", "table", "inet", "invalid_probe"])?;
    Ok(())
}

async fn redirect_dual_stack_limit(
    port: u16,
    session: &Session,
    admission: &tokio::sync::Semaphore,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let before = redirect_counts(session).await?;
    let mut first = tokio::net::TcpStream::connect(("198.51.100.2", port)).await?;
    first.write_all(b"one").await?;
    let mut bytes = [0; 3];
    tokio::time::timeout(Duration::from_secs(3), first.read_exact(&mut bytes)).await??;
    assert_eq!(&bytes, b"one");
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(("10.233.0.2", 53)),
        )
        .await
        .is_err(),
        "TUN admitted TCP while REDIRECT held the only permit",
    );
    verify_ipv6_tcp_waits_for_redirect(port, session, &mut bytes).await?;
    first.write_all(b"one").await?;
    tokio::time::timeout(Duration::from_secs(3), first.read_exact(&mut bytes)).await??;
    verify_redirect_counters(session, before).await?;
    close_limited_tcp(first, admission).await?;
    verify_redirect_waits_for_tun(port, admission, &mut bytes).await
}

async fn verify_ipv6_tcp_waits_for_redirect(
    port: u16,
    session: &Session,
    bytes: &mut [u8; 3],
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if session.redirect_ports[1].is_some() {
        let mut second = tokio::net::TcpStream::connect(("fd00:2::2", port)).await?;
        let _ = second.write_all(b"two").await;
        assert!(
            !matches!(tokio::time::timeout(Duration::from_secs(2), second.read(bytes)).await?, Ok(n) if n > 0),
            "{}",
            run(
                "nft",
                &["-j", "list", "table", "inet", &session.record.table()]
            )?
        );
    } else {
        assert!(
            tokio::time::timeout(
                Duration::from_millis(200),
                tokio::net::TcpStream::connect(("fd00:2::2", port)),
            )
            .await
            .is_err(),
            "IPv6 TUN admitted TCP while IPv4 REDIRECT held the only permit"
        );
    }
    Ok(())
}

async fn verify_redirect_counters(session: &Session, before: [Option<u64>; 2]) -> io::Result<()> {
    let after = redirect_counts(session).await?;
    for family in 0..2 {
        if session.redirect_ports[family].is_some() {
            assert!(
                after[family].unwrap() > before[family].unwrap(),
                "flow must traverse REDIRECT: {before:?} -> {after:?}"
            );
        } else {
            assert_eq!(after[family], None, "fallback must have no REDIRECT rule");
        }
    }
    Ok(())
}

async fn close_limited_tcp(
    stream: tokio::net::TcpStream,
    admission: &tokio::sync::Semaphore,
) -> io::Result<()> {
    socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO))?;
    drop(stream);
    drop(
        tokio::time::timeout(Duration::from_secs(3), admission.acquire())
            .await?
            .unwrap(),
    );
    Ok(())
}

async fn open_checked_tun_dns() -> io::Result<tokio::net::TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut dns = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(("fd73::2", 53)),
    )
    .await??;
    let query = hickory_resolver::proto::op::Message::query()
        .to_vec()
        .unwrap();
    dns.write_u16(query.len() as u16).await?;
    dns.write_all(&query).await?;
    let length = tokio::time::timeout(Duration::from_secs(3), dns.read_u16()).await??;
    let mut answer = vec![0; length as usize];
    dns.read_exact(&mut answer).await?;
    assert_eq!(
        hickory_resolver::proto::op::Message::from_vec(&answer)
            .unwrap()
            .response_code,
        hickory_resolver::proto::op::ResponseCode::FormErr,
    );
    Ok(dns)
}

async fn verify_redirect_waits_for_tun(
    port: u16,
    admission: &tokio::sync::Semaphore,
    bytes: &mut [u8; 3],
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dns = open_checked_tun_dns().await?;
    assert_eq!(admission.available_permits(), 0);
    let mut redirected = tokio::net::TcpStream::connect(("198.51.100.2", port)).await?;
    let _ = redirected.write_all(b"two").await;
    assert!(
        !matches!(tokio::time::timeout(Duration::from_secs(2), redirected.read(bytes)).await?, Ok(n) if n > 0),
        "REDIRECT admitted TCP while TUN held the only permit",
    );
    close_limited_tcp(dns, admission).await
}

async fn firewall_listing(session: &Session) -> io::Result<serde_json::Value> {
    let bytes = command::run(
        session.journal.lease(),
        &session.nft,
        &["-j", "list", "table", "inet", &session.record.table()],
        &[],
    )
    .await?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

async fn redirect_counts(session: &Session) -> io::Result<[Option<u64>; 2]> {
    let listing = firewall_listing(session).await?;
    let mut counts = [None; 2];
    for rule in listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.get("rule"))
    {
        if rule["chain"] != "redirect" {
            continue;
        }
        let expressions = rule["expr"].as_array().unwrap();
        let ipv6 = expressions
            .iter()
            .any(|expr| expr["match"]["left"]["rt"]["family"] == "ip6");
        counts[usize::from(ipv6)] = Some(
            expressions
                .iter()
                .find_map(|expr| expr["counter"]["packets"].as_u64())
                .unwrap(),
        );
    }
    Ok(counts)
}

async fn probe_process_capture(
    target: std::net::SocketAddr,
    expected: &[u8; 7],
) -> Result<(), (&'static str, io::Error)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let stage = |name| move |error| (name, error);
    let timeout = Duration::from_secs(3);
    let mut stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(target))
        .await
        .map_err(|error| ("TCP connect timeout", error.into()))?
        .map_err(stage("TCP connect"))?;
    stream
        .write_all(b"process")
        .await
        .map_err(stage("TCP write"))?;
    let mut bytes = [0; 7];
    tokio::time::timeout(timeout, stream.read_exact(&mut bytes))
        .await
        .map_err(|error| ("TCP read timeout", error.into()))?
        .map_err(stage("TCP read"))?;
    assert_eq!(&bytes, expected);

    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(stage("UDP bind"))?;
    socket
        .send_to(b"process", target)
        .await
        .map_err(stage("UDP send"))?;
    let (length, peer) = tokio::time::timeout(timeout, socket.recv_from(&mut bytes))
        .await
        .map_err(|error| ("UDP receive timeout", error.into()))?
        .map_err(stage("UDP receive"))?;
    assert_eq!(peer, target);
    assert_eq!(&bytes[..length], expected);
    Ok(())
}

async fn captured_process_traffic(
    child: &mut tokio::process::Child,
    phase: &str,
    shutdown_signal: libc::c_int,
    port: u16,
    expected: &[u8; 7],
) -> io::Result<()> {
    for destination in ["198.51.100.2", "fd00:2::2"] {
        let target = std::net::SocketAddr::new(destination.parse().unwrap(), port);
        for attempt in 1..=4 {
            if let Err((operation, error)) = probe_process_capture(target, expected).await {
                eprintln!(
                    "managed process capture failed: phase={phase}, shutdown_signal={shutdown_signal}, target={target}, attempt={attempt}, operation={operation}, child={:?}: {error}",
                    child.try_wait(),
                );
                eprintln!(
                    "managed nft counters and REDIRECT rules: {:?}",
                    process_capture_rules()
                );
                eprintln!(
                    "managed loopback listener ports: {:?}",
                    managed_loopback_listeners()
                );
                return Err(error);
            }
        }
    }
    Ok(())
}

fn process_capture_rules() -> io::Result<Vec<serde_json::Value>> {
    let ruleset: serde_json::Value =
        serde_json::from_str(&run("nft", &["-j", "list", "ruleset"])?)?;
    let entries = ruleset["nftables"]
        .as_array()
        .ok_or_else(|| io::Error::other("nft ruleset has no entries"))?;
    Ok(entries
        .iter()
        .filter_map(|entry| entry.get("rule"))
        .filter(|rule| {
            rule["table"]
                .as_str()
                .is_some_and(|table| table.starts_with("blazecore_"))
                && rule["expr"].as_array().is_some_and(|expressions| {
                    expressions.iter().any(|expression| {
                        expression.get("counter").is_some() || expression.get("redirect").is_some()
                    })
                })
        })
        .cloned()
        .collect())
}

fn managed_loopback_listeners() -> [io::Result<Vec<u16>>; 2] {
    // /proc/net/tcp{,6} prints the address as native-endian 32-bit words.
    let ipv4 = u32::from_ne_bytes(std::net::Ipv4Addr::LOCALHOST.octets());
    let ipv6_tail = u32::from_ne_bytes([0, 0, 0, 1]);
    [
        loopback_listeners("/proc/net/tcp", &format!("{ipv4:08X}")),
        loopback_listeners(
            "/proc/net/tcp6",
            &format!("{}{ipv6_tail:08X}", "0".repeat(24)),
        ),
    ]
}

fn loopback_listeners(path: &str, address: &str) -> io::Result<Vec<u16>> {
    Ok(std::fs::read_to_string(path)?
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace().skip(1);
            let (local_address, port) = fields.next()?.split_once(':')?;
            let state = fields.nth(1)?;
            if local_address == address && state == "0A" {
                u16::from_str_radix(port, 16).ok()
            } else {
                None
            }
        })
        .collect())
}

const PROCESS_TEST_CONFIG: &str = "/run/process-test.yaml";

async fn process_recovery(port: u16, redirect: bool) -> io::Result<()> {
    let mut config = serde_json::to_value(configuration(redirect))?;
    if std::env::var_os("BLAZECORE_RESOLVED_ROOT").is_some() {
        config["auto_dns"] = json!(true);
        config["dns_hijack"] = json!(true);
    }
    config["rules"] = json!([{"masks":["0.0.0.0/0", "::/0"], "action":"allow", "override_address":format!("127.0.0.1:{port}")}]);
    let (marker_address, _marker_tcp, _marker_udp) = start_process_recovery_marker().await?;
    let (connection, handle, _) = rtnetlink::new_connection().map_err(io::Error::other)?;
    let _connection = AbortOnDropHandle::new(tokio::spawn(connection));
    for shutdown_signal in [libc::SIGTERM, libc::SIGKILL] {
        check_process_recovery(
            &config,
            marker_address,
            &handle,
            port,
            redirect,
            shutdown_signal,
        )
        .await?;
    }
    Ok(())
}

async fn start_process_recovery_marker() -> io::Result<(
    std::net::SocketAddr,
    AbortOnDropHandle<()>,
    AbortOnDropHandle<()>,
)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let marker = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let marker_address = marker.local_addr()?;
    let marker_udp = tokio::net::UdpSocket::bind(marker_address).await?;
    let marker_tcp = AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            let (mut stream, _) = marker.accept().await.unwrap();
            let mut bytes = [0; 7];
            stream.read_exact(&mut bytes).await.unwrap();
            stream.write_all(b"changed").await.unwrap();
        }
    }));
    let marker_udp = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut bytes = [0; 128];
        loop {
            let (_, peer) = marker_udp.recv_from(&mut bytes).await.unwrap();
            marker_udp.send_to(b"changed", peer).await.unwrap();
        }
    }));
    Ok((marker_address, marker_tcp, marker_udp))
}

async fn check_process_recovery(
    config: &serde_json::Value,
    marker_address: std::net::SocketAddr,
    handle: &rtnetlink::Handle,
    port: u16,
    redirect: bool,
    shutdown_signal: libc::c_int,
) -> io::Result<()> {
    write_process_test_config(config)?;
    let mut process = RecoveryProcess::start(port, shutdown_signal).await?;
    let index = process_tun_index(handle).await?;
    let original_identity = process_identity()?;
    process
        .check_traffic("initial activation", b"process")
        .await?;
    process.reject_topology_reload(config).await?;
    let mut candidate = config.clone();
    candidate["rules"][0]["override_address"] = json!(marker_address.to_string());
    process
        .rollback_invalid_descriptor(&candidate, &original_identity)
        .await?;
    process
        .reload_routes(&candidate, &original_identity)
        .await?;
    process
        .restore_routes(config, &original_identity, handle, index)
        .await?;
    process
        .profile_reload(redirect, config, &original_identity)
        .await?;
    process.stop_and_recover(handle).await
}

fn write_process_test_config(config: &serde_json::Value) -> io::Result<()> {
    std::fs::write(
        PROCESS_TEST_CONFIG,
        serde_yaml::to_string(&vec![config]).map_err(io::Error::other)?,
    )
}

async fn wait_process_line(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    expected: &str,
) -> io::Result<()> {
    use tokio::io::AsyncBufReadExt;
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut line = String::new();
        let mut output = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).await? == 0 {
                return Err(io::Error::other(format!(
                    "process exited before {expected}; captured output:\n{}",
                    output.trim_end()
                )));
            }
            if line.contains(expected) {
                return Ok(());
            }
            if output.len().saturating_add(line.len()) <= 16 * 1024 {
                output.push_str(&line);
            }
        }
    })
    .await?
}

fn process_identity() -> io::Result<serde_json::Value> {
    let links: serde_json::Value =
        serde_json::from_str(&run("ip", &["-j", "link", "show", "blazecore0"])?)?;
    let tables: serde_json::Value = serde_json::from_str(&run("nft", &["-j", "list", "tables"])?)?;
    let tables: Vec<_> = tables["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["table"]["name"].as_str())
        .filter(|name| name.starts_with("blazecore_"))
        .collect();
    assert_eq!(tables.len(), 1);
    let firewall: serde_json::Value =
        serde_json::from_str(&run("nft", &["-j", "list", "table", "inet", tables[0]])?)?;
    let ports: Vec<_> = firewall["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["rule"]["expr"].as_array())
        .flatten()
        .filter_map(|expr| expr["redirect"]["port"].as_u64())
        .collect();
    Ok(
        json!({"ifindex": links[0]["ifindex"], "alias": links[0]["ifalias"],
        "table": tables[0], "ports": ports}),
    )
}

async fn process_tun_index(handle: &rtnetlink::Handle) -> io::Result<u32> {
    Ok(routes::link(handle, "blazecore0")
        .await?
        .unwrap()
        .header
        .index)
}

struct RecoveryProcess {
    child: tokio::process::Child,
    stdout: tokio::io::BufReader<tokio::process::ChildStdout>,
    stderr: tokio::io::BufReader<tokio::process::ChildStderr>,
    port: u16,
    shutdown_signal: libc::c_int,
}

impl RecoveryProcess {
    async fn start(port: u16, shutdown_signal: libc::c_int) -> io::Result<Self> {
        use tokio::io::AsyncReadExt;
        let mut child = tokio::process::Command::new(std::env::current_exe()?)
            .env("BLAZECORE_MANAGED_PROCESS_CONFIG", PROCESS_TEST_CONFIG)
            .args(KERNEL_TEST_ARGS)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let mut stderr = tokio::io::BufReader::new(child.stderr.take().unwrap());
        if let Err(error) = wait_process_line(&mut stdout, "Servers ready").await {
            let mut diagnostic = String::new();
            tokio::time::timeout(
                Duration::from_secs(1),
                stderr.read_to_string(&mut diagnostic),
            )
            .await??;
            return Err(io::Error::other(format!("{error}: {diagnostic}")));
        }
        Ok(Self {
            child,
            stdout,
            stderr,
            port,
            shutdown_signal,
        })
    }

    fn signal(&self, signal: libc::c_int) {
        assert_eq!(
            unsafe { libc::kill(self.child.id().unwrap() as i32, signal) },
            0
        );
    }

    async fn check_traffic(&mut self, phase: &str, payload: &[u8; 7]) -> io::Result<()> {
        captured_process_traffic(
            &mut self.child,
            phase,
            self.shutdown_signal,
            self.port,
            payload,
        )
        .await
    }

    async fn reject_topology_reload(&mut self, config: &serde_json::Value) -> io::Result<()> {
        let mut changed = config.clone();
        changed["mtu"] = json!(1400);
        write_process_test_config(&changed)?;
        self.signal(libc::SIGHUP);
        wait_process_line(
            &mut self.stderr,
            "Reload rejected; current servers retained",
        )
        .await?;
        self.check_traffic("rejected topology reload", b"process")
            .await
    }

    async fn rollback_invalid_descriptor(
        &mut self,
        candidate: &serde_json::Value,
        original_identity: &serde_json::Value,
    ) -> io::Result<()> {
        // The invalid descriptor fails only after the managed candidate has started.
        std::fs::write(
            PROCESS_TEST_CONFIG,
            serde_yaml::to_string(&[
                candidate.clone(),
                json!({"device_fd": -1, "rules": "allow-all-direct"}),
            ])
            .map_err(io::Error::other)?,
        )?;
        self.signal(libc::SIGHUP);
        if let Err(error) = wait_process_line(
            &mut self.stderr,
            "Reload rejected; previous servers restored",
        )
        .await
        {
            let status = self.child.try_wait()?;
            return Err(io::Error::other(format!(
                "{error}; child status: {status:?}"
            )));
        }
        // Both the failed candidate and rollback must start the retained TUN.
        for _ in 0..2 {
            wait_process_line(&mut self.stdout, "Starting TUN server on device blazecore0").await?;
        }
        assert!(self.child.try_wait()?.is_none());
        assert_eq!(process_identity()?, *original_identity);
        self.check_traffic("rollback after invalid descriptor", b"process")
            .await
    }

    async fn reload_routes(
        &mut self,
        candidate: &serde_json::Value,
        original_identity: &serde_json::Value,
    ) -> io::Result<()> {
        write_process_test_config(candidate)?;
        self.signal(libc::SIGHUP);
        wait_process_line(&mut self.stdout, "Servers ready").await?;
        assert_eq!(process_identity()?, *original_identity);
        self.check_traffic("successful route reload", b"changed")
            .await
    }

    async fn restore_routes(
        &mut self,
        config: &serde_json::Value,
        original_identity: &serde_json::Value,
        handle: &rtnetlink::Handle,
        index: u32,
    ) -> io::Result<()> {
        write_process_test_config(config)?;
        self.signal(libc::SIGHUP);
        wait_process_line(&mut self.stdout, "Servers ready").await?;
        assert_eq!(process_tun_index(handle).await?, index);
        assert_eq!(process_identity()?, *original_identity);
        self.check_traffic("restored original routes", b"process")
            .await
    }

    async fn profile_reload(
        &mut self,
        redirect: bool,
        config: &serde_json::Value,
        original_identity: &serde_json::Value,
    ) -> io::Result<()> {
        if outbound_profile::should_run(redirect, self.shutdown_signal) {
            let fixture = outbound_profile::Fixture::prepare()?;
            for profiled in [true, false] {
                fixture.write_config(PROCESS_TEST_CONFIG, config, profiled)?;
                self.signal(libc::SIGHUP);
                wait_process_line(&mut self.stdout, "Servers ready").await?;
                assert_eq!(process_identity()?, *original_identity);
                fixture.exchange(profiled).await?;
            }
        }
        Ok(())
    }

    async fn stop_and_recover(mut self, handle: &rtnetlink::Handle) -> io::Result<()> {
        self.signal(self.shutdown_signal);
        let status = tokio::time::timeout(Duration::from_secs(15), self.child.wait()).await??;
        assert_eq!(status.success(), self.shutdown_signal == libc::SIGTERM);
        assert!(routes::link(handle, "blazecore0").await?.is_none());
        if self.shutdown_signal == libc::SIGTERM {
            assert!(Journal::lock()?.load()?.is_none());
            assert_no_owned_firewall()?;
        }
        cleanup().await?;
        cleanup().await?;
        assert!(Journal::lock()?.load()?.is_none());
        assert_no_owned_firewall()?;
        Ok(())
    }
}

fn in_peer<T: Send + 'static>(
    operation: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    std::thread::spawn(move || {
        use std::os::fd::AsRawFd;
        let namespace = std::fs::File::open("/run/netns/peer")?;
        if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } < 0 {
            return Err(io::Error::last_os_error());
        }
        operation()
    })
    .join()
    .unwrap()
}

async fn native_unreplied_udp() -> io::Result<Vec<(tokio::net::UdpSocket, tokio::net::UdpSocket)>> {
    let mut connections = Vec::new();
    for (local, remote) in [("192.0.2.1", "198.51.100.2"), ("fd00:1::1", "fd00:2::2")] {
        let peer = in_peer(move || {
            let peer = std::net::UdpSocket::bind((remote, 0))?;
            peer.set_nonblocking(true)?;
            Ok(peer)
        })?;
        let peer = tokio::net::UdpSocket::from_std(peer)?;
        let client = tokio::net::UdpSocket::bind((local, 0)).await?;
        client.connect(peer.local_addr()?).await?;
        client.send(b"unreplied").await?;
        let mut bytes = [0; 128];
        let length = tokio::time::timeout(Duration::from_secs(3), peer.recv(&mut bytes)).await??;
        assert_eq!(&bytes[..length], b"unreplied");
        connections.push((client, peer));
    }
    Ok(connections)
}

async fn device_bound_connections(session: &Session) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let before = redirect_counts(session).await?;
    let link: serde_json::Value = serde_json::from_str(&run(
        "ip",
        &["-n", "peer", "-j", "link", "show", "remote0"],
    )?)?;
    let mac = link[0]["address"].as_str().unwrap();
    for (remote, gateway, family) in [
        ("198.51.100.2", "192.0.2.2", "-4"),
        ("fd00:2::2", "fd00:1::2", "-6"),
    ] {
        for gatewayless in [false, true] {
            if gatewayless {
                run(
                    "ip",
                    &[
                        family,
                        "neigh",
                        "replace",
                        remote,
                        "lladdr",
                        mac,
                        "nud",
                        "permanent",
                        "dev",
                        "native0",
                    ],
                )?;
                run(
                    "ip",
                    &[family, "route", "replace", "default", "dev", "native0"],
                )?;
            }
            let remote: std::net::IpAddr = remote.parse().unwrap();
            let listener = in_peer(move || {
                let listener = std::net::TcpListener::bind((remote, 0))?;
                listener.set_nonblocking(true)?;
                Ok(listener)
            })?;
            let listener = tokio::net::TcpListener::from_std(listener)?;
            let socket = if remote.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            socket2::SockRef::from(&socket).bind_device(Some(b"native0"))?;
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut client = socket.connect(listener.local_addr()?).await?;
                let (mut server, _) = listener.accept().await?;
                server.write_all(b"native").await?;
                let mut bytes = [0; 6];
                client.read_exact(&mut bytes).await?;
                assert_eq!(&bytes, b"native");
                Ok::<_, io::Error>(())
            })
            .await
            .map_err(|error| io::Error::other(format!("{remote}: {error}")))??;
            if gatewayless {
                run(
                    "ip",
                    &[
                        family, "route", "replace", "default", "via", gateway, "dev", "native0",
                    ],
                )?;
                run(
                    "ip",
                    &[
                        family,
                        "neigh",
                        "del",
                        &remote.to_string(),
                        "dev",
                        "native0",
                    ],
                )?;
            }
        }
    }
    assert_eq!(
        redirect_counts(session).await?,
        before,
        "device-bound TCP entered REDIRECT"
    );
    Ok(())
}

async fn native_services(session: &Session) -> io::Result<()> {
    use std::net::{IpAddr, SocketAddr};
    for (local, remote, wildcard) in [
        ("192.0.2.1", "198.51.100.2", "0.0.0.0"),
        ("fd00:1::1", "fd00:2::2", "::"),
    ] {
        let local: IpAddr = local.parse().unwrap();
        let remote: IpAddr = remote.parse().unwrap();
        let wildcard: IpAddr = wildcard.parse().unwrap();
        let socket = in_peer(move || {
            let socket = std::net::UdpSocket::bind((remote, 0))?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })?;
        let peer = tokio::net::UdpSocket::from_std(socket)?;
        let server = tokio::net::UdpSocket::bind((wildcard, 0)).await?;
        let destination = SocketAddr::new(local, server.local_addr()?.port());
        check_native_inbound_udp(&peer, &server, destination).await?;

        let protected = session.egress().udp(local.is_ipv6(), None)?;
        check_native_protected_udp(session, &protected, &peer).await?;
        check_marked_udp_without_main_route(&protected, &peer, local).await?;
        check_native_tcp_listener(session, local, remote, wildcard).await?;
    }
    Ok(())
}

async fn check_native_inbound_udp(
    peer: &tokio::net::UdpSocket,
    server: &tokio::net::UdpSocket,
    destination: std::net::SocketAddr,
) -> io::Result<()> {
    let mut bytes = [0; 128];
    for untracked in [false, true] {
        if untracked {
            configure_native_notrack(destination.port())?;
        }
        peer.send_to(b"inbound", destination).await?;
        let (length, source) =
            tokio::time::timeout(Duration::from_secs(3), server.recv_from(&mut bytes)).await??;
        server.send_to(&bytes[..length], source).await?;
        let (length, source) =
            tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut bytes)).await??;
        assert_eq!(source, destination);
        assert_eq!(&bytes[..length], b"inbound");
        if untracked {
            run("nft", &["delete", "table", "inet", "native_notrack"])?;
        }
    }
    Ok(())
}

fn configure_native_notrack(port: u16) -> io::Result<()> {
    run("nft", &["add", "table", "inet", "native_notrack"])?;
    for (chain, selector) in [("prerouting", "dport"), ("output", "sport")] {
        run(
            "nft",
            &[
                "add",
                "chain",
                "inet",
                "native_notrack",
                chain,
                &format!("{{ type filter hook {chain} priority -300; }}"),
            ],
        )?;
        run(
            "nft",
            &[
                "add",
                "rule",
                "inet",
                "native_notrack",
                chain,
                "udp",
                selector,
                &port.to_string(),
                "notrack",
            ],
        )?;
    }
    Ok(())
}

async fn check_native_protected_udp(
    session: &Session,
    protected: &tokio::net::UdpSocket,
    peer: &tokio::net::UdpSocket,
) -> io::Result<()> {
    let mut bytes = [0; 128];
    assert_eq!(
        socket2::SockRef::from(protected).mark()?,
        session.record.spec.linux.bypass_mark
    );
    socket2::SockRef::from(protected).set_mark(7)?;
    session
        .egress()
        .apply_mark(socket2::SockRef::from(protected), None)?;
    assert_eq!(
        socket2::SockRef::from(protected).mark()?,
        session.record.spec.linux.bypass_mark | 7
    );
    protected.send_to(b"protected", peer.local_addr()?).await?;
    let (length, source) =
        tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut bytes)).await??;
    assert_eq!(&bytes[..length], b"protected");
    peer.send_to(&bytes[..length], source).await?;
    let length = tokio::time::timeout(Duration::from_secs(3), protected.recv(&mut bytes)).await??;
    assert_eq!(&bytes[..length], b"protected");
    Ok(())
}

async fn check_marked_udp_without_main_route(
    protected: &tokio::net::UdpSocket,
    peer: &tokio::net::UdpSocket,
    local: std::net::IpAddr,
) -> io::Result<()> {
    let mut bytes = [0; 128];
    let family = if local.is_ipv4() { "-4" } else { "-6" };
    let gateway = if local.is_ipv4() {
        "192.0.2.2"
    } else {
        "fd00:1::2"
    };
    run(
        "ip",
        &[
            family, "route", "add", "table", "13000", "default", "via", gateway, "dev", "native0",
        ],
    )?;
    run(
        "ip",
        &[
            family,
            "rule",
            "add",
            "priority",
            "12001",
            "fwmark",
            "0x40000000/0x60000000",
            "table",
            "13000",
        ],
    )?;
    run("ip", &[family, "route", "del", "default"])?;
    protected
        .send_to(b"no-main-route", peer.local_addr()?)
        .await?;
    let (length, _) =
        tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut bytes)).await??;
    assert_eq!(&bytes[..length], b"no-main-route");
    run("ip", &[family, "route", "add", "default", "via", gateway])?;
    run(
        "ip",
        &[family, "rule", "del", "priority", "12001", "table", "13000"],
    )?;
    run("ip", &[family, "route", "del", "table", "13000", "default"])?;
    Ok(())
}

async fn check_native_tcp_listener(
    session: &Session,
    local: std::net::IpAddr,
    remote: std::net::IpAddr,
    wildcard: std::net::IpAddr,
) -> io::Result<()> {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = session
        .egress()
        .tcp_listener(SocketAddr::new(wildcard, 0), 16, None)?;
    assert_eq!(
        socket2::SockRef::from(&listener).mark()?,
        session.record.spec.linux.bypass_mark
    );
    let destination = SocketAddr::new(local, listener.local_addr()?.port());
    let client = in_peer(move || {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(destination),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.bind(&SocketAddr::new(remote, 0).into())?;
        socket.connect_timeout(&destination.into(), Duration::from_secs(3))?;
        socket.set_nonblocking(true)?;
        Ok(std::net::TcpStream::from(socket))
    })?;
    let mut client = tokio::net::TcpStream::from_std(client)?;
    let (mut accepted, _) =
        tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    assert_eq!(
        socket2::SockRef::from(&accepted).mark()?,
        session.record.spec.linux.bypass_mark
    );
    accepted.write_all(b"listener").await?;
    let mut answer = [0; 8];
    tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut answer)).await??;
    assert_eq!(&answer, b"listener");
    Ok(())
}

async fn preflight_failures() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    check_native_route_selectors(&resources).await?;
    let mut ipv4_only = spec(false);
    ipv4_only.addresses.retain(ipnetwork::IpNetwork::is_ipv4);
    ipv4_only.routes.retain(ipnetwork::IpNetwork::is_ipv4);
    for family in ["-4", "-6"] {
        for inverted in [false, true] {
            for mark in ["0/0x40000000", "0x40000000/0x40000000"] {
                check_foreign_mark_reservation(family, inverted, mark, &ipv4_only, &resources)
                    .await?;
            }
        }
        check_mark_conflict_on_reconcile(family, &ipv4_only, &resources).await?;
    }
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    Ok(())
}

async fn check_native_route_selectors(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    for (family, gateway, selector) in [
        ("-4", "192.0.2.2", ["tos", "0x10"]),
        ("-6", "fd00:1::2", ["from", "fd00:99::/64"]),
    ] {
        run("ip", &[family, "route", "del", "default"])?;
        let mut route = vec![family, "route", "add", "default"];
        route.extend(selector);
        route.extend(["via", gateway, "dev", "native0"]);
        run("ip", &route)?;
        drop(Session::prepare(spec(false), resources).await?);
        route[2] = "del";
        run("ip", &route)?;
        run("ip", &[family, "route", "add", "default", "via", gateway])?;
        drop(Session::prepare(spec(false), resources).await?);
    }
    Ok(())
}

async fn check_foreign_mark_reservation(
    family: &str,
    inverted: bool,
    mark: &str,
    ipv4_only: &Spec,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let mut rule = vec![family, "rule", "add", "priority", "13000"];
    if inverted {
        rule.push("not");
    }
    rule.extend(["fwmark", mark, "table", "13000"]);
    run("ip", &rule)?;
    for spec in [spec(false), ipv4_only.clone()] {
        let error = Session::prepare(spec, resources)
            .await
            .err()
            .unwrap_or_else(|| panic!("accepted {rule:?}"));
        assert!(error.to_string().contains("mark reservation"), "{error}");
    }
    rule[2] = "del";
    run("ip", &rule)?;
    Ok(())
}

async fn check_mark_conflict_on_reconcile(
    family: &str,
    ipv4_only: &Spec,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let mut session = active_session(ipv4_only.clone(), resources).await?;
    run(
        "ip",
        &[
            family,
            "rule",
            "add",
            "priority",
            "13000",
            "fwmark",
            "0/0x40000000",
            "table",
            "13000",
        ],
    )?;
    let error = session.reconcile().await.unwrap_err();
    assert!(error.to_string().contains("mark reservation"), "{error}");
    session.close().await?;
    run(
        "ip",
        &[family, "rule", "del", "priority", "13000", "table", "13000"],
    )?;
    Ok(())
}

async fn ownership_failures() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    check_ipv4_ownership_with_foreign_ipv6(&resources).await?;
    check_firewall_disappears_during_activation(&resources).await?;
    for applied in [false, true] {
        check_failed_firewall_update(&resources, applied).await?;
    }
    for failure in ["exit 1", "printf invalid", "printf '{}'"] {
        check_unreadable_firewall_listing(&resources, failure).await?;
    }
    for family in ["-4", "-6"] {
        check_conflicting_policy_rule(&resources, family).await?;
    }
    run("nft", &["add", "table", "inet", "foreign_preserved"])?;
    check_foreign_rule_and_prepare_rollback(&resources).await?;
    for orphan in [false, true] {
        for missing in [false, true] {
            check_firewall_cleanup_preserves_foreign_tables(&resources, orphan, missing).await?;
        }
    }
    Ok(())
}

async fn check_ipv4_ownership_with_foreign_ipv6(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    run(
        "ip",
        &[
            "-6",
            "nexthop",
            "add",
            "id",
            "42",
            "via",
            "fd00:1::2",
            "dev",
            "native0",
        ],
    )?;
    run("ip", &["-6", "route", "add", "fd00:3::/64", "nhid", "42"])?;
    let mut config = configuration(true);
    config.addresses.retain(ipnetwork::IpNetwork::is_ipv4);
    config.route_address = vec!["0.0.0.0/0".parse().unwrap()];
    let ipv4_only = Spec::from_configs(&[crate::config::Config::TunServer(config)])?.unwrap();
    check_ipv4_session_preserves_foreign_ipv6_rules(resources, &ipv4_only).await?;
    check_ipv4_rejects_foreign_ipv6_mark(resources, ipv4_only).await?;
    run("ip", &["-6", "route", "del", "fd00:3::/64"])?;
    run("ip", &["nexthop", "del", "id", "42"])?;
    Ok(())
}

async fn check_ipv4_session_preserves_foreign_ipv6_rules(
    resources: &Arc<crate::resources::ResourceScope>,
    ipv4_only: &Spec,
) -> io::Result<()> {
    run(
        "ip",
        &["-6", "rule", "add", "priority", "100", "table", "12000"],
    )?;
    run(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "table",
            "12000",
            "default",
            "via",
            "fd00:1::2",
            "dev",
            "native0",
        ],
    )?;
    let mut session = active_session(ipv4_only.clone(), resources).await?;
    session.reconcile().await?;
    session.close().await?;
    drop(session);
    assert!(run("ip", &["-6", "rule", "show"])?.contains("100:"));
    assert!(run("ip", &["-6", "route", "show", "table", "12000"])?.contains("default"));
    assert!(Session::prepare(spec(true), resources).await.is_err());
    run(
        "ip",
        &["-6", "rule", "del", "priority", "100", "table", "12000"],
    )?;
    run("ip", &["-6", "route", "del", "table", "12000", "default"])?;
    assert!(Session::prepare(spec(true), resources).await.is_err());
    Ok(())
}

async fn check_ipv4_rejects_foreign_ipv6_mark(
    resources: &Arc<crate::resources::ResourceScope>,
    ipv4_only: Spec,
) -> io::Result<()> {
    run(
        "ip",
        &[
            "-6",
            "rule",
            "add",
            "priority",
            "13000",
            "fwmark",
            "0x40000000/0x60000000",
            "table",
            "main",
        ],
    )?;
    assert!(Session::prepare(ipv4_only, resources).await.is_err());
    run(
        "ip",
        &["-6", "rule", "del", "priority", "13000", "table", "main"],
    )?;
    Ok(())
}

async fn check_firewall_disappears_during_activation(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let mut session = prepared_session(spec(false), resources).await?;
    let executable = session.nft.clone();
    let table = session.record.table();
    let helper = "/run/nft-delete-after-install";
    write_nft_test_helper(
        helper,
        format!(
            "#!/bin/sh\n{executable} \"$@\" || exit $?\nif [ \"$*\" = '-j -f -' ]; then\n{executable} delete table inet {table}\nfi\n"
        ),
    )?;
    session.nft = helper.into();
    assert_eq!(
        session.activate().await.unwrap_err().to_string(),
        "managed nft table disappeared"
    );
    assert!(session.journal.load()?.unwrap().firewall_pending);
    session.nft = executable;
    session.close().await?;
    drop(session);
    Ok(())
}

async fn check_failed_firewall_update(
    resources: &Arc<crate::resources::ResourceScope>,
    applied: bool,
) -> io::Result<()> {
    let mut session = active_session(spec(false), resources).await?;
    let record = serde_json::to_value(session.journal.load()?.unwrap())?;
    let executable = session.nft.clone();
    let helper = "/run/nft-fail-update";
    let apply = if applied { "\"$@\"" } else { "--check \"$@\"" };
    write_nft_test_helper(
        helper,
        format!(
            "#!/bin/sh\nif [ \"$*\" = '-j -f -' ]; then\n{executable} {apply} || exit $?\nexit 1\nfi\nexec {executable} \"$@\"\n"
        ),
    )?;
    session.nft = helper.into();
    run("ip", &["addr", "add", "192.0.3.1/24", "dev", "native0"])?;
    assert!(session.reconcile().await.is_err());
    assert_eq!(
        serde_json::to_value(session.journal.load()?.unwrap())?,
        record
    );
    assert!(!session.on_link.contains(&"192.0.3.0/24".parse().unwrap()));
    assert_eq!(
        run(
            "nft",
            &["list", "set", "inet", &session.record.table(), "onlink4"]
        )?
        .contains("192.0.3.0/24"),
        applied
    );
    drop(session);
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    run("ip", &["addr", "del", "192.0.3.1/24", "dev", "native0"])?;
    Ok(())
}

async fn check_unreadable_firewall_listing(
    resources: &Arc<crate::resources::ResourceScope>,
    failure: &str,
) -> io::Result<()> {
    let mut session = active_session(spec(false), resources).await?;
    let executable = session.nft.clone();
    let helper = "/run/nft-unreadable-tables";
    write_nft_test_helper(helper, format!("#!/bin/sh\n{failure}\n"))?;
    session.nft = helper.into();
    assert!(session.reconcile().await.is_err());
    assert!(session.close().await.is_err());
    assert!(session.journal.load()?.unwrap().firewall_pending);
    run("nft", &["list", "table", "inet", &session.record.table()])?;
    session.nft = executable;
    session.close().await?;
    drop(session);
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    Ok(())
}

fn write_nft_test_helper(path: &str, contents: String) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::write(path, contents)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

async fn check_conflicting_policy_rule(
    resources: &Arc<crate::resources::ResourceScope>,
    family: &str,
) -> io::Result<()> {
    let mut session = active_session(spec(false), resources).await?;
    replace_owned_policy_rule(family)?;
    assert!(session.close().await.is_err());
    assert!(session.journal.load()?.is_some());
    drop(session);
    assert!(cleanup().await.is_err());
    assert!(Journal::lock()?.load()?.is_some());
    assert!(run("ip", &[family, "rule", "show"])?.contains("12001:"));
    delete_conflicting_policy_rule(family)?;
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    Ok(())
}

async fn check_foreign_rule_and_prepare_rollback(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    run("ip", &["rule", "add", "priority", "12000", "table", "main"])?;
    assert!(Session::prepare(spec(false), resources).await.is_err());
    assert!(run("ip", &["rule", "show"])?.contains("12000:"));
    run("ip", &["rule", "del", "priority", "12000", "table", "main"])?;
    let mut session = Session::prepare(spec(false), resources).await?;
    assert!(Session::prepare(spec(false), resources).await.is_err());
    let executable = session.nft.clone();
    session.nft = "/bin/false".into();
    assert!(session.prepare_network().await.is_err());
    session.nft = executable;
    session.close().await?;
    drop(session);
    assert!(Journal::lock()?.load()?.is_none());
    Ok(())
}

async fn check_firewall_cleanup_preserves_foreign_tables(
    resources: &Arc<crate::resources::ResourceScope>,
    orphan: bool,
    missing: bool,
) -> io::Result<()> {
    let mut session = active_session(spec(false), resources).await?;
    let record = serde_json::to_value(session.journal.load()?.unwrap())?;
    let table = session.record.table();
    check_firewall_on_link_updates(&mut session, &table).await?;
    assert_eq!(
        serde_json::to_value(session.journal.load()?.unwrap())?,
        record
    );
    run("nft", &["add", "table", "ip", &table])?;
    change_managed_firewall_before_cleanup(&mut session, &table, missing).await?;
    if !orphan {
        session.close().await?;
    }
    drop(session);
    cleanup().await?;
    check_foreign_firewall_tables(&table)
}

fn check_foreign_firewall_tables(table: &str) -> io::Result<()> {
    assert!(Journal::lock()?.load()?.is_none());
    run("nft", &["list", "table", "inet", "foreign_preserved"])?;
    run("nft", &["list", "table", "ip", table])?;
    run("nft", &["delete", "table", "ip", table])?;
    assert_no_owned_firewall()
}

async fn check_firewall_on_link_updates(session: &mut Session, table: &str) -> io::Result<()> {
    let network = "192.0.3.0/24".parse().unwrap();
    run("ip", &["addr", "add", "192.0.3.1/24", "dev", "native0"])?;
    session.reconcile().await?;
    assert!(session.on_link.contains(&network));
    assert!(run("nft", &["list", "set", "inet", table, "onlink4"])?.contains("192.0.3.0/24"));
    run("ip", &["addr", "del", "192.0.3.1/24", "dev", "native0"])?;
    session.reconcile().await?;
    assert!(!session.on_link.contains(&network));
    assert!(!run("nft", &["list", "set", "inet", table, "onlink4"])?.contains("192.0.3.0/24"));
    Ok(())
}

async fn change_managed_firewall_before_cleanup(
    session: &mut Session,
    table: &str,
    missing: bool,
) -> io::Result<()> {
    if missing {
        run("nft", &["delete", "table", "inet", table])?;
        assert_eq!(
            session.reconcile().await.unwrap_err().to_string(),
            "managed nft table disappeared"
        );
    } else {
        run("nft", &["flush", "chain", "inet", table, "output"])?;
        run("nft", &["add", "rule", "inet", table, "output", "counter"])?;
        session.reconcile().await?;
    }
    Ok(())
}

async fn route_ownership_failures() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for redirect in [false, true] {
        for ipv6 in [false, true] {
            check_managed_route_selector_conflict(&resources, redirect, ipv6).await?;
        }
    }
    for ipv6 in [false, true] {
        for orphan in [false, true] {
            check_managed_route_and_rule_conflicts(&resources, ipv6, orphan).await?;
        }
    }
    Ok(())
}

async fn check_managed_route_selector_conflict(
    resources: &Arc<crate::resources::ResourceScope>,
    redirect: bool,
    ipv6: bool,
) -> io::Result<()> {
    use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute};

    let mut session = active_session(spec(redirect), resources).await?;
    let expected =
        routes::default_route(&session.record.spec, session.record.ifindex.unwrap(), ipv6);
    routes::request(session.handle.route().del(expected.clone()).execute()).await?;
    let mut changed = expected;
    if ipv6 {
        changed.header.source_prefix_length = 64;
        changed
            .attributes
            .push(RouteAttribute::Source(RouteAddress::Inet6(
                "fd00:99::".parse().unwrap(),
            )));
    } else {
        changed.header.tos = 16;
    }
    routes::request(session.handle.route().add(changed).execute()).await?;
    assert!(session.reconcile().await.is_err());
    assert!(session.close().await.is_err());
    assert!(session.journal.load()?.is_some());
    drop(session);
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    Ok(())
}

async fn check_managed_route_and_rule_conflicts(
    resources: &Arc<crate::resources::ResourceScope>,
    ipv6: bool,
    orphan: bool,
) -> io::Result<()> {
    let mut session = active_session(spec(false), resources).await?;
    replace_managed_default_route_with_native(&session, ipv6).await?;
    assert!(session.reconcile().await.is_err());
    let family = if ipv6 { "-6" } else { "-4" };
    replace_owned_policy_rule(family)?;
    let expected_errors = concat!(
        "managed TUN routing table was changed externally; refusing to forget it; ",
        "managed TUN policy rule is changed or conflicting; refusing to remove it",
    );
    if !orphan {
        check_conflicting_route_close(&mut session, expected_errors).await?;
    }
    drop(session);
    check_conflicting_route_cleanup(family, expected_errors).await
}

async fn replace_managed_default_route_with_native(
    session: &Session,
    ipv6: bool,
) -> io::Result<()> {
    let native = routes::link(&session.handle, "native0")
        .await?
        .unwrap()
        .header
        .index;
    routes::request(
        session
            .handle
            .route()
            .add(routes::default_route(&session.record.spec, native, ipv6))
            .replace()
            .execute(),
    )
    .await
}

fn replace_owned_policy_rule(family: &str) -> io::Result<()> {
    run(
        "ip",
        &[
            family,
            "rule",
            "add",
            "priority",
            "12001",
            "fwmark",
            "0x20000000/0x60000000",
            "table",
            "12000",
        ],
    )?;
    run(
        "ip",
        &[family, "rule", "del", "priority", "12000", "table", "12000"],
    )?;
    Ok(())
}

fn delete_conflicting_policy_rule(family: &str) -> io::Result<()> {
    run(
        "ip",
        &[family, "rule", "del", "priority", "12001", "table", "12000"],
    )?;
    Ok(())
}

async fn check_conflicting_route_close(
    session: &mut Session,
    expected_errors: &str,
) -> io::Result<()> {
    let retained = session.ingress().unwrap();
    assert_eq!(
        session.close().await.unwrap_err().to_string(),
        expected_errors
    );
    assert!(routes::link(&session.handle, "blazecore0").await?.is_none());
    assert!(session.ingress.is_none());
    assert!(session.journal.load()?.is_some());
    drop(retained);
    Ok(())
}

async fn check_conflicting_route_cleanup(family: &str, expected_errors: &str) -> io::Result<()> {
    assert_eq!(cleanup().await.unwrap_err().to_string(), expected_errors);
    assert!(Journal::lock()?.load()?.is_some());
    assert!(run("ip", &[family, "rule", "show"])?.contains("12001:"));
    assert!(run("ip", &[family, "route", "show", "table", "12000"])?.contains("native0"));
    delete_conflicting_policy_rule(family)?;
    run("ip", &[family, "route", "del", "table", "12000", "default"])?;
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    Ok(())
}

fn assert_no_owned_firewall() -> io::Result<()> {
    let listing: serde_json::Value = serde_json::from_str(&run("nft", &["-j", "list", "tables"])?)?;
    assert!(
        !listing["nftables"].as_array().unwrap().iter().any(|entry| {
            entry["table"]["name"]
                .as_str()
                .is_some_and(|name| name.starts_with("blazecore_"))
        }),
        "owned firewall survived cleanup: {listing}"
    );
    Ok(())
}
