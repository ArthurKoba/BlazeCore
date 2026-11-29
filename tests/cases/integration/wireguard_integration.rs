use crate::wireguard_support as config;
use blazecore_test_support::test_fixture::vless_protocol;
use blazecore_test_support::{
    port_helper::PortHelper, test_fixture::start_blazecore_server, wireguard::EchoTargets,
};
use serde_json::{Value, json};

#[cfg(all(unix, feature = "wireguard"))]
#[path = "wireguard/datagrams.rs"]
mod datagrams;
#[cfg(all(unix, feature = "wireguard"))]
#[path = "wireguard/impairment.rs"]
mod impairment;
#[cfg(all(unix, feature = "wireguard"))]
#[path = "wireguard/load.rs"]
mod load;
#[cfg(all(unix, feature = "wireguard"))]
#[path = "wireguard/policy.rs"]
mod policy;
#[cfg(all(unix, feature = "wireguard"))]
#[path = "wireguard/support.rs"]
mod support;
#[cfg(all(unix, feature = "wireguard"))]
#[path = "wireguard/transports.rs"]
mod transports;

#[cfg(feature = "wireguard")]
#[tokio::test]
async fn wireguard_server_client_tcp_udp_and_stream_chain() -> std::io::Result<()> {
    packet_tunnel_server_client_tcp_udp_and_stream_chain(None).await
}

#[cfg(feature = "amneziawg")]
#[tokio::test]
async fn amnezia_server_client_tcp_udp_and_stream_chain() -> std::io::Result<()> {
    packet_tunnel_server_client_tcp_udp_and_stream_chain(Some(amnezia_profile())).await
}

#[cfg(all(feature = "wireguard", feature = "amneziawg"))]
#[tokio::test]
async fn amnezia_inbound_routes_through_wireguard_outbound() -> std::io::Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let amnezia_socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let wireguard_socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let amnezia_port = amnezia_socket.local_addr()?.port();
        let wireguard_port = wireguard_socket.local_addr()?.port();
        let mut ports = PortHelper::new();
        let (_, entry) = ports.get_localhost_listener_port();

        let mut client = config::client(amnezia_port);
        client["client_chains"][0]["protocol"]["amnezia"] = amnezia_profile();
        let mut relay = config::server(amnezia_port);
        relay["protocol"]["amnezia"] = amnezia_profile();
        relay["rules"] = json!([{
            "masks": ["0.0.0.0/0", "::/0"],
            "action": "allow",
            "client_chain": ["wg"],
        }]);

        drop((amnezia_socket, wireguard_socket));
        let configs = [
            json!([config::server(wireguard_port)]),
            json!([config::client(wireguard_port), relay]),
            json!([client, config::socks(entry)]),
        ];
        let _processes = configs
            .iter()
            .map(|config| start_blazecore_server(&serde_yaml::to_string(config).unwrap()))
            .collect::<std::io::Result<Vec<_>>>()?;
        ports.wait_for_all_ports().await?;
        for ipv6 in [false, true] {
            // Only the final WireGuard inbound maps these addresses to the echo servers.
            let target = if ipv6 { "fd88::1" } else { "198.18.0.1" };
            EchoTargets::new(ipv6)
                .await?
                .check(entry, Some(target.parse().unwrap()))
                .await?;
        }
        Ok(())
    })
    .await?
}

#[cfg(feature = "amneziawg")]
fn amnezia_profile() -> Value {
    json!({
        "version": "3.1",
        "s1": 12, "s2": 12, "s3": 12, "s4": 12,
        "h1": "101-110", "h2": "201-210", "h3": 301, "h4": "401-410",
        "random_trailers": true,
    })
}

#[cfg(feature = "amneziawg")]
#[tokio::test]
async fn amnezia_peers_keep_replies_separate_and_reject_unknown_keys() -> std::io::Result<()> {
    use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
    use std::{io, time::Duration};

    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let port = socket.local_addr()?.port();
    let mut ports = PortHelper::new();
    let (_, first_entry) = ports.get_localhost_listener_port();
    let (_, second_entry) = ports.get_localhost_listener_port();
    let (_, unknown_entry) = ports.get_localhost_listener_port();

    let mut server = config::server(port);
    server["protocol"]["amnezia"] = amnezia_profile();
    server["protocol"]["peers"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "public_key": config::public(44),
            "pre_shared_key": config::key(46),
            "allowed_ips": ["10.77.0.3/32", "fd77::3/128"],
        }));
    let mut first = config::client(port);
    first["client_chains"][0]["protocol"]["amnezia"] = amnezia_profile();
    let mut second = first.clone();
    let protocol = &mut second["client_chains"][0]["protocol"];
    protocol["private_key"] = json!(config::key(44));
    protocol["pre_shared_key"] = json!(config::key(46));
    protocol["addresses"] = json!(["10.77.0.3/32", "fd77::3/128"]);
    let mut unknown = first.clone();
    unknown["client_chains"][0]["protocol"]["private_key"] = json!(config::key(45));
    unknown["client_chains"][0]["protocol"]["addresses"] = json!(["10.77.0.4/32", "fd77::4/128"]);

    drop(socket);
    let configs = [
        json!([server]),
        json!([first, config::socks(first_entry)]),
        json!([second, config::socks(second_entry)]),
        json!([unknown, config::socks(unknown_entry)]),
    ];
    let _processes = configs
        .iter()
        .map(|config| start_blazecore_server(&serde_yaml::to_string(config).unwrap()))
        .collect::<io::Result<Vec<_>>>()?;
    ports.wait_for_all_ports().await?;
    let echo = EchoTargets::new(false).await?;
    let first = Socks5UdpAssociation::connect("127.0.0.1", first_entry).await?;
    let second = Socks5UdpAssociation::connect("127.0.0.1", second_entry).await?;
    let unknown = Socks5UdpAssociation::connect("127.0.0.1", unknown_entry).await?;
    let (one, two) = tokio::try_join!(
        first.send_to(echo.udp(), b"response for the first peer"),
        second.send_to(echo.udp(), b"different response for the second peer"),
    )?;
    assert_eq!(one, b"response for the first peer");
    assert_eq!(two, b"different response for the second peer");
    let result = unknown
        .send_to_with_timeout(
            SocksDestination::Ip(echo.udp()),
            b"unknown peer must not reach the echo server",
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    Ok(())
}

async fn packet_tunnel_server_client_tcp_udp_and_stream_chain(
    profile: Option<Value>,
) -> std::io::Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let reservation = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let port = reservation.local_addr()?.port();
        let mut ports = PortHelper::new();
        let (_, proxy) = ports.get_localhost_listener_port();
        let protocol = vless_protocol();
        let mut inbound = config::server(port);
        let mut outbound = config::client(port);
        if let Some(profile) = profile {
            inbound["protocol"]["amnezia"] = profile.clone();
            outbound["client_chains"][0]["protocol"]["amnezia"] = profile;
        }
        let inbound_rules = inbound["rules"].clone();
        let server = json!([
            inbound,
            {"address": format!("0.0.0.0:{proxy}"), "protocol": protocol,
             "rules": inbound_rules}
        ]);
        drop(reservation);
        let _server = start_blazecore_server(&serde_yaml::to_string(&server).unwrap())?;
        for chain in [false, true] {
            let (_, entry) = ports.get_localhost_listener_port();
            let mut entry_config = config::socks(entry);
            if chain {
                entry_config["rules"][0]["client_chain"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"address": format!("127.0.0.1:{proxy}"), "protocol": protocol}));
            }
            let _client = start_blazecore_server(
                &serde_yaml::to_string(&json!([outbound, entry_config])).unwrap(),
            )?;
            ports.wait_for_all_ports().await?;
            for ipv6 in [false, true] {
                let target = if ipv6 { "fd88::1" } else { "198.18.0.1" };
                EchoTargets::new(ipv6)
                    .await?
                    .check(entry, Some(target.parse().unwrap()))
                    .await?;
            }
        }
        Ok(())
    })
    .await?
}
