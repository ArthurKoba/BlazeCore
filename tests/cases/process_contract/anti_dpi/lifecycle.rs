use super::{PROTECTED, Process, replace_config, socks_connection};
use serde_json::{Value, json};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: protected.test\r\n\r\n";

fn config(proxy: SocketAddr, origin: SocketAddr, spelling: &str) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "host-case": {"strategy": "http_host_case", "host_spelling": spelling}
        }}},
        {
            "address": proxy,
            "protocol": {"type": "socks"},
            "rules": [{
                "conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                "anti_dpi": "host-case",
                "override_address": origin,
            }]
        }
    ])
}

async fn open_flow(
    proxy: SocketAddr,
    origin: &TcpListener,
    spelling: &str,
) -> (TcpStream, TcpStream) {
    timeout(Duration::from_secs(5), async {
        let client = async {
            let mut stream = socks_connection(proxy, PROTECTED).await;
            stream.write_all(REQUEST).await.unwrap();
            stream
        };
        let (client, accepted) = tokio::join!(client, origin.accept());
        let (mut upstream, _) = accepted.unwrap();
        let mut received = [0; REQUEST.len()];
        upstream.read_exact(&mut received).await.unwrap();
        let expected = format!("GET / HTTP/1.1\r\n{spelling}: protected.test\r\n\r\n");
        assert_eq!(&received, expected.as_bytes());
        (client, upstream)
    })
    .await
    .expect("SOCKS flow did not reach the local origin")
}

async fn exchange(client: &mut TcpStream, upstream: &mut TcpStream) {
    timeout(Duration::from_secs(5), async {
        client.write_all(REQUEST).await.unwrap();
        let mut observed = [0; REQUEST.len()];
        upstream.read_exact(&mut observed).await.unwrap();
        assert_eq!(&observed, REQUEST);
        upstream.write_all(b"ok").await.unwrap();
        let mut response = [0; 2];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ok");
    })
    .await
    .expect("established flow stopped forwarding")
}

#[tokio::test]
async fn anti_dpi_profile_reload_updates_new_flows_and_retains_established_flows() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config(proxy_addr, origin_addr, "hOsT"));
    drop(reservation);
    let mut process = Process::start(&path, &[]);
    process.wait_for("Servers ready").await;
    let (mut client, mut upstream) = open_flow(proxy_addr, &origin, "hOsT").await;

    replace_config(&path, &config(proxy_addr, origin_addr, "invalid"));
    process
        .wait_for("Reload rejected; current servers retained")
        .await;
    drop(open_flow(proxy_addr, &origin, "hOsT").await);
    exchange(&mut client, &mut upstream).await;

    replace_config(&path, &config(proxy_addr, origin_addr, "HOST"));
    process.wait_for("Servers ready").await;
    drop(open_flow(proxy_addr, &origin, "HOST").await);
    exchange(&mut client, &mut upstream).await;
}
