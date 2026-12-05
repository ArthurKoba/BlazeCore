use std::{net::SocketAddr, time::Duration};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

use super::{Process, RESPONSE, replace_config, socks_connection};

const STANDALONE: &str = "standalone.test";
const PIPELINE: &str = "pipeline.test";
const FIRST: &[u8] = b"POST /one HTTP/1.1\r\nX-Lead: unchanged\r\nHost: \tservice.test \t\r\nContent-Length: 12\r\n\r\nHost: body!\n";
const FIRST_PADDED: &[u8] = b"POST /one HTTP/1.1\r\nX-Lead: unchanged\r\nX-Padding: 00000\r\nHost: \tservice.test \t\r\nContent-Length: 12\r\n\r\nHost: body!\n";
const FIRST_PIPELINE: &[u8] = b"POST /one HTTP/1.1\r\nX-Lead: unchanged\r\nX-Padding: 00000\r\nhOsT:service.test\r\nContent-Length: 12\r\n\r\nHost: body!\n";
const SECOND: &[u8] = b"GET /two HTTP/1.1\r\nHost: \tsecond.test \t\r\nConnection: close\r\n\r\n";
const EXISTING: &[u8] =
    b"GET /existing HTTP/1.1\r\nHost: \tservice.test \t\r\nx-PaDdInG: leave-intact\r\n\r\n";
const EXISTING_PIPELINE: &[u8] =
    b"GET /existing HTTP/1.1\r\nhOsT:service.test\r\nx-PaDdInG: leave-intact\r\n\r\n";
const FIRST_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst";
const OPAQUE: &[u8] = b"\x00opaque\r\nHost: service.test\r\n\r\n";
const OPAQUE_REPLY: &[u8] = b"opaque reply";

async fn assert_exchange(
    proxy: SocketAddr,
    origin: &TcpListener,
    target: &str,
    request: &[u8],
    prepared: &[u8],
    response: &[u8],
) {
    let send = async {
        let mut client = socks_connection(proxy, target).await;
        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, response);
    };
    let serve = async {
        let (mut peer, _) = origin.accept().await.unwrap();
        let mut received = Vec::new();
        (&mut peer)
            .take(prepared.len() as u64 + 1)
            .read_to_end(&mut received)
            .await
            .unwrap();
        assert_eq!(received, prepared);
        peer.write_all(response).await.unwrap();
        peer.shutdown().await.unwrap();
    };
    tokio::join!(send, serve);
}

async fn start_host_profile_pair(
    standalone: Value,
    pipeline: Value,
) -> (tempfile::TempDir, Process, SocketAddr, TcpListener) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "standalone": standalone,
            "pipeline": pipeline,
        }}},
        {"client_group": "standalone-direct", "client_chain": "direct", "anti_dpi": "standalone"},
        {"client_group": "pipeline-direct", "client_chain": "direct", "anti_dpi": "pipeline"},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"all": [{"network": "tcp"}, {"domain": [STANDALONE]}]},
             "client_chain": "standalone-direct", "override_address": origin_addr},
            {"conditions": {"all": [{"network": "tcp"}, {"domain": [PIPELINE]}]},
             "client_chain": "pipeline-direct", "override_address": origin_addr},
            {"conditions": {"any_destination": true}, "action": "block"},
        ]}
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    replace_config(&path, &config);
    drop(reservation);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    (directory, process, proxy, origin)
}

#[tokio::test]
async fn anti_dpi_http_host_padding_preserves_body_subsequent_requests_and_existing_padding() {
    let (_directory, _process, proxy, origin) = start_host_profile_pair(
        json!({"strategy": "http_host_case", "host_padding_bytes": 5}),
        json!({
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "http_host_case", "host_padding_bytes": 5,
                        "host_spelling": "hOsT", "trim_host_ows": true},
            "tcp_write_split": {"first_write_bytes": 5},
        }),
    )
    .await;
    timeout(Duration::from_secs(8), async {
        let request = [FIRST, SECOND].concat();
        let response = [FIRST_RESPONSE, RESPONSE].concat();
        for (target, head) in [(STANDALONE, FIRST_PADDED), (PIPELINE, FIRST_PIPELINE)] {
            assert_exchange(
                proxy,
                &origin,
                target,
                &request,
                &[head, SECOND].concat(),
                &response,
            )
            .await;
        }
        assert_exchange(
            proxy,
            &origin,
            PIPELINE,
            EXISTING,
            EXISTING_PIPELINE,
            RESPONSE,
        )
        .await;
        assert_exchange(proxy, &origin, PIPELINE, OPAQUE, OPAQUE, OPAQUE_REPLY).await;
    })
    .await
    .expect("the owned SOCKS HTTP padding exchanges timed out");
}

#[tokio::test]
async fn anti_dpi_http_host_trailing_tab_preserves_port_and_request_tail() {
    const REQUEST: &[u8] = b"POST /one HTTP/1.1\r\nX-Lead: unchanged\r\nHost: \tservice.test:8443 \t\r\nContent-Length: 12\r\n\r\nHost: body!\n";
    const TABBED: &[u8] = b"POST /one HTTP/1.1\r\nX-Lead: unchanged\r\nHost: \tservice.test:8443 \t\t\r\nContent-Length: 12\r\n\r\nHost: body!\n";
    const PIPELINED: &[u8] = b"POST /one HTTP/1.1\r\nX-Lead: unchanged\r\nX-Padding: 00000\r\nhOsT:service.test:8443\t\r\nContent-Length: 12\r\n\r\nHost: body!\n";

    let (_directory, _process, proxy, origin) = start_host_profile_pair(
        json!({"strategy": "http_host_case", "host_trailing_tab": true}),
        json!({
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "http_host_case", "host_trailing_tab": true,
                        "host_spelling": "hOsT", "trim_host_ows": true, "host_padding_bytes": 5},
            "tcp_write_split": {"first_write_bytes": 5},
        }),
    )
    .await;
    timeout(Duration::from_secs(8), async {
        let request = [REQUEST, SECOND].concat();
        let response = [FIRST_RESPONSE, RESPONSE].concat();
        for (target, head) in [(STANDALONE, TABBED), (PIPELINE, PIPELINED)] {
            assert_exchange(
                proxy,
                &origin,
                target,
                &request,
                &[head, SECOND].concat(),
                &response,
            )
            .await;
        }
    })
    .await
    .expect("the owned SOCKS HTTP trailing tab exchanges timed out");
}

#[tokio::test]
async fn anti_dpi_http_host_trailing_dot_preserves_port_and_absolute_form() {
    const REQUEST: &[u8] = b"POST /one HTTP/1.1\r\nX-Lead: unchanged\r\nHost: \tservice.test:8443 \t\r\nContent-Length: 12\r\n\r\nHost: body!\n";
    const DOTTED: &[u8] = b"POST /one HTTP/1.1\r\nX-Lead: unchanged\r\nHost: \tservice.test.:8443 \t\r\nContent-Length: 12\r\n\r\nHost: body!\n";
    const PIPELINED: &[u8] = b"POST /one HTTP/1.1\r\nX-Lead: unchanged\r\nX-Padding: 00000\r\nhOsT:service.test.:8443\t\r\nContent-Length: 12\r\n\r\nHost: body!\n";
    const ALREADY_DOTTED: &[u8] = b"GET /dotted HTTP/1.1\r\nHost: \tservice.test.:8443 \t\r\n\r\n";
    const DOTTED_PIPELINED: &[u8] =
        b"GET /dotted HTTP/1.1\r\nX-Padding: 00000\r\nhOsT:service.test.:8443\t\r\n\r\n";
    const ABSOLUTE: &[u8] =
        b"GET http://service.test:8443/path?q=a%20b HTTP/1.1\r\nHost: \tservice.test:8443 \t\r\n\r\n";
    const ABSOLUTE_PIPELINED: &[u8] =
        b"GET http://service.test:8443/path?q=a%20b HTTP/1.1\r\nX-Padding: 00000\r\nhOsT:service.test:8443\t\r\n\r\n";

    let (_directory, _process, proxy, origin) = start_host_profile_pair(
        json!({"strategy": "http_host_case", "host_trailing_dot": true}),
        json!({
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "http_host_case", "host_trailing_dot": true,
                        "host_spelling": "hOsT", "trim_host_ows": true,
                        "host_trailing_tab": true, "host_padding_bytes": 5},
            "tcp_write_split": {"first_write_bytes": 5},
        }),
    )
    .await;
    timeout(Duration::from_secs(8), async {
        let request = [REQUEST, SECOND].concat();
        let response = [FIRST_RESPONSE, RESPONSE].concat();
        for (target, head) in [(STANDALONE, DOTTED), (PIPELINE, PIPELINED)] {
            assert_exchange(
                proxy,
                &origin,
                target,
                &request,
                &[head, SECOND].concat(),
                &response,
            )
            .await;
        }
        assert_exchange(
            proxy,
            &origin,
            PIPELINE,
            ALREADY_DOTTED,
            DOTTED_PIPELINED,
            RESPONSE,
        )
        .await;
        assert_exchange(
            proxy,
            &origin,
            PIPELINE,
            ABSOLUTE,
            ABSOLUTE_PIPELINED,
            RESPONSE,
        )
        .await;
    })
    .await
    .expect("the owned SOCKS HTTP trailing dot exchanges timed out");
}

#[tokio::test]
async fn anti_dpi_http_host_space_move_preserves_length_and_request_tail() {
    const UA_FIRST: &[u8] = b"POST /one HTTP/1.1\r\nUser-Agent: agent-a/1.0 \t\r\nHost: \tservice.test:8443 \t\r\nContent-Length: 12\r\n\r\nHost: body!\n";
    const UA_FIRST_MOVED: &[u8] = b"POST /one HTTP/1.1\r\nUser-Agent: agent-a/1.0 \t \r\nHost:\tservice.test:8443 \t\r\nContent-Length: 12\r\n\r\nHost: body!\n";
    const HOST_FIRST: &[u8] = b"POST /one HTTP/1.1\r\nHost:  service.test:8443 \t\r\nuSeR-aGeNt: agent-b/1.0\r\nContent-Length: 12\r\n\r\nHost: body!\n";
    const HOST_FIRST_MOVED: &[u8] = b"POST /one HTTP/1.1\r\nhOsT: service.test:8443 \t\r\nuSeR-aGeNt: agent-b/1.0 \r\nContent-Length: 12\r\n\r\nHost: body!\n";
    const DUPLICATE_UA: &[u8] = b"GET /duplicate HTTP/1.1\r\nHost: service.test:8443\r\nUser-Agent: first\r\nuser-agent: second\r\n\r\n";

    let (_directory, _process, proxy, origin) = start_host_profile_pair(
        json!({"strategy": "http_host_case", "move_host_space_to_user_agent": true}),
        json!({
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "http_host_case", "host_spelling": "hOsT",
                        "move_host_space_to_user_agent": true},
            "tcp_write_split": {"first_write_bytes": 5},
        }),
    )
    .await;
    timeout(Duration::from_secs(8), async {
        let response = [FIRST_RESPONSE, RESPONSE].concat();
        for (target, original, prepared) in [
            (STANDALONE, UA_FIRST, UA_FIRST_MOVED),
            (PIPELINE, HOST_FIRST, HOST_FIRST_MOVED),
        ] {
            assert_eq!(original.len(), prepared.len());
            assert_exchange(
                proxy,
                &origin,
                target,
                &[original, SECOND].concat(),
                &[prepared, SECOND].concat(),
                &response,
            )
            .await;
        }
        assert_exchange(
            proxy,
            &origin,
            STANDALONE,
            DUPLICATE_UA,
            DUPLICATE_UA,
            RESPONSE,
        )
        .await;
    })
    .await
    .expect("the owned SOCKS HTTP Host-space exchanges timed out");
}
