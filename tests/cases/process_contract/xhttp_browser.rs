use super::{Process, available_address};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};

const DIALER: &str = "BLAZECORE_XHTTP_BROWSER_DIALER";
const MODE_ERROR: &str = "XHTTP Browser Dialer supports packet-up";
const POSITION_ERROR: &str = "XHTTP Browser Dialer requires a first-hop proxy";

fn outbound(mode: &str) -> Value {
    json!({
        "address": "127.0.0.1:443",
        "protocol": {
            "type": "xhttp", "mode": mode, "protocol": {"type": "socks"}
        }
    })
}

fn later_hop(mode: &str) -> Value {
    json!([
        {"address": "127.0.0.1:1080", "protocol": {"type": "socks"}},
        outbound(mode)
    ])
}

fn listener(address: SocketAddr, chain: Value) -> Value {
    json!({
        "address": address.to_string(),
        "protocol": {"type": "socks"},
        "rules": [{"mask": "0.0.0.0/0", "action": "allow", "client_chain": chain}]
    })
}

fn write_config(path: &Path, entries: Value) {
    std::fs::write(path, serde_yaml::to_string(&entries).unwrap()).unwrap();
}

fn command(path: &Path, arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args(arguments)
        .args(["-t", "1"])
        .arg(path)
        .env_remove(DIALER)
        .env_remove("xray.browser.dialer")
        .env_remove("XRAY_BROWSER_DIALER");
    command
}

#[test]
fn xhttp_browser_check_uses_effective_mode_without_binding_any_listener() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bound = occupied.local_addr().unwrap();
    for (mode, success) in [("auto", true), ("packet-up", true), ("stream-up", false)] {
        write_config(&path, json!([listener(bound, outbound(mode))]));
        let check = command(&path, &["check"])
            .env(DIALER, bound.to_string())
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&check.stderr);
        assert_eq!(check.status.success(), success, "{mode}: {error}");
        assert_eq!(error.contains(MODE_ERROR), !success, "{error}");
    }
    assert!(
        command(&path, &["check"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn xhttp_browser_check_rejects_a_later_hop_in_a_named_chain() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let chain = json!({"chain": later_hop("packet-up")});
    write_config(
        &path,
        json!([
            {"client_group": "outer", "client_chains": [chain]},
            listener(available_address(), json!("outer"))
        ]),
    );
    let check = command(&path, &["check"])
        .env(DIALER, "127.0.0.1:0")
        .output()
        .unwrap();
    assert_eq!(check.status.code(), Some(1));
    let error = String::from_utf8_lossy(&check.stderr);
    assert!(error.contains(POSITION_ERROR), "{error}");
}

#[tokio::test]
async fn xhttp_browser_inline_later_hop_fails_check_and_startup() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    write_config(
        &path,
        json!([listener(available_address(), later_hop("packet-up"))]),
    );
    let check = command(&path, &["check"])
        .env(DIALER, "127.0.0.1:0")
        .output()
        .unwrap();
    assert_eq!(check.status.code(), Some(1));
    let error = String::from_utf8_lossy(&check.stderr);
    assert!(error.contains(POSITION_ERROR), "{error}");
    let mut child = start(&path);
    child.wait_for(POSITION_ERROR).await;
    assert_eq!(child.exit().await.code(), Some(1));
}

#[tokio::test]
async fn xhttp_browser_allows_unused_group_until_it_is_exposed_to_probes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let group = json!({
        "client_group": "unused",
        "client_chains": [{"chain": later_hop("packet-up")}, outbound("stream-up")]
    });
    let server = listener(available_address(), json!("direct"));
    write_config(&path, json!([&group, &server]));
    let check = command(&path, &["check"])
        .env(DIALER, "127.0.0.1:0")
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let mut child = start(&path);
    child.wait_for("Servers ready").await;
    drop(child);
    let api = json!({"clash_api_address": available_address().to_string(), "secret": "test"});
    write_config(&path, json!([group, server, api]));
    let check = command(&path, &["check"])
        .env(DIALER, "127.0.0.1:0")
        .output()
        .unwrap();
    assert_eq!(check.status.code(), Some(1));
    let error = String::from_utf8_lossy(&check.stderr);
    assert!(error.contains(POSITION_ERROR), "{error}");
}

#[test]
fn xhttp_browser_allows_unused_rule_group_in_a_cache_only_catalog() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    write_config(
        &path,
        json!([
            {"cache_file_path": directory.path().join("cache.db")},
            {
                "rule_group": "unused",
                "rules": [{"mask": "0.0.0.0/0", "action": "allow", "client_chain": outbound("stream-up")}]
            },
            listener(available_address(), json!("direct"))
        ]),
    );
    let check = command(&path, &["check"])
        .env(DIALER, "127.0.0.1:0")
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
}

fn start(path: &Path) -> Process {
    Process::from_child(
        command(path, &["--no-reload"])
            .env(DIALER, "127.0.0.1:0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

#[tokio::test]
async fn xhttp_browser_startup_rejects_the_same_unsupported_mode() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    write_config(
        &path,
        json!([listener(available_address(), outbound("stream-up"))]),
    );
    let mut child = start(&path);
    child.wait_for(MODE_ERROR).await;
    assert_eq!(child.exit().await.code(), Some(1));
}

#[cfg(unix)]
#[tokio::test]
async fn xhttp_browser_invalid_reload_retains_the_running_generation() {
    use super::{forward, roundtrip};
    use tokio::net::TcpStream;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    std::fs::write(&path, forward(address, echo.local_addr())).unwrap();
    let mut child = start(&path);
    child.wait_for("Servers ready").await;
    let mut existing = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut existing).await;

    write_config(&path, json!([listener(address, outbound("stream-up"))]));
    child.signal(libc::SIGHUP);
    child.wait_for(MODE_ERROR).await;
    roundtrip(&mut existing).await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}
