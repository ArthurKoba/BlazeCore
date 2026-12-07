use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use bytes::Bytes;
use h2::client::SendRequest;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket, UnixStream};
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;
use uuid::Uuid;

use super::{Process, request_io};

const ENDPOINT: &str = "/v1/inbound-access";
const AUTH: (&str, &str) = ("Authorization", "Bearer fixture-token");
const FIRST: &str = "963aad48-3783-43c0-947a-a30c81733cfc";
const SECOND: &str = "9a7cac52-f9f2-4c12-bd69-5fe35f8cafc8";
const FIRST_KEY: &str = "09099e39-6a7f-4ca6-9207-095bbbd17a09";
const SECOND_KEY: &str = "3204c50f-d825-4483-acda-1a58805ab310";
const NEW_KEY: &str = "3a51766d-599b-479d-999d-89ab33314f75";
const VMESS_KEY: &str = "02955e32-9ea1-4a75-a199-7a41d07d97ec";

struct Fixture {
    directory: tempfile::TempDir,
    config: PathBuf,
    socket: PathBuf,
    entry: SocketAddr,
    trojan: SocketAddr,
    vmess: SocketAddr,
    public_api: SocketAddr,
    reservations: Option<[std::net::TcpListener; 4]>,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = directory.path().join("admin.sock");
        let config = directory.path().join("config.json");
        let entry = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let trojan = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let vmess = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let public_api = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fixture = Self {
            entry: entry.local_addr().unwrap(),
            trojan: trojan.local_addr().unwrap(),
            vmess: vmess.local_addr().unwrap(),
            public_api: public_api.local_addr().unwrap(),
            reservations: Some([entry, trojan, vmess, public_api]),
            directory,
            config,
            socket,
        };
        fixture.write("managed");
        fixture
    }

    fn write(&self, name: &str) {
        self.write_entry(
            name,
            json!({"protocol":{"type":"vless","managed_users":true}}),
        );
    }

    fn reserve_udp_entry(&mut self) -> std::net::UdpSocket {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        self.entry = socket.local_addr().unwrap();
        socket
    }

    fn write_managed_quic_entry(&mut self, protocol: &str) -> std::net::UdpSocket {
        let socket = self.reserve_udp_entry();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        self.write_entry(
            protocol,
            json!({
                "transport":"quic",
                "quic_settings":{
                    "cert":certificate.cert.pem(),"key":certificate.signing_key.serialize_pem(),
                    "num_endpoints":1,"alpn_protocols":["h3"]
                },
                "protocol":{"type":protocol,"managed_users":true}
            }),
        );
        socket
    }

    fn write_entry(&self, name: &str, mut entry: Value) {
        entry["name"] = json!(name);
        entry["address"] = json!(self.entry.to_string());
        let config = json!([
            {"clash_api_path": self.socket, "secret": "fixture-token", "management_api": true},
            {"clash_api_address": self.public_api.to_string(), "secret": "fixture-token"},
            entry,
            {"name": "managed-trojan", "address": self.trojan.to_string(),
             "protocol": {"type": "trojan", "managed_users": true}},
            {"name": "managed-vmess", "address": self.vmess.to_string(),
             "protocol": {"type": "vmess", "cipher": "aes-128-gcm", "managed_users": true}}
        ]);
        std::fs::write(&self.config, serde_json::to_vec(&config).unwrap()).unwrap();
    }

    async fn start(&mut self) -> Process {
        self.start_with_arguments(&["--no-reload"]).await
    }

    async fn start_with_arguments(&mut self, arguments: &[&str]) -> Process {
        drop(self.reservations.take());
        let mut process = Process::start(&self.config, arguments);
        process.wait_for("Servers ready").await;
        process
    }

    async fn get(&self) -> Value {
        let (status, body) = admin(&self.socket, "GET", Value::Null, &[AUTH]).await;
        assert_eq!(status, 200);
        body
    }

    async fn post(&self, body: Value) -> (u16, Value) {
        admin(&self.socket, "POST", body, &[AUTH]).await
    }
}

async fn admin(socket: &Path, method: &str, body: Value, headers: &[(&str, &str)]) -> (u16, Value) {
    admin_at(socket, method, ENDPOINT, body, headers).await
}

async fn admin_at(
    socket: &Path,
    method: &str,
    endpoint: &str,
    body: Value,
    headers: &[(&str, &str)],
) -> (u16, Value) {
    let stream = UnixStream::connect(socket).await.unwrap();
    let (status, _, value) = request_io(stream, method, endpoint, body, headers).await;
    (status, value)
}

fn grant(subject: &str, credential: &str) -> Value {
    grant_with_credentials(subject, json!([{"protocol":"vless","uuid":credential}]))
}

fn grant_with_credentials(subject: &str, credentials: Value) -> Value {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    json!({"subject":subject, "credentials": credentials, "expires_at":time.as_secs() + 120})
}

fn mutation(snapshot: &Value, change: Value) -> Value {
    json!({"epoch":snapshot["epoch"], "revision":snapshot["revision"], "change":change})
}

async fn echoes() -> (SocketAddr, SocketAddr, AbortOnDropHandle<()>) {
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addresses = (tcp.local_addr().unwrap(), udp.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        let mut bytes = [0; 1024];
        loop {
            tokio::select! {
                _inbound = tcp.accept() => {
                    let (stream, _) = _inbound.unwrap();
                    sessions.spawn(async move {
                        let (mut reader, mut writer) = stream.into_split();
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    });
                }
                _datagram = udp.recv_from(&mut bytes) => {
                    let (size, peer) = _datagram.unwrap();
                    udp.send_to(&bytes[..size], peer).await.unwrap();
                }
                _ = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
    });
    (addresses.0, addresses.1, AbortOnDropHandle::new(task))
}

async fn vless(entry: SocketAddr, destination: SocketAddr, key: &str, command: u8) -> TcpStream {
    let mut stream = TcpStream::connect(entry).await.unwrap();
    let mut prefix = vec![0];
    prefix.extend_from_slice(Uuid::parse_str(key).unwrap().as_bytes());
    prefix.extend([0, command]);
    prefix.extend(destination.port().to_be_bytes());
    prefix.extend([1, 127, 0, 0, 1]);
    stream.write_all(&prefix).await.unwrap();
    stream
}

async fn exchange(stream: &mut TcpStream, request: &[u8], expected: &[u8]) {
    let mut result = vec![0; expected.len()];
    timeout(Duration::from_secs(3), async {
        stream.write_all(request).await.unwrap();
        stream.read_exact(&mut result).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(result, expected);
}

async fn trojan(entry: SocketAddr, destination: SocketAddr, password: &str) -> TcpStream {
    let mut stream = TcpStream::connect(entry).await.unwrap();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA224, password.as_bytes());
    let mut hash = String::with_capacity(56);
    for byte in digest.as_ref() {
        write!(&mut hash, "{byte:02x}").unwrap();
    }
    let mut request = hash.into_bytes();
    request.extend(b"\r\n\x01\x01");
    request.extend(Ipv4Addr::LOCALHOST.octets());
    request.extend(destination.port().to_be_bytes());
    request.extend(b"\r\n");
    stream.write_all(&request).await.unwrap();
    stream
}

async fn closed(stream: &mut TcpStream) {
    let result = timeout(Duration::from_secs(3), stream.read(&mut [0]))
        .await
        .unwrap();
    assert!(matches!(result, Ok(0) | Err(_)), "unexpected admitted data");
}

async fn assert_socks_denied(proxy: SocketAddr, destination: SocketAddr) {
    if let Some(mut pending) = socks_attempt(proxy, destination).await {
        let _ = pending.write_all(b"denied").await;
        closed(&mut pending).await;
    }
}

async fn start_proxy_client(
    directory: &Path,
    upstream: SocketAddr,
    mut outbound: Value,
) -> (SocketAddr, Process) {
    let proxy = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = proxy.local_addr().unwrap();
    outbound["address"] = json!(upstream.to_string());
    let config = json!([{
        "address":address.to_string(), "protocol":{"type":"socks"},
        "rules":[{"mask":"0.0.0.0/0","action":"allow","client_chain":outbound}]
    }]);
    let path = directory.join("proxy-client.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    drop(proxy);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    (address, process)
}

async fn socks_attempt(proxy: SocketAddr, destination: SocketAddr) -> Option<TcpStream> {
    timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut auth = [0; 2];
        stream.read_exact(&mut auth).await.unwrap();
        assert_eq!(auth, [5, 0]);
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend(destination.port().to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 5);
        (reply[1] == 0).then_some(stream)
    })
    .await
    .unwrap()
}

async fn assert_tcp_rejects_large_body(address: SocketAddr, size: usize) {
    let mut socket = TcpStream::connect(address).await.unwrap();
    let (auth, token) = AUTH;
    let head = format!(
        "POST {ENDPOINT} HTTP/1.1\r\nHost: localhost\r\n{auth}: {token}\r\nContent-Length: {size}\r\n\r\n"
    );
    socket.write_all(head.as_bytes()).await.unwrap();
    let mut status = [0; 12];
    timeout(Duration::from_secs(3), socket.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&status, b"HTTP/1.1 413");
}

#[tokio::test]
async fn managed_vmess_uses_a_live_grant_and_revokes_its_relay() {
    let mut fixture = Fixture::new();
    let (tcp, _, _echo) = echoes().await;
    let _core = fixture.start().await;
    let active = grant_with_credentials(FIRST, json!([{"protocol":"vmess","uuid":VMESS_KEY}]));
    let other = grant_with_credentials(SECOND, json!([{"protocol":"vmess","uuid":NEW_KEY}]));
    let write = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[other, active]}),
    );
    assert_eq!(fixture.post(write).await.0, 200);
    let (proxy, _vmess_client) = start_proxy_client(
        fixture.directory.path(),
        fixture.vmess,
        json!({"protocol":{"type":"vmess","cipher":"aes-128-gcm","user_id":VMESS_KEY}}),
    )
    .await;
    let mut stream = socks_attempt(proxy, tcp)
        .await
        .expect("VMess grant admits the client");
    exchange(&mut stream, b"vmess", b"vmess").await;
    let snapshot = fixture.get().await;
    assert_eq!(snapshot["subjects"][0]["upload"], "5");
    assert_eq!(snapshot["subjects"][0]["download"], "5");
    let revoke = mutation(&snapshot, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
    closed(&mut stream).await;
    assert_socks_denied(proxy, tcp).await;
}

#[tokio::test]
async fn managed_anytls_attributes_tcp_and_udp_and_revokes_live_sessions() {
    let mut fixture = Fixture::new();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fixture.write_entry(
        "managed-anytls",
        json!({"protocol":{"type":"tls","default_target":{
            "cert":certificate.cert.pem(),"key":certificate.signing_key.serialize_pem(),
            "protocol":{"type":"anytls","managed_users":true}
        }}}),
    );
    let (tcp, udp, _echo) = echoes().await;
    let _core = fixture.start().await;
    let password = "anytls-fixture-password";
    let (proxy, _client) = start_proxy_client(
        fixture.directory.path(),
        fixture.entry,
        json!({"protocol":{"type":"tls","verify":false,"sni_hostname":"localhost",
            "protocol":{"type":"anytls","password":password}
        }}),
    )
    .await;
    assert_socks_denied(proxy, tcp).await;
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[
            grant_with_credentials(FIRST, json!([{"protocol":"anytls","password":password}])),
            grant_with_credentials(SECOND, json!([{"protocol":"trojan","password":"other-secret"}]))
        ]}),
    );
    assert_eq!(fixture.post(add).await.0, 200);
    let mut stream = socks_attempt(proxy, tcp).await.unwrap();
    exchange(&mut stream, b"stream", b"stream").await;
    let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    assert_eq!(
        association.send_to(udp, b"datagram").await.unwrap(),
        b"datagram"
    );
    let mut unrelated = trojan(fixture.trojan, tcp, "other-secret").await;
    exchange(&mut unrelated, b"other", b"other").await;

    let before = fixture.get().await;
    let subject = &before["subjects"][0];
    assert_eq!(subject["subject"], FIRST);
    assert_eq!(subject["upload"], "14");
    assert_eq!(subject["download"], "14");
    let revoke = mutation(&before, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
    closed(&mut stream).await;
    assert!(
        association
            .send_to_with_timeout(SocksDestination::Ip(udp), b"denied", Duration::from_secs(1))
            .await
            .is_err()
    );
    assert_socks_denied(proxy, tcp).await;
    exchange(&mut unrelated, b"ok", b"ok").await;
    let after = fixture.get().await;
    assert_eq!(after["subjects"][0]["upload"], "14");
    assert_eq!(after["subjects"][0]["download"], "14");
    assert_eq!(after["subjects"][1]["upload"], "7");
    assert_eq!(after["subjects"][1]["download"], "7");
}

async fn assert_managed_transport(server: Value, client: Value) {
    let mut fixture = Fixture::new();
    let udp_reservation = (server["transport"] == "quic").then(|| fixture.reserve_udp_entry());
    fixture.write_entry("managed-transport", server);
    let (tcp, _, _echo) = echoes().await;
    drop(udp_reservation);
    let mut core = fixture.start().await;
    grant_managed_transport_subjects(&fixture).await;
    let (proxy, mut client) =
        start_proxy_client(fixture.directory.path(), fixture.entry, client).await;
    let (mut first, mut second, mut unrelated) =
        connect_managed_transport_subjects(&fixture, proxy, tcp, &mut core, &mut client).await;
    assert_managed_transport_revocation(&fixture, &mut first, &mut second, &mut unrelated).await;
}

async fn grant_managed_transport_subjects(fixture: &Fixture) {
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[
            grant(FIRST, FIRST_KEY),
            grant_with_credentials(SECOND, json!([{"protocol":"trojan","password":"other-secret"}]))
        ]}),
    );
    assert_eq!(fixture.post(add).await.0, 200);
}

async fn connect_managed_transport_subjects(
    fixture: &Fixture,
    proxy: SocketAddr,
    tcp: SocketAddr,
    core: &mut Process,
    client: &mut Process,
) -> (TcpStream, TcpStream, TcpStream) {
    let Some(mut first) = socks_attempt(proxy, tcp).await else {
        let server = std::iter::from_fn(|| core.lines.try_recv().ok()).collect::<Vec<_>>();
        let client = std::iter::from_fn(|| client.lines.try_recv().ok()).collect::<Vec<_>>();
        panic!("managed transport denied a valid subject\nserver: {server:?}\nclient: {client:?}");
    };
    exchange(&mut first, b"one", b"one").await;
    let mut second = socks_attempt(proxy, tcp).await.unwrap();
    exchange(&mut second, b"two", b"two").await;
    let mut unrelated = trojan(fixture.trojan, tcp, "other-secret").await;
    exchange(&mut unrelated, b"other", b"other").await;
    (first, second, unrelated)
}

async fn revoke_managed_transport_subject(fixture: &Fixture) {
    let before = fixture.get().await;
    let subject = &before["subjects"][0];
    assert_eq!(subject["subject"], FIRST);
    assert_eq!(subject["upload"], "6");
    assert_eq!(subject["download"], "6");
    assert_eq!(subject["active_sessions"], 2);
    let revoke = mutation(&before, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
}

async fn assert_managed_transport_revocation(
    fixture: &Fixture,
    first: &mut TcpStream,
    second: &mut TcpStream,
    unrelated: &mut TcpStream,
) {
    revoke_managed_transport_subject(fixture).await;
    closed(first).await;
    closed(second).await;
    exchange(unrelated, b"ok", b"ok").await;
    let after = fixture.get().await;
    assert_eq!(after["subjects"][0]["upload"], "6");
    assert_eq!(after["subjects"][0]["download"], "6");
    assert_eq!(after["subjects"][1]["upload"], "7");
    assert_eq!(after["subjects"][1]["download"], "7");
}

async fn start_hysteria2_client(
    directory: &Path,
    upstream: SocketAddr,
    password: &str,
) -> (SocketAddr, Process) {
    start_proxy_client(
        directory,
        upstream,
        json!({
            "transport":"quic",
            "quic_settings":{"verify":false,"sni_hostname":"localhost","num_endpoints":1},
            "protocol":{"type":"hysteria2","password":password}
        }),
    )
    .await
}

#[tokio::test]
async fn managed_hysteria2_revokes_one_quic_connection_and_its_tcp_and_udp_flows() {
    let mut fixture = Fixture::new();
    let entry = fixture.write_managed_quic_entry("hysteria2");
    let (tcp, udp, _echo) = echoes().await;
    drop(entry);
    let mut core = fixture
        .start_with_arguments(&["--no-reload", "--threads", "2"])
        .await;
    let password = "hysteria2-fixture-first";
    let other_password = "hysteria2-fixture-second";
    let (proxy, mut client) =
        start_hysteria2_client(fixture.directory.path(), fixture.entry, password).await;
    assert_socks_denied(proxy, tcp).await;
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[
            grant_with_credentials(FIRST, json!([{"protocol":"hysteria2","password":password}])),
            grant_with_credentials(SECOND, json!([{"protocol":"hysteria2","password":other_password}]))
        ]}),
    );
    assert_eq!(fixture.post(add).await.0, 200);
    let other_files = tempfile::tempdir().unwrap();
    let (other_proxy, _other_client) =
        start_hysteria2_client(other_files.path(), fixture.entry, other_password).await;
    let Some(mut stream) = socks_attempt(proxy, tcp).await else {
        let server = std::iter::from_fn(|| core.lines.try_recv().ok()).collect::<Vec<_>>();
        let client = std::iter::from_fn(|| client.lines.try_recv().ok()).collect::<Vec<_>>();
        panic!(
            "managed Hysteria2 denied an active subject\nserver: {server:?}\nclient: {client:?}"
        );
    };
    exchange(&mut stream, b"stream", b"stream").await;
    let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    assert_eq!(
        association.send_to(udp, b"datagram").await.unwrap(),
        b"datagram"
    );
    let mut unrelated = socks_attempt(other_proxy, tcp).await.unwrap();
    exchange(&mut unrelated, b"other", b"other").await;

    let before = fixture.get().await;
    assert_subject_totals(&before, "14", "5");
    assert_eq!(before["subjects"][0]["active_sessions"], 1);
    assert_eq!(before["subjects"][1]["active_sessions"], 1);
    let revoke = mutation(&before, json!({"op":"revoke","subject":FIRST}));
    revoke_hysteria2_under_udp_load(&fixture, revoke, &association, &mut stream).await;
    assert!(
        association
            .send_to_with_timeout(SocksDestination::Ip(udp), b"denied", Duration::from_secs(1))
            .await
            .is_err()
    );
    assert_socks_denied(proxy, tcp).await;
    exchange(&mut unrelated, b"ok", b"ok").await;
    let after = fixture.get().await;
    let first = &after["subjects"][0];
    assert!(first["upload"].as_str().unwrap().parse::<u64>().unwrap() >= 18);
    assert_eq!(first["download"], "14");
    assert_eq!(after["subjects"][1]["upload"], "7");
    assert_eq!(after["subjects"][1]["download"], "7");
}

fn tuic_grant(subject: &str, uuid: &str, password: &str) -> Value {
    grant_with_credentials(
        subject,
        json!([{"protocol":"tuic","uuid":uuid,"password":password}]),
    )
}

async fn start_tuic_client(
    upstream: SocketAddr,
    uuid: &str,
    password: &str,
    udp_mode: &str,
) -> (SocketAddr, Process, tempfile::TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let (proxy, client) = start_proxy_client(directory.path(), upstream, json!({
        "transport":"quic",
        "quic_settings":{"verify":false,"sni_hostname":"localhost","num_endpoints":1},
        "protocol":{"type":"tuic","uuid":uuid,"password":password,"udp_enabled":true,"udp_relay_mode":udp_mode}
    })).await;
    (proxy, client, directory)
}

#[tokio::test]
async fn managed_tuic_rotates_the_password_and_preserves_the_other_connection() {
    let mut fixture = Fixture::new();
    let entry = fixture.write_managed_quic_entry("tuic");
    let (tcp, udp, _echo) = echoes().await;
    drop(entry);
    let _core = fixture
        .start_with_arguments(&["--no-reload", "--threads", "2"])
        .await;
    let password = "tuic-fixture-first";
    let other_password = "tuic-fixture-second";
    let (proxy, _client, _files) =
        start_tuic_client(fixture.entry, FIRST_KEY, password, "native").await;
    assert_socks_denied(proxy, tcp).await;
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[
            tuic_grant(FIRST, FIRST_KEY, password), tuic_grant(SECOND, SECOND_KEY, other_password)
        ]}),
    );
    assert_eq!(fixture.post(add).await.0, 200);
    let (other_proxy, _other_client, _other_files) =
        start_tuic_client(fixture.entry, SECOND_KEY, other_password, "quic").await;
    let mut first = socks_attempt(proxy, tcp).await.unwrap();
    let mut other = socks_attempt(other_proxy, tcp).await.unwrap();
    exchange(&mut first, b"stream", b"stream").await;
    exchange(&mut other, b"peer", b"peer").await;
    let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let other_association = Socks5UdpAssociation::connect("127.0.0.1", other_proxy.port())
        .await
        .unwrap();
    assert_eq!(
        association.send_to(udp, b"datagram").await.unwrap(),
        b"datagram"
    );
    assert_eq!(
        other_association.send_to(udp, b"uni").await.unwrap(),
        b"uni"
    );

    let before = fixture.get().await;
    assert_subject_totals(&before, "14", "7");
    assert_eq!(before["subjects"][0]["active_sessions"], 1);
    assert_eq!(before["subjects"][1]["active_sessions"], 1);
    let conflict = mutation(
        &before,
        json!({"op":"upsert","grant":tuic_grant(SECOND, FIRST_KEY, other_password)}),
    );
    assert_eq!(fixture.post(conflict).await.0, 409);
    let replacement = "tuic-fixture-rotated";
    let rotate = mutation(
        &before,
        json!({"op":"upsert","grant":tuic_grant(FIRST, FIRST_KEY, replacement)}),
    );
    assert_eq!(fixture.post(rotate).await.0, 200);
    closed(&mut first).await;
    assert!(
        association
            .send_to_with_timeout(SocksDestination::Ip(udp), b"denied", Duration::from_secs(1))
            .await
            .is_err()
    );
    assert_socks_denied(proxy, tcp).await;
    exchange(&mut other, b"ok", b"ok").await;
    let (new_proxy, _new_client, _new_files) =
        start_tuic_client(fixture.entry, FIRST_KEY, replacement, "native").await;
    let mut rotated = socks_attempt(new_proxy, tcp).await.unwrap();
    exchange(&mut rotated, b"new", b"new").await;
    assert_subject_totals(&fixture.get().await, "17", "9");
}

async fn revoke_hysteria2_under_udp_load(
    fixture: &Fixture,
    revoke: Value,
    association: &Socks5UdpAssociation,
    stream: &mut TcpStream,
) {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let destination = SocksDestination::Ip(sink.local_addr().unwrap());
    let frame = encode_udp_datagram(&destination, b"load").unwrap();
    let load = async {
        loop {
            for _ in 0..8 {
                association
                    .socket()
                    .send_to(&frame, association.relay_addr())
                    .await
                    .unwrap();
            }
            tokio::task::yield_now().await;
        }
    };
    let revoke = async {
        let mut data = [0; 8];
        let size = timeout(Duration::from_secs(3), sink.recv(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data[..size], b"load");
        assert_eq!(fixture.post(revoke).await.0, 200);
        closed(stream).await;
    };
    tokio::select! {
        () = revoke => (),
        _ = load => unreachable!(),
    }
}

#[tokio::test]
async fn managed_vless_attributes_and_revokes_h2mux_children() {
    let mut fixture = Fixture::new();
    let (tcp, _, _echo) = echoes().await;
    let _core = fixture.start().await;
    let grant = mutation(
        &fixture.get().await,
        json!({"op":"upsert","grant":grant(FIRST, FIRST_KEY)}),
    );
    assert_eq!(fixture.post(grant).await.0, 200);
    let (mut mux, _driver) = open_h2mux(fixture.entry).await;
    let (_first_upload, mut first) = h2mux_echo(&mut mux, tcp, b"one").await;
    let (_second_upload, mut second) = h2mux_echo(&mut mux, tcp, b"two").await;
    let before = fixture.get().await;
    let subject = &before["subjects"][0];
    assert_eq!(subject["upload"], "6");
    assert_eq!(subject["download"], "6");
    assert_eq!(subject["active_sessions"], 1);
    let revoke = mutation(&before, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
    for body in [&mut first, &mut second] {
        let next = timeout(Duration::from_secs(3), body.data()).await.unwrap();
        assert!(matches!(next, None | Some(Err(_))));
    }
}

async fn open_h2mux(entry: SocketAddr) -> (SendRequest<Bytes>, AbortOnDropHandle<()>) {
    const DESTINATION: &[u8] = b"sp.mux.sing-box.arpa";
    let mut stream = TcpStream::connect(entry).await.unwrap();
    let mut request = vec![0];
    request.extend_from_slice(Uuid::parse_str(FIRST_KEY).unwrap().as_bytes());
    request.extend([0, 1]);
    request.extend(444_u16.to_be_bytes());
    request.extend([2, DESTINATION.len() as u8]);
    request.extend(DESTINATION);
    // H2Mux session version zero uses HTTP/2 without padding.
    request.extend([0, 2]);
    stream.write_all(&request).await.unwrap();
    let mut acknowledgement = [0; 2];
    timeout(
        Duration::from_secs(3),
        stream.read_exact(&mut acknowledgement),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(acknowledgement, [0, 0]);
    open_h2_client(stream).await
}

async fn open_h2_client(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) -> (SendRequest<Bytes>, AbortOnDropHandle<()>) {
    let (request, connection) = timeout(Duration::from_secs(3), h2::client::handshake(stream))
        .await
        .unwrap()
        .unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    (request, AbortOnDropHandle::new(driver))
}

async fn h2mux_echo(
    mux: &mut SendRequest<Bytes>,
    destination: SocketAddr,
    payload: &[u8],
) -> (h2::SendStream<Bytes>, h2::RecvStream) {
    let (response, mut send) = mux
        .send_request(
            http::Request::connect("https://localhost")
                .version(http::Version::HTTP_2)
                .body(())
                .unwrap(),
            false,
        )
        .unwrap();
    let mut request = vec![0, 0, 1, 127, 0, 0, 1];
    request.extend(destination.port().to_be_bytes());
    request.extend(payload);
    send.send_data(request.into(), false).unwrap();
    let mut body = timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap()
        .into_body();
    let expected = [b"\0", payload].concat();
    assert_h2_data(&mut body, &expected).await;
    (send, body)
}

async fn assert_h2_data(body: &mut h2::RecvStream, expected: &[u8]) {
    let data = timeout(Duration::from_secs(3), async {
        let mut data = Vec::new();
        while data.len() < expected.len() {
            let frame = body.data().await.unwrap().unwrap();
            body.flow_control().release_capacity(frame.len()).unwrap();
            data.extend_from_slice(&frame);
        }
        data
    })
    .await
    .unwrap();
    assert_eq!(data, expected);
}

async fn open_naive_h2(
    entry: SocketAddr,
    certificate: &rcgen::CertifiedKey<rcgen::KeyPair>,
) -> (SendRequest<Bytes>, AbortOnDropHandle<()>) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let stream = TcpStream::connect(entry).await.unwrap();
    let stream = timeout(
        Duration::from_secs(3),
        connector.connect("localhost".try_into().unwrap(), stream),
    )
    .await
    .unwrap()
    .unwrap();
    open_h2_client(stream).await
}

async fn naive_connect(
    carrier: &mut SendRequest<Bytes>,
    destination: &str,
    credentials: &str,
    expected: http::StatusCode,
) -> (h2::SendStream<Bytes>, h2::RecvStream) {
    let request = http::Request::connect(destination)
        .version(http::Version::HTTP_2)
        .header(
            "proxy-authorization",
            format!("Basic {}", STANDARD.encode(credentials)),
        )
        .body(())
        .unwrap();
    let (response, send) = carrier.send_request(request, false).unwrap();
    let response = timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), expected);
    (send, response.into_body())
}

async fn assert_naive_denied(carrier: &mut SendRequest<Bytes>, destination: &str) {
    let (_send, mut body) = naive_connect(
        carrier,
        destination,
        "first:fixture-one",
        http::StatusCode::BAD_REQUEST,
    )
    .await;
    assert!(
        timeout(Duration::from_secs(3), body.data())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn managed_naiveproxy_revokes_only_the_subjects_connect_streams() {
    use http::StatusCode;

    let mut fixture = Fixture::new();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fixture.write_entry(
        "managed-naiveproxy",
        json!({"protocol":{"type":"tls","default_target":{
            "cert":certificate.cert.pem(),"key":certificate.signing_key.serialize_pem(),
            "protocol":{"type":"naiveproxy","managed_users":true,"padding":false}
        }}}),
    );
    let (tcp, udp, _echo) = echoes().await;
    let _core = fixture.start().await;
    let (mut carrier, _driver) = open_naive_h2(fixture.entry, &certificate).await;
    let target = tcp.to_string();
    assert_naive_denied(&mut carrier, &target).await;
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":[
            grant_with_credentials(FIRST, json!([{"protocol":"naiveproxy","username":"first","password":"fixture-one"}])),
            grant_with_credentials(SECOND, json!([{"protocol":"naiveproxy","username":"second","password":"fixture-two"}]))
        ]}),
    );
    assert_eq!(fixture.post(add).await.0, 200);
    let (mut send_first, mut first) =
        naive_connect(&mut carrier, &target, "first:fixture-one", StatusCode::OK).await;
    let (mut send_second, mut second) =
        naive_connect(&mut carrier, &target, "second:fixture-two", StatusCode::OK).await;
    send_first
        .send_data(Bytes::from_static(b"one"), false)
        .unwrap();
    assert_h2_data(&mut first, b"one").await;
    send_second
        .send_data(Bytes::from_static(b"two"), false)
        .unwrap();
    assert_h2_data(&mut second, b"two").await;

    let (mut send_udp, mut datagrams) = naive_connect(
        &mut carrier,
        "sp.v2.udp-over-tcp.arpa:0",
        "first:fixture-one",
        StatusCode::OK,
    )
    .await;
    let mut request = vec![1, 1, 127, 0, 0, 1];
    request.extend(udp.port().to_be_bytes());
    request.extend(b"\0\x08datagram");
    send_udp.send_data(request.into(), false).unwrap();
    assert_h2_data(&mut datagrams, b"\0\x08datagram").await;

    let before = fixture.get().await;
    assert_subject_totals(&before, "11", "3");
    assert_eq!(before["subjects"][0]["active_sessions"], 2);
    assert_eq!(before["subjects"][1]["active_sessions"], 1);
    let revoke = mutation(&before, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
    for stream in [&mut first, &mut datagrams] {
        let next = timeout(Duration::from_secs(3), stream.data())
            .await
            .unwrap();
        assert!(matches!(next, None | Some(Err(_))));
    }
    assert_naive_denied(&mut carrier, &target).await;
    send_second
        .send_data(Bytes::from_static(b"ok"), false)
        .unwrap();
    assert_h2_data(&mut second, b"ok").await;
    assert_subject_totals(&fixture.get().await, "11", "5");
}

fn assert_subject_totals(snapshot: &Value, first: &str, second: &str) {
    let subjects = snapshot["subjects"].as_array().unwrap();
    assert_eq!(subjects.len(), 2);
    for (account, (subject, bytes)) in subjects.iter().zip([(FIRST, first), (SECOND, second)]) {
        assert_eq!(account["subject"], subject);
        assert_eq!(account["upload"], bytes);
        assert_eq!(account["download"], bytes);
    }
}

#[tokio::test]
async fn managed_vless_attributes_and_revokes_reality_vision() {
    use blazecore_test_support::test_fixture::generate_reality_keypair;

    let files = tempfile::tempdir().unwrap();
    let config = files.path().join("decoy.json");
    // The target's encrypted TLS flight must be large enough for REALITY.
    let names = std::iter::once("localhost".into())
        .chain((0..40).map(|i| format!("fixture-{i}.local.test")))
        .collect::<Vec<_>>();
    let certificate = rcgen::generate_simple_self_signed(names).unwrap();
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = listener.local_addr().unwrap();
    let decoy = json!([{"address":target.to_string(),"protocol":{
        "type":"tls","default_target":{
            "cert":certificate.cert.pem(),"key":certificate.signing_key.serialize_pem(),
            "key_exchange_groups":["X25519MLKEM768"],
            "alpn_protocols":["h2","http/1.1"],"protocol":{"type":"http"}
        }
    }}]);
    std::fs::write(&config, serde_json::to_vec(&decoy).unwrap()).unwrap();
    drop(listener);
    let mut decoy = Process::start(&config, &["--no-reload"]);
    decoy.wait_for("Servers ready").await;
    let (private_key, public_key) = generate_reality_keypair();
    let destination = format!("localhost:{}", target.port());
    assert_managed_transport(
        json!({"protocol":{"type":"tls","reality_targets":{"localhost":{
            "private_key":private_key,"short_ids":["0123456789abcdef"],
            "dest":destination,"vision":true,
            "protocol":{"type":"vless","managed_users":true}
        }}}}),
        json!({"protocol":{"type":"reality","public_key":public_key,
            "short_id":"0123456789abcdef","sni_hostname":"localhost","vision":true,
            "protocol":{"type":"vless","user_id":FIRST_KEY}
        }}),
    )
    .await;
}

#[tokio::test]
async fn managed_vless_attributes_and_revokes_xhttp_over_tls_and_quic() {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = certificate.cert.pem();
    let key = certificate.signing_key.serialize_pem();
    for (http, alpn) in [("h1", "http/1.1"), ("h2", "h2"), ("h3", "h3")] {
        let server = json!({
            "type":"xhttp","path":"/tunnel","http_version":http,
            "protocol":{"type":"vless","managed_users":true}
        });
        let client = json!({
            "type":"xhttp","path":"/tunnel","http_version":http,"mode":"stream-one",
            "protocol":{"type":"vless","user_id":FIRST_KEY}
        });
        let (entry, outbound) = if http == "h3" {
            (
                json!({"protocol":server,"transport":"quic","quic_settings":{
                    "cert":cert,"key":key,"alpn_protocols":[alpn],"num_endpoints":1
                }}),
                json!({"protocol":client,"transport":"quic","quic_settings":{
                    "verify":false,"sni_hostname":"localhost","alpn_protocols":[alpn],"num_endpoints":1
                }}),
            )
        } else {
            (
                json!({"protocol":{"type":"tls","default_tls_target":{
                    "cert":cert,"key":key,"alpn_protocols":[alpn],"protocol":server
                }}}),
                json!({"protocol":{"type":"tls","verify":false,"sni_hostname":"localhost",
                    "alpn_protocols":[alpn],"protocol":client
                }}),
            )
        };
        assert_managed_transport(entry, outbound).await;
    }
}

#[tokio::test]
async fn a_subject_shares_traffic_and_revocation_across_protocols() {
    let mut fixture = Fixture::new();
    let (tcp, _, _echo) = echoes().await;
    let _core = fixture.start().await;
    let password = "trojan-fixture-password";
    closed(&mut trojan(fixture.trojan, tcp, password).await).await;
    let initial = fixture.get().await;
    let invalid = mutation(
        &initial,
        json!({"op":"upsert","grant":grant_with_credentials(
            FIRST, json!([{"protocol":"trojan","password":FIRST}])
        )}),
    );
    assert_eq!(fixture.post(invalid).await.0, 400);
    let mut credentials = grant(FIRST, FIRST_KEY);
    credentials["credentials"]
        .as_array_mut()
        .unwrap()
        .push(json!({"protocol":"trojan","password":password}));
    let write = mutation(&initial, json!({"op":"upsert","grant":credentials}));
    assert_eq!(fixture.post(write).await.0, 200);
    let mut vless = vless(fixture.entry, tcp, FIRST_KEY, 1).await;
    let mut trojan = trojan(fixture.trojan, tcp, password).await;
    exchange(&mut vless, b"abc", b"\0\0abc").await;
    exchange(&mut trojan, b"defg", b"defg").await;
    let snapshot = fixture.get().await;
    assert_eq!(snapshot["subjects"][0]["upload"], "7");
    assert_eq!(snapshot["subjects"][0]["download"], "7");
    assert_eq!(snapshot["subjects"][0]["active_sessions"], 2);
    let revoke = mutation(&snapshot, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
    closed(&mut vless).await;
    closed(&mut trojan).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_api_keeps_credentials_out_of_responses_logs_and_arguments() {
    use std::process::{Command, Stdio};

    let mut fixture = Fixture::new();
    let (tcp, _, _echo) = echoes().await;
    drop(fixture.reservations.take());
    let child = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args(["-t", "1", "--no-reload"])
        .arg(&fixture.config)
        .env("RUST_LOG", "trace")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut core = Process::from_child(child);
    let mut log = String::new();
    timeout(Duration::from_secs(8), async {
        while let Some(line) = core.lines.recv().await {
            log.push_str(&line);
            log.push('\n');
            if line.contains("Servers ready") {
                return;
            }
        }
        panic!("managed fixture exited before readiness");
    })
    .await
    .unwrap();

    let args = std::fs::read(format!("/proc/{}/cmdline", core.child.id())).unwrap();
    let password = "fixture-secret-admitted-xG7pq";
    let rejected = "fixture!secret-rejected-Ja2vr";
    let snapshot = fixture.get().await;
    let update = |password| {
        mutation(
            &snapshot,
            json!({"op":"upsert","grant":grant_with_credentials(FIRST,
                json!([{"protocol":"trojan","password":password}])
            )}),
        )
    };
    let (code, error) = fixture.post(update(rejected)).await;
    assert_eq!(code, 400);
    let (code, receipt) = fixture.post(update(password)).await;
    assert_eq!(code, 200);
    exchange(
        &mut trojan(fixture.trojan, tcp, password).await,
        b"abc",
        b"abc",
    )
    .await;
    closed(&mut trojan(fixture.trojan, tcp, rejected).await).await;
    let snapshot = fixture.get().await;
    assert_eq!(snapshot["subjects"][0]["upload"], "3");

    core.signal(libc::SIGTERM);
    assert!(core.exit().await.success());
    timeout(Duration::from_secs(3), async {
        while let Some(line) = core.lines.recv().await {
            log.push_str(&line);
            log.push('\n');
        }
    })
    .await
    .unwrap();
    let responses = json!([error, receipt, snapshot]).to_string();
    for secret in [password, rejected, "fixture-token"] {
        assert!(
            !log.contains(secret),
            "credential disclosed in process logs"
        );
        assert!(
            !String::from_utf8_lossy(&args).contains(secret),
            "credential disclosed in argv"
        );
        assert!(
            !responses.contains(secret),
            "credential included in management response"
        );
    }
}

#[tokio::test]
async fn private_api_can_replace_a_full_directory_in_one_request() {
    let mut fixture = Fixture::new();
    let _core = fixture.start().await;
    let grants: Vec<_> = (0..4096)
        .map(|index| {
            let base = 0x963aad48378343c0947aa30c81730000_u128;
            let subject = Uuid::from_u128(base + index).to_string();
            let credentials = (0..4)
                .map(|key| {
                    let password = format!("{index:04x}{key}{}", "a".repeat(123));
                    json!({"protocol":"naiveproxy","username":"a".repeat(32),"password":password})
                })
                .collect();
            grant_with_credentials(&subject, Value::Array(credentials))
        })
        .collect();
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":grants}),
    );
    assert_tcp_rejects_large_body(fixture.public_api, add.to_string().len()).await;
    assert_eq!(fixture.post(add).await.0, 200);
    let applied = fixture.get().await;
    assert_eq!(applied["revision"], 1);
    assert_eq!(applied["subjects"].as_array().unwrap().len(), 4096);
}

#[tokio::test]
async fn live_revoke_and_rotation_preserve_other_subject_and_its_totals() {
    let mut fixture = Fixture::new();
    let (tcp, udp, _echo) = echoes().await;
    let mut core = fixture.start().await;
    let initial = fixture.get().await;
    assert_eq!(initial["revision"], 0);
    closed(&mut vless(fixture.entry, tcp, FIRST_KEY, 1).await).await;
    assert_eq!(admin(&fixture.socket, "GET", Value::Null, &[]).await.0, 401);
    let public = TcpStream::connect(fixture.public_api).await.unwrap();
    assert_eq!(
        request_io(public, "GET", ENDPOINT, Value::Null, &[AUTH])
            .await
            .0,
        404
    );

    let add = mutation(
        &initial,
        json!({"op":"replace","grants":[
            grant(FIRST, FIRST_KEY), grant(SECOND, SECOND_KEY)
        ]}),
    );
    assert_eq!(fixture.post(add.clone()).await.0, 200);
    assert_eq!(fixture.post(add.clone()).await.1["replay"], true);
    let mut first = vless(fixture.entry, tcp, FIRST_KEY, 1).await;
    let mut second = vless(fixture.entry, udp, SECOND_KEY, 2).await;
    exchange(&mut first, b"abc", b"\0\0abc").await;
    exchange(&mut second, b"\0\x03def", b"\0\0\0\x03def").await;

    let (status, runtime) =
        admin_at(&fixture.socket, "GET", "/v1/runtime", Value::Null, &[AUTH]).await;
    assert_eq!(status, 200);
    assert_eq!(runtime["ready"], true);
    let reload = json!({"epoch":runtime["epoch"],"generation":runtime["generation"]});
    std::fs::write(&fixture.config, b"{").unwrap();
    assert_eq!(
        admin_at(
            &fixture.socket,
            "POST",
            "/v1/runtime/reload",
            reload.clone(),
            &[AUTH]
        )
        .await
        .0,
        422
    );
    assert_eq!(
        admin_at(&fixture.socket, "GET", "/v1/runtime", Value::Null, &[AUTH]).await,
        (200, runtime.clone())
    );
    fixture.write("managed-reloaded");
    let (status, applied) = admin_at(
        &fixture.socket,
        "POST",
        "/v1/runtime/reload",
        reload.clone(),
        &[AUTH],
    )
    .await;
    assert_eq!(status, 200);
    assert_ne!(runtime["generation"], applied["generation"]);
    assert_eq!(
        admin_at(&fixture.socket, "GET", "/v1/runtime", Value::Null, &[AUTH]).await,
        (
            200,
            json!({"epoch": applied["epoch"], "generation": applied["generation"], "ready": true})
        )
    );
    assert_eq!(
        admin_at(
            &fixture.socket,
            "POST",
            "/v1/runtime/reload",
            reload,
            &[AUTH]
        )
        .await
        .0,
        409
    );
    let after_reload = fixture.get().await;
    assert_eq!(after_reload["epoch"], initial["epoch"]);
    assert_eq!(after_reload["revision"], 1);
    let rotate = mutation(
        &after_reload,
        json!({"op":"upsert","grant":grant(FIRST, NEW_KEY)}),
    );
    assert_eq!(fixture.post(rotate).await.0, 200);
    closed(&mut first).await;
    closed(&mut vless(fixture.entry, tcp, FIRST_KEY, 1).await).await;
    let mut first = vless(fixture.entry, tcp, NEW_KEY, 1).await;
    exchange(&mut first, b"gh", b"\0\0gh").await;
    let revoke = mutation(&fixture.get().await, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
    closed(&mut first).await;
    exchange(&mut second, b"\0\x02ij", b"\0\x02ij").await;

    let snapshot = fixture.get().await;
    for (index, subject) in [FIRST, SECOND].into_iter().enumerate() {
        let totals = &snapshot["subjects"][index];
        assert_eq!(totals["subject"], subject);
        assert_eq!(totals["upload"], "5");
        assert_eq!(totals["download"], "5");
    }
    assert!(!snapshot.to_string().contains(NEW_KEY));
    core.signal(libc::SIGTERM);
    assert!(core.exit().await.success());
    let _restarted = fixture.start().await;
    let restarted = fixture.get().await;
    assert_ne!(restarted["epoch"], initial["epoch"]);
    assert_eq!(restarted["revision"], 0);
    assert_eq!(fixture.post(add).await.0, 409);
    closed(&mut vless(fixture.entry, tcp, NEW_KEY, 1).await).await;
}
