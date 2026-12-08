//! Opt-in WireGuard and AmneziaWG ownership coverage across two private Linux network namespaces.

use blazecore_test_support::{
    linux_tun::open_raw_tun, process::ProcessGuard, wireguard::EchoTargets,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{sleep, timeout},
};

const TEST: &str = "tun_kernel::raw_forward::inherited_raw_tun_retains_traffic_and_releases_device";
const ROLE: &str = "BLAZECORE_RAW_TEST_ROLE";
const PARENT_NET: &str = "BLAZECORE_RAW_TEST_PARENT_NET";
const PARENT_USER: &str = "BLAZECORE_RAW_TEST_PARENT_USER";
const PEER_DIR: &str = "BLAZECORE_RAW_TEST_PEER_DIR";
const TUN: &str = "bc-raw-tun";
const CLIENT_IF: &str = "bc-raw-client";
const PEER_IF: &str = "bc-raw-peer";
const PEER_PORT: u16 = 51820;

struct Family {
    label: &'static str,
    flag: &'static str,
    client_ip: &'static str,
    client_cidr: &'static str,
    protected_cidr: &'static str,
    allowed: &'static str,
    allowed_cidr: &'static str,
    blocked: &'static str,
    blocked_cidr: &'static str,
    client_underlay_cidr: &'static str,
    peer_underlay: &'static str,
    peer_underlay_cidr: &'static str,
}

const FAMILIES: [Family; 2] = [
    Family {
        label: "IPv4",
        flag: "-4",
        client_ip: "10.77.0.2",
        client_cidr: "10.77.0.2/32",
        protected_cidr: "198.18.0.0/24",
        allowed: "198.18.0.1",
        allowed_cidr: "198.18.0.1/32",
        blocked: "198.18.0.2",
        blocked_cidr: "198.18.0.2/32",
        client_underlay_cidr: "192.0.2.1/30",
        peer_underlay: "192.0.2.2",
        peer_underlay_cidr: "192.0.2.2/30",
    },
    Family {
        label: "IPv6",
        flag: "-6",
        client_ip: "fd77::2",
        client_cidr: "fd77::2/128",
        protected_cidr: "fd88::/64",
        allowed: "fd88::1",
        allowed_cidr: "fd88::1/128",
        blocked: "fd88::2",
        blocked_cidr: "fd88::2/128",
        client_underlay_cidr: "2001:db8:1::1/64",
        peer_underlay: "2001:db8:1::2",
        peer_underlay_cidr: "2001:db8:1::2/64",
    },
];

impl Family {
    fn peer_endpoint(&self) -> SocketAddr {
        SocketAddr::new(self.peer_underlay.parse().unwrap(), PEER_PORT)
    }
}

#[derive(Clone, Copy, Debug)]
enum Provider {
    WireGuard,
    AmneziaWg,
}

impl Provider {
    fn apply(self, protocol: &mut Value) {
        if matches!(self, Self::AmneziaWg) {
            protocol["amnezia"] = json!({
                "version": "3.1",
                "s1": 12, "s2": 12, "s3": 12, "s4": 12,
                "h1": "101-110", "h2": "201-210", "h3": 301, "h4": "401-410",
                "random_trailers": true,
            });
        }
    }
}

#[test]
#[ignore = "requires Linux unprivileged user/network namespaces, veth and /dev/net/tun"]
fn inherited_raw_tun_retains_traffic_and_releases_device() -> io::Result<()> {
    match std::env::var(ROLE).as_deref() {
        Ok("client") => in_runtime(client()),
        Ok("echo") => in_runtime(echo()),
        _ => run_isolated(),
    }
}

fn in_runtime(task: impl Future<Output = io::Result<()>>) -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { timeout(Duration::from_secs(60), task).await? })
}

fn test_args() -> [&'static str; 4] {
    ["--ignored", "--exact", TEST, "--nocapture"]
}

fn run_isolated() -> io::Result<()> {
    let output = Command::new("timeout")
        .args([
            "--kill-after=5s",
            "75s",
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
        ])
        .arg(std::env::current_exe()?)
        .args(test_args())
        .env(ROLE, "client")
        .env(PARENT_NET, fs::read_link("/proc/self/ns/net")?)
        .env(PARENT_USER, fs::read_link("/proc/self/ns/user")?)
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "raw TUN in private namespace failed: {}\n{}\n{}",
        output.status,
        stdout,
        String::from_utf8_lossy(&output.stderr),
    );
    for row in stdout
        .lines()
        .filter(|line| line.starts_with("raw TUN matrix "))
    {
        println!("{row}");
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
struct EchoPorts {
    tcp: u16,
    udp: u16,
}

impl From<&EchoTargets> for EchoPorts {
    fn from(echo: &EchoTargets) -> Self {
        Self {
            tcp: echo.tcp().port(),
            udp: echo.udp().port(),
        }
    }
}

async fn echo() -> io::Result<()> {
    let parent = std::env::var_os(PARENT_NET).expect("missing client network namespace");
    assert_ne!(fs::read_link("/proc/self/ns/net")?, PathBuf::from(parent));
    let dir = PathBuf::from(std::env::var_os(PEER_DIR).expect("missing echo directory"));
    let v4 = EchoTargets::new(false).await?;
    let v6 = EchoTargets::new(true).await?;
    let ports = [EchoPorts::from(&v4), EchoPorts::from(&v6)];
    fs::write(dir.join("ports.tmp"), serde_json::to_vec(&ports)?)?;
    fs::rename(dir.join("ports.tmp"), dir.join("ports.json"))?;
    std::future::pending::<io::Result<()>>().await
}

async fn client() -> io::Result<()> {
    let here = fs::read_link("/proc/self/ns/net")?;
    verify_private_namespace(&here)?;
    let dir = tempfile::tempdir()?;
    let echo = start_echo(dir.path(), &here)?;
    let ports = wait_for_echo(dir.path()).await?;
    configure_underlay(echo.id())?;
    let amnezia = cfg!(feature = "amneziawg").then_some(Provider::AmneziaWg);
    for (family, ports) in FAMILIES.iter().zip(&ports) {
        for provider in std::iter::once(Provider::WireGuard).chain(amnezia) {
            client_case(echo.id(), dir.path(), family, ports, provider)
                .await
                .map_err(|error| {
                    io::Error::other(format!("{provider:?} {}: {error}", family.label))
                })?;
            println!("raw TUN matrix {provider:?} {} passed", family.label);
        }
    }
    Ok(())
}

async fn client_case(
    peer_pid: u32,
    dir: &Path,
    family: &Family,
    ports: &EchoPorts,
    provider: Provider,
) -> io::Result<()> {
    let (mut peer, peer_log) = start_peer(peer_pid, dir, family, provider)?;
    wait_for_log(&mut peer, &peer_log, "Servers ready").await?;

    let device = open_raw_tun(TUN)?;
    configure_tun(family)?;
    let path = dir.join("client.yaml");
    let config = raw_config(family, provider);
    fs::write(&path, serde_yaml::to_string(&config).unwrap())?;
    let (mut core, core_log) = start_core(&path, dir, device)?;
    wait_for_log(&mut core, &core_log, "Servers ready").await?;

    let mut tcp = TcpStream::connect((family.allowed, ports.tcp)).await?;
    assert_eq!(tcp.local_addr()?.ip().to_string(), family.client_ip);
    tcp_echo(&mut tcp, b"before rejected reload").await?;
    check_udp(family, ports).await?;
    assert!(
        flow_workers(core.id())?.is_empty(),
        "raw path started a flow worker"
    );
    assert!(
        !flow_workers(peer.id())?.is_empty(),
        "flow-stack positive control absent"
    );

    reject_shared_flow(&mut core, &core_log, &path, config).await?;
    tcp_echo(&mut tcp, b"same stream after rejected reload").await?;
    check_udp(family, ports).await?;

    stop_core(&mut core).await?;
    verify_core_cleanup(&core_log, family)
}

fn verify_core_cleanup(log: &Path, family: &Family) -> io::Result<()> {
    assert!(fs::read_to_string(log)?.contains("Raw IP TUN stopped"));
    assert!(!ip_status(&["link", "show", "dev", TUN])?);
    assert!(!ip_status(&[family.flag, "route", "get", family.allowed])?);
    Ok(())
}

fn verify_private_namespace(here: &Path) -> io::Result<()> {
    let parent_net = std::env::var_os(PARENT_NET).expect("missing parent network namespace");
    let parent_user = std::env::var_os(PARENT_USER).expect("missing parent user namespace");
    assert_ne!(
        here,
        Path::new(&parent_net),
        "refusing to alter host networking"
    );
    assert_ne!(
        fs::read_link("/proc/self/ns/user")?,
        PathBuf::from(parent_user),
        "test must run in its private user namespace",
    );
    let links: Value = serde_json::from_slice(&ip(&["-j", "link", "show"])?)?;
    assert_eq!(links.as_array().unwrap().len(), 1);
    assert_eq!(links[0]["ifname"], "lo");
    Ok(())
}

fn start_echo(dir: &Path, here: &Path) -> io::Result<ProcessGuard> {
    let child = Command::new("unshare")
        .arg("--net")
        .arg(std::env::current_exe()?)
        .args(test_args())
        .env(ROLE, "echo")
        .env(PARENT_NET, here)
        .env(PEER_DIR, dir)
        .spawn()?;
    Ok(ProcessGuard::new(child, "raw-tun-echo"))
}

async fn wait_for_echo(dir: &Path) -> io::Result<[EchoPorts; 2]> {
    timeout(Duration::from_secs(5), async {
        loop {
            match fs::read(dir.join("ports.json")) {
                Ok(data) => return Ok(serde_json::from_slice(&data)?),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}

fn configure_underlay(peer_pid: u32) -> io::Result<()> {
    ip(&["link", "set", "lo", "up"])?;
    ip(&[
        "link", "add", CLIENT_IF, "type", "veth", "peer", "name", PEER_IF,
    ])?;
    ip(&["link", "set", PEER_IF, "netns", &peer_pid.to_string()])?;
    ip(&["link", "set", CLIENT_IF, "up"])?;
    peer_ip(peer_pid, &["link", "set", "lo", "up"])?;
    peer_ip(peer_pid, &["link", "set", PEER_IF, "up"])?;
    for family in &FAMILIES {
        add_address(
            &mut Command::new("ip"),
            family,
            family.client_underlay_cidr,
            CLIENT_IF,
        )?;
        let mut peer = peer_command(peer_pid);
        peer.arg("ip");
        add_address(&mut peer, family, family.peer_underlay_cidr, PEER_IF)?;
        let mut peer = peer_command(peer_pid);
        peer.arg("ip");
        add_address(&mut peer, family, family.allowed_cidr, "lo")?;
        let mut peer = peer_command(peer_pid);
        peer.arg("ip");
        add_address(&mut peer, family, family.blocked_cidr, "lo")?;
    }
    Ok(())
}

fn add_address(command: &mut Command, family: &Family, cidr: &str, device: &str) -> io::Result<()> {
    command.args([family.flag, "address", "add", cidr, "dev", device]);
    if family.flag == "-6" {
        command.arg("nodad");
    }
    command_output(command).map(|_| ())
}

fn ip(args: &[&str]) -> io::Result<Vec<u8>> {
    command_output(Command::new("ip").args(args))
}

fn ip_status(args: &[&str]) -> io::Result<bool> {
    Ok(Command::new("ip").args(args).output()?.status.success())
}

fn peer_command(pid: u32) -> Command {
    let mut command = Command::new("nsenter");
    command.args(["-t", &pid.to_string(), "-n", "--"]);
    command
}

fn peer_ip(pid: u32, args: &[&str]) -> io::Result<Vec<u8>> {
    command_output(peer_command(pid).arg("ip").args(args))
}

fn command_output(command: &mut Command) -> io::Result<Vec<u8>> {
    let result = command.output()?;
    if result.status.success() {
        Ok(result.stdout)
    } else {
        Err(io::Error::other(format!(
            "{command:?} exited {}: {}",
            result.status,
            String::from_utf8_lossy(&result.stderr),
        )))
    }
}

fn configure_tun(family: &Family) -> io::Result<()> {
    ip(&["link", "set", TUN, "mtu", "1408", "up"])?;
    add_address(&mut Command::new("ip"), family, family.client_cidr, TUN)?;
    ip(&[
        family.flag,
        "route",
        "add",
        family.protected_cidr,
        "dev",
        TUN,
        "src",
        family.client_ip,
        "metric",
        "100",
    ])?;
    ip(&[
        family.flag,
        "route",
        "replace",
        "unreachable",
        family.protected_cidr,
        "metric",
        "200",
    ])?;
    let inner: Value =
        serde_json::from_slice(&ip(&[family.flag, "-j", "route", "get", family.allowed])?)?;
    assert_eq!(inner[0]["dev"], TUN);
    assert_eq!(inner[0]["prefsrc"], family.client_ip);
    assert_ne!(inner[0]["type"], "local");
    let outer: Value = serde_json::from_slice(&ip(&[
        family.flag,
        "-j",
        "route",
        "get",
        family.peer_underlay,
    ])?)?;
    assert_eq!(outer[0]["dev"], CLIENT_IF);
    let default: Value =
        serde_json::from_slice(&ip(&[family.flag, "-j", "route", "show", "default"])?)?;
    assert!(default.as_array().unwrap().is_empty());
    Ok(())
}

fn raw_config(family: &Family, provider: Provider) -> Value {
    let mut wg = crate::wireguard_support::client(PEER_PORT);
    let leaf = &mut wg["client_chains"][0];
    leaf["address"] = json!(family.peer_endpoint().to_string());
    leaf["bind_interface"] = json!(CLIENT_IF);
    leaf["protocol"]["addresses"] = json!([family.client_cidr]);
    leaf["protocol"]["traffic"] = json!("raw_ip");
    leaf["protocol"]["allowed_ips"] = json!([family.protected_cidr]);
    provider.apply(&mut leaf["protocol"]);
    json!([
        wg,
        {
            "stack": "raw_ip", "device_fd": 0, "mtu": 1408,
            "rules": [
                {"masks": [family.blocked_cidr], "action": "block"},
                {"masks": [family.protected_cidr], "action": "allow", "client_chain": "wg"}
            ],
        }
    ])
}

fn start_peer(
    pid: u32,
    dir: &Path,
    family: &Family,
    provider: Provider,
) -> io::Result<(ProcessGuard, PathBuf)> {
    let path = dir.join("peer.yaml");
    let mut server = crate::wireguard_support::server(PEER_PORT);
    server["address"] = json!(family.peer_endpoint().to_string());
    server["rules"] = json!([{"masks": [family.protected_cidr], "action": "allow"}]);
    provider.apply(&mut server["protocol"]);
    fs::write(&path, serde_yaml::to_string(&[server]).unwrap())?;
    let binary = match std::env::var_os("BLAZECORE_RAW_TEST_PEER_BIN") {
        Some(path) => {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "BLAZECORE_RAW_TEST_PEER_BIN must be an absolute path",
                ));
            }
            path
        }
        None => PathBuf::from(env!("CARGO_BIN_EXE_blazecore")),
    };
    let mut command = peer_command(pid);
    command
        .arg(binary)
        .args(["-t", "1", "--no-reload"])
        .arg(path);
    spawn_logged(&mut command, dir, "raw-tun-peer")
}

fn start_core(path: &Path, dir: &Path, fd: OwnedFd) -> io::Result<(ProcessGuard, PathBuf)> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args(["-t", "1", "--no-reload", "--inherit-tun-fd", "0"])
        .arg(path)
        .stdin(Stdio::from(fd));
    spawn_logged(&mut command, dir, "raw-tun-core")
}

fn spawn_logged(
    command: &mut Command,
    dir: &Path,
    name: &str,
) -> io::Result<(ProcessGuard, PathBuf)> {
    let log = dir.join(format!("{name}.log"));
    let file = File::create(&log)?;
    let child = command
        .env("RUST_LOG", "info")
        .stdout(file.try_clone()?)
        .stderr(file)
        .spawn()?;
    Ok((ProcessGuard::new(child, name), log))
}

async fn wait_for_log(process: &mut ProcessGuard, path: &Path, expected: &str) -> io::Result<()> {
    let result = timeout(Duration::from_secs(12), async {
        loop {
            if fs::read_to_string(path)?.contains(expected) {
                return Ok(());
            }
            if let Some(status) = process.try_wait()? {
                return Err(io::Error::other(format!("process exited early: {status}")));
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    result
        .unwrap_or_else(|_| Err(io::Error::other("process log deadline elapsed")))
        .map_err(|error| {
            io::Error::other(format!(
                "expected {expected:?}: {error}\n{}",
                fs::read_to_string(path).unwrap_or_default(),
            ))
        })
}

async fn tcp_echo(tcp: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
    let mut received = vec![0; payload.len()];
    tcp.write_all(payload).await?;
    tcp.read_exact(&mut received).await?;
    assert_eq!(received, payload);
    Ok(())
}

async fn check_udp(family: &Family, ports: &EchoPorts) -> io::Result<()> {
    let udp = UdpSocket::bind((family.client_ip, 0)).await?;
    let blocked = SocketAddr::new(family.blocked.parse().unwrap(), ports.udp);
    let allowed = SocketAddr::new(family.allowed.parse().unwrap(), ports.udp);
    udp.send_to(b"must remain blocked", blocked).await?;
    udp.send_to(b"allowed sentinel", allowed).await?;
    let mut received = [0; 128];
    let (length, remote) = timeout(Duration::from_secs(3), udp.recv_from(&mut received)).await??;
    assert_eq!(remote, allowed);
    assert_eq!(&received[..length], b"allowed sentinel");
    assert!(
        timeout(Duration::from_millis(300), udp.recv_from(&mut received))
            .await
            .is_err()
    );
    Ok(())
}

fn flow_workers(pid: u32) -> io::Result<Vec<String>> {
    let mut workers = Vec::new();
    for entry in fs::read_dir(format!("/proc/{pid}/task"))? {
        let name = match fs::read_to_string(entry?.path().join("comm")) {
            Ok(name) => name,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        // Linux reports at most 15 characters for thread names.
        if name.starts_with("blazecore-smolt") || name.starts_with("blazecore-wireg") {
            workers.push(name);
        }
    }
    Ok(workers)
}

async fn reject_shared_flow(
    core: &mut ProcessGuard,
    log: &Path,
    path: &Path,
    mut config: Value,
) -> io::Result<()> {
    config
        .as_array_mut()
        .unwrap()
        .push(crate::wireguard_support::socks(1080));
    fs::write(path, serde_yaml::to_string(&config).unwrap())?;
    signal(core, libc::SIGHUP)?;
    wait_for_log(core, log, "Reload rejected; current servers retained").await?;
    wait_for_log(
        core,
        log,
        "a raw IP WireGuard endpoint cannot also serve flow routes",
    )
    .await
}

fn signal(process: &ProcessGuard, signal: libc::c_int) -> io::Result<()> {
    if unsafe { libc::kill(process.id() as libc::pid_t, signal) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

async fn stop_core(core: &mut ProcessGuard) -> io::Result<()> {
    signal(core, libc::SIGTERM)?;
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(status) = core.try_wait()? {
                assert!(
                    status.success(),
                    "raw TUN core failed during stop: {status}"
                );
                return Ok(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}
