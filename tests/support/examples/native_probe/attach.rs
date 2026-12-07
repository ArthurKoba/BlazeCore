use std::{
    fs, io,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Output, Stdio},
};

use blazecore_test_support::linux_tun::open_raw_tun;
use serde_json::Value;

const UNDERLAY: &str = "bcnunder0";
const TUN: &str = "bcbench0";
const CLIENT: &str = "10.77.0.2";
const CLIENT_CIDR: &str = "10.77.0.2/32";
const PEER: &str = "10.77.0.1";
const PEER_CIDR: &str = "10.77.0.1/32";

pub(super) fn run(outer: &str, binary: &Path, config: &Path) -> io::Result<()> {
    verify_fixture_namespace(outer)?;
    if !binary.is_absolute() || !config.is_absolute() || !binary.is_file() || !config.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "attach requires absolute paths to the CLI and fixture config",
        ));
    }
    if ip(&["-4", "route", "get", PEER])?.status.success() {
        return Err(io::Error::other(
            "protected address already has a usable route",
        ));
    }

    let tun = open_raw_tun(TUN)?;
    configure_routes()?;
    let error = Command::new(binary)
        .args(["-t", "1", "--no-reload", "--inherit-tun-fd", "0"])
        .arg(config)
        .stdin(Stdio::from(tun))
        .exec();
    Err(error)
}

fn verify_fixture_namespace(outer: &str) -> io::Result<()> {
    let here = fs::read_link("/proc/self/ns/net")?;
    let distinct = matches!(
        (here.to_str().and_then(namespace_id), namespace_id(outer)),
        (Some(here), Some(outer)) if here != outer
    );
    if !distinct {
        return Err(io::Error::other(
            "attach requires a distinct fixture network namespace",
        ));
    }
    let devices = fs::read_to_string("/proc/self/net/dev")?;
    let mut links = devices
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
        .collect::<Vec<_>>();
    links.sort_unstable();
    if links != [UNDERLAY, "lo"] {
        return Err(io::Error::other(
            "attach requires only the fixture underlay and loopback",
        ));
    }
    Ok(())
}

fn namespace_id(witness: &str) -> Option<u64> {
    witness
        .strip_prefix("net:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

fn configure_routes() -> io::Result<()> {
    checked_ip(&["link", "set", "dev", TUN, "mtu", "1408", "up"])?;
    checked_ip(&["-4", "addr", "add", CLIENT_CIDR, "dev", TUN])?;
    // Keep an unreachable route after closing the temporary device so the
    // protected destination cannot fall through to a less-specific route.
    checked_ip(&[
        "-4",
        "route",
        "add",
        "unreachable",
        PEER_CIDR,
        "metric",
        "200",
    ])?;
    checked_ip(&[
        "-4", "route", "add", PEER_CIDR, "dev", TUN, "src", CLIENT, "metric", "100",
    ])?;
    let output = checked_ip(&["-4", "-j", "route", "get", PEER])?;
    let routes: Vec<Value> = serde_json::from_slice(&output).map_err(io::Error::other)?;
    let [route] = routes.as_slice() else {
        return Err(io::Error::other("expected exactly one protected route"));
    };
    if route["dev"] != TUN || route["prefsrc"] != CLIENT || route["type"] == "local" {
        return Err(io::Error::other("protected route does not use the raw TUN"));
    }
    Ok(())
}

fn ip(args: &[&str]) -> io::Result<Output> {
    Command::new("ip").args(args).output()
}

fn checked_ip(args: &[&str]) -> io::Result<Vec<u8>> {
    let output = ip(args)?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "ip {} exited {}: {}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim(),
        )));
    }
    Ok(output.stdout)
}
