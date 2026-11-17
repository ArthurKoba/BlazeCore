use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use tokio::time::{sleep, timeout};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_SUCCESS},
    NetworkManagement::IpHelper::{GetBestInterfaceEx, GetIfEntry2, MIB_IF_ROW2},
};

use super::Process;

const CAPTURE_ADDRESS: &str = "198.51.100.211:0";
const PROFILE: &str = "\
- auto_route: true
  auto_dns: false
  addresses: [192.0.2.181/30]
  route_address: [198.51.100.211/32]
  bootstrap_dns: ['203.0.113.53:53']
  rules: block-all
";

#[test]
fn managed_profile_passes_cli_check() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let profile = write_profile(directory.path())?;
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("check")
        .arg(profile)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Configuration valid"));
    Ok(())
}

#[tokio::test]
#[ignore = "requires BlazeCoreTun installed for the current non-elevated Windows user"]
async fn service_owns_capture_at_cli_readiness_and_after_restart() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let profile = write_profile(directory.path())?;
    let executable = std::env::var_os("BLAZECORE_WINDOWS_TUN_TEST_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_blazecore")));
    let target: SocketAddr = CAPTURE_ADDRESS.parse()?;
    let previous_route = best_interface(target).ok();
    for _ in 0..2 {
        let mut core = Process::start_binary(&executable, &profile, &["--no-reload"]);
        core.wait_for_timeout("Servers ready", Duration::from_secs(20))
            .await;
        let index = best_interface(target)?;
        assert_ne!(Some(index), previous_route);
        assert_eq!(
            interface_alias(index)?.as_deref(),
            Some("BlazeCore Service")
        );

        core.child.kill()?;
        core.exit().await;
        timeout(Duration::from_secs(10), wait_for_adapter_cleanup(index)).await??;
        assert_eq!(best_interface(target).ok(), previous_route);
    }
    Ok(())
}

fn write_profile(directory: &Path) -> io::Result<std::path::PathBuf> {
    let path = directory.join("tun.yaml");
    std::fs::write(&path, PROFILE)?;
    Ok(path)
}

fn best_interface(target: SocketAddr) -> io::Result<u32> {
    let target = socket2::SockAddr::from(target);
    let mut index = 0;
    match unsafe { GetBestInterfaceEx(target.as_ptr().cast(), &mut index) } {
        ERROR_SUCCESS => Ok(index),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
}

fn interface_alias(index: u32) -> io::Result<Option<String>> {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    match unsafe { GetIfEntry2(&mut row) } {
        ERROR_SUCCESS => Ok(Some(String::from_utf16_lossy(
            row.Alias
                .split(|value| *value == 0)
                .next()
                .unwrap_or_default(),
        ))),
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(None),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
}

async fn wait_for_adapter_cleanup(index: u32) -> io::Result<()> {
    while interface_alias(index)?.is_some() {
        sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}
