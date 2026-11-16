use super::*;

#[tokio::test]
#[ignore = "requires an elevated Windows terminal for Wintun and IP Helper route changes"]
async fn managed_capture_installs_and_removes_a_specific_windows_route() -> anyhow::Result<()> {
    use std::sync::Arc;
    let config = format!(
        "- device_name: BlazeCore-Managed-{}\n  auto_route: true\n  auto_dns: false\n  addresses: [192.0.2.181/30]\n  route_address: [198.51.100.211/32]\n  bootstrap_dns: ['203.0.113.53:53']\n  rules: block-all\n",
        std::process::id()
    );
    let configs = crate::config::load_config_str(&config)?;
    let mut session = Session::prepare(&configs).await?.unwrap();
    let config = crate::config::compile_configs(configs)
        .await?
        .configs
        .remove(0);
    let ResolvedConfig::TunServer(tun) = config else {
        panic!("expected a TUN config")
    };
    let target = "198.51.100.211".parse().unwrap();
    let before = routes::best_interface(target).ok();
    let device = WindowsPacketIo::open_for_test(session.spec.device.clone())?;
    session.set_device(device)?;
    assert_ne!(routes::best_interface(target).ok(), session.index);
    let relay = crate::tun::start_windows_tun(
        tun,
        Arc::new(crate::resolver::NativeResolver::new()),
        session.device(),
    )
    .await?;
    let relay = tokio_util::task::AbortOnDropHandle::new(relay);
    session.activate().await?;
    assert_eq!(routes::best_interface(target).ok(), session.index);
    session.deactivate().await?;
    assert_eq!(routes::best_interface(target).ok(), before);
    drop(relay);
    session.close().await?;
    Ok(())
}
