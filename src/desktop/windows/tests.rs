use super::*;
use crate::tun::{
    WindowsPacketIo,
    windows_acceptance::{TEST_TIMEOUT, tcp_roundtrip, udp_roundtrip},
};

use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    time::{sleep, timeout},
};
use tokio_util::task::AbortOnDropHandle;
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_SUCCESS},
    NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2},
};

const LOOPBACK_RELAY: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
pub(super) const SERVICE_TARGET: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 212);

#[tokio::test]
#[ignore = "requires an elevated Windows terminal for Wintun and IP Helper route changes"]
async fn managed_capture_installs_and_removes_a_specific_windows_route() -> anyhow::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = format!(
        "- device_name: BlazeCore-Managed-{}\n  auto_route: true\n  auto_dns: false\n  addresses: [192.0.2.181/30]\n  route_address: [198.51.100.211/32]\n  bootstrap_dns: ['203.0.113.53:53']\n  rules: block-all\n",
        std::process::id()
    );
    let configs = crate::config::load_config_str(&config)?;
    let clock = Arc::default();
    let factory = standalone_factory(&resources, &clock);
    let mut session = Session::prepare(&configs, &factory).await?.unwrap();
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
    let capture = Capture::from_device(device, false)?;
    let index = Some(capture.index());
    session.set_capture(NetworkCapture::Local(capture));
    assert_ne!(routes::best_interface(target).ok(), index);
    let relay = start_managed_stack(&session, tun, &factory).await?;
    let relay = tokio_util::task::AbortOnDropHandle::new(relay);
    session.activate().await?;
    assert_eq!(routes::best_interface(target).ok(), index);
    session.deactivate().await?;
    assert_eq!(routes::best_interface(target).ok(), before);
    drop(relay);
    session.close().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires BlazeCoreTun installed for the current non-elevated Windows user"]
async fn service_capture_relays_tcp_udp_and_cleans_up_for_an_ordinary_user() -> anyhow::Result<()> {
    assert!(
        !token::is_elevated()?,
        "use a normal Windows terminal for service acceptance"
    );
    assert!(
        broker::running_pid()?.is_some(),
        "install and start BlazeCoreTun for the current user first"
    );
    for graceful in [true, false] {
        accept_service_session(graceful).await?;
    }
    Ok(())
}

async fn accept_service_session(graceful: bool) -> anyhow::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let clock = Arc::default();
    let factory = standalone_factory(&resources, &clock);
    let mut session = service_session(&factory).await?;
    let Some(NetworkCapture::Service(client)) = session.capture.as_ref() else {
        anyhow::bail!("the process did not connect to the Windows TUN service");
    };
    let index = client.index();
    let target = SERVICE_TARGET.into();
    let before = routes::best_interface(target).ok();
    assert_ne!(before, Some(index), "routes must wait for stack readiness");
    let relay = AbortOnDropHandle::new(start_service_stack(&session, &factory).await?);
    session.activate().await?;
    assert_eq!(routes::best_interface(target)?, index);
    let traffic = timeout(TEST_TIMEOUT, async {
        tokio::try_join!(
            tcp_roundtrip(tcp, SERVICE_TARGET),
            udp_roundtrip(udp, SERVICE_TARGET)
        )
    })
    .await;
    if graceful {
        session.deactivate().await?;
        assert_eq!(routes::best_interface(target).ok(), before);
    }
    // Dropping the control channel also models an unexpected exit of the core process.
    drop(session);
    assert!(timeout(TEST_TIMEOUT, relay).await??.is_err());
    timeout(TEST_TIMEOUT, async {
        while interface_exists(index)? {
            sleep(Duration::from_millis(50)).await;
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    assert_eq!(routes::best_interface(target).ok(), before);
    traffic??;
    Ok(())
}

fn standalone_factory<'a>(
    resources: &'a Arc<crate::resources::ResourceScope>,
    clock: &'a Arc<crate::clock::RuntimeClock>,
) -> ClientTransportFactory<'a> {
    ClientTransportFactory::new(
        resources,
        crate::thread_util::WorkerCount::STANDALONE,
        clock,
        &EgressSockets::Standalone,
    )
}

async fn service_session(factory: &ClientTransportFactory<'_>) -> anyhow::Result<Session> {
    let configs = service_configs(LOOPBACK_RELAY)?;
    let mut session = Session::prepare(&configs, factory)
        .await?
        .ok_or_else(|| io::Error::other("missing managed Windows TUN test configuration"))?;
    session.prepare_network().await?;
    Ok(session)
}

async fn start_service_stack(
    session: &Session,
    factory: &ClientTransportFactory<'_>,
) -> anyhow::Result<tokio::task::JoinHandle<io::Result<()>>> {
    let config = crate::config::compile_configs(service_configs(LOOPBACK_RELAY)?)
        .await?
        .configs
        .remove(0);
    let ResolvedConfig::TunServer(tun) = config else {
        anyhow::bail!("expected managed Windows TUN test configuration");
    };
    Ok(start_managed_stack(session, tun, factory).await?)
}

async fn start_managed_stack(
    session: &Session,
    tun: ResolvedTunConfig,
    initial: &ClientTransportFactory<'_>,
) -> io::Result<tokio::task::JoinHandle<io::Result<()>>> {
    let egress = session.egress();
    let factory = ClientTransportFactory::new(
        initial.resources(),
        initial.workers(),
        initial.clock(),
        &egress,
    );
    session
        .device()
        .expect("opened capture has a packet device")
        .start_for_workers(tun, crate::dns::scoped_native_resolver(&factory), &factory)
        .await
}

pub(super) fn service_configs(echo: SocketAddr) -> io::Result<Vec<Config>> {
    crate::config::load_config_str(&format!(
        r#"
- auto_route: true
  auto_dns: false
  addresses: [192.0.2.201/30]
  route_address: [{SERVICE_TARGET}/32]
  bootstrap_dns: ['203.0.113.53:53']
  rules:
    - masks: '{SERVICE_TARGET}/32'
      action: allow
      override_address: '{echo}'
      client_chain:
        - protocol:
            type: direct
"#
    ))
}

#[test]
fn service_acceptance_config_captures_only_the_test_target() {
    let config = service_configs(LOOPBACK_RELAY).unwrap();
    let spec = Spec::from_configs(&config).unwrap().unwrap();
    assert_eq!(
        spec.routes,
        [format!("{SERVICE_TARGET}/32").parse().unwrap()]
    );
    assert!(
        !spec
            .device
            .networks
            .iter()
            .any(|network| network.contains(SERVICE_TARGET.into()))
    );
    assert!(spec.dns.is_empty());
}

fn interface_exists(index: NonZeroU32) -> io::Result<bool> {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index.get(),
        ..Default::default()
    };
    match unsafe { GetIfEntry2(&mut row) } {
        ERROR_SUCCESS => Ok(true),
        ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND => Ok(false),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
}
