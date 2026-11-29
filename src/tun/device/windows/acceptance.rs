use super::*;
use crate::{
    config::{ResolvedTunConfig, test_support::from_yaml},
    resolver::{NativeResolver, Resolver},
    tun::{StackConfig, TcpStackDirect, proxy_selector, relay_tun},
};
use std::net::Ipv4Addr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, UdpSocket},
    sync::oneshot,
    time::{sleep, timeout},
};
use tokio_util::task::AbortOnDropHandle;
use windows_sys::Win32::{
    Foundation::ERROR_FILE_NOT_FOUND,
    NetworkManagement::{
        IpHelper::{GetIfEntry2, MIB_IF_ROW2},
        Ndis::NET_LUID_LH,
    },
};

pub(crate) const TEST_TIMEOUT: Duration = Duration::from_secs(10);
const HOST: &str = "192.0.2.201:0";
const VIRTUAL_TARGET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 202);

#[test]
fn loads_the_packaged_wintun_driver() {
    let dll = test_driver_path();
    assert!(
        dll.is_file(),
        "missing packaged Wintun at {}",
        dll.display()
    );
    unsafe { wintun_bindings::load_from_path(dll) }.unwrap();
}

#[tokio::test]
#[ignore = "requires an elevated Windows terminal to create an isolated Wintun adapter"]
async fn windows_tun_relays_tcp_and_udp_and_removes_its_adapter() -> anyhow::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let name = format!("BlazeCore-Test-{}", std::process::id());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await?;
    let config = test_config(&name);

    let device = DeviceConfig::new(&config)?;
    let device =
        tokio::task::spawn_blocking(move || WindowsPacketIo::open_for_test(device)).await??;
    let luid = device.0.get_adapter().get_luid();
    assert!(interface_exists(luid)?);
    let stack_config = StackConfig::from(&config);
    let stack = TcpStackDirect::with_device(device, stack_config.clone(), None)?;
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let selector = proxy_selector(&config, resolver.clone(), &resources)?;
    let (stop, shutdown) = oneshot::channel();
    let (ready, started) = oneshot::channel();
    let relay = AbortOnDropHandle::new(tokio::spawn(async move {
        relay_tun(
            stack,
            stack_config,
            selector,
            resolver,
            shutdown,
            &mut Some(ready),
            &resources,
        )
        .await
    }));
    timeout(TEST_TIMEOUT, started).await???;
    let exchange = timeout(TEST_TIMEOUT, async {
        tokio::try_join!(
            tcp_roundtrip(listener, VIRTUAL_TARGET),
            udp_roundtrip(udp_echo, VIRTUAL_TARGET)
        )
    })
    .await;
    let _ = stop.send(());
    timeout(TEST_TIMEOUT, relay).await???;
    timeout(TEST_TIMEOUT, async {
        while interface_exists(luid)? {
            sleep(Duration::from_millis(50)).await;
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    exchange??;
    Ok(())
}

fn interface_exists(luid: NET_LUID_LH) -> io::Result<bool> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: luid,
        ..Default::default()
    };
    match unsafe { GetIfEntry2(&mut row) } {
        ERROR_SUCCESS => Ok(true),
        ERROR_FILE_NOT_FOUND => Ok(false),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
}

fn test_config(name: &str) -> ResolvedTunConfig {
    let mut config: ResolvedTunConfig = from_yaml(&format!(
        "
device_name: {name}
address: 192.0.2.201
netmask: 255.255.255.252
rules:
  - masks: '192.0.2.202/32'
    action: allow
    override_address: '127.0.0.1:0'
    client_chain:
      - protocol:
          type: direct
"
    ))
    .unwrap();
    let mut compiler = crate::rules::Compiler::default();
    for rule in config.rules.iter_mut() {
        rule.compile(&mut compiler).unwrap();
    }
    config
}

pub(crate) async fn tcp_roundtrip(listener: TcpListener, target: Ipv4Addr) -> io::Result<()> {
    let target = (target, listener.local_addr()?.port());
    let client = async {
        let socket = TcpSocket::new_v4()?;
        socket.bind(HOST.parse().unwrap())?;
        let mut stream = socket.connect(target.into()).await?;
        let mut received = [0; 3];
        stream.write_all(b"tcp").await?;
        stream.read_exact(&mut received).await?;
        assert_eq!(&received, b"tcp");
        Ok(())
    };
    let upstream = async {
        let (mut stream, _) = listener.accept().await?;
        let mut received = [0; 3];
        stream.read_exact(&mut received).await?;
        stream.write_all(&received).await
    };
    tokio::try_join!(client, upstream).map(|_| ())
}

pub(crate) async fn udp_roundtrip(echo: UdpSocket, target: Ipv4Addr) -> io::Result<()> {
    let target = (target, echo.local_addr()?.port());
    let client = async {
        let socket = UdpSocket::bind(HOST).await?;
        socket.connect(target).await?;
        let mut received = [0; 3];
        socket.send(b"udp").await?;
        let size = socket.recv(&mut received).await?;
        assert_eq!(&received[..size], b"udp");
        Ok(())
    };
    let upstream = async {
        let mut received = [0; 3];
        let (size, sender) = echo.recv_from(&mut received).await?;
        echo.send_to(&received[..size], sender).await.map(|_| ())
    };
    tokio::try_join!(client, upstream).map(|_| ())
}
