use super::*;
use crate::{
    config::{ResolvedTunConfig, test_support::from_yaml},
    resolver::{NativeResolver, Resolver},
    tun::{StackConfig, TcpStackDirect, proxy_selector, relay_tun},
};
use anyhow::Context;
use std::{cell::Cell, fmt, future::Future, net::Ipv4Addr};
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

pub(crate) struct TestPhase(Cell<(&'static str, &'static str)>);

impl TestPhase {
    pub(crate) fn new(scope: &'static str) -> Self {
        Self(Cell::new((scope, "pending")))
    }

    pub(crate) fn begin(&self, scope: &'static str, step: &'static str) {
        self.0.set((scope, step));
    }

    pub(crate) fn step(&self, step: &'static str) {
        self.begin(self.0.get().0, step);
    }

    pub(crate) async fn run<T, E>(
        &self,
        step: &'static str,
        operation: impl Future<Output = Result<T, E>>,
    ) -> anyhow::Result<T>
    where
        Result<T, E>: Context<T, E>,
    {
        self.step(step);
        operation.await.with_context(|| self.to_string())
    }
}

impl fmt::Display for TestPhase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (scope, step) = self.0.get();
        write!(formatter, "{scope}: {step}")
    }
}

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
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind TCP target listener on loopback")?;
    let udp_echo = UdpSocket::bind("127.0.0.1:0")
        .await
        .context("bind UDP target socket on loopback")?;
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
    timeout(TEST_TIMEOUT, started)
        .await
        .context("wait for Wintun relay readiness")???;
    let exchange = check_roundtrips(listener, udp_echo, VIRTUAL_TARGET).await;
    let _ = stop.send(());
    timeout(TEST_TIMEOUT, relay).await???;
    timeout(TEST_TIMEOUT, async {
        while interface_exists(luid)? {
            sleep(Duration::from_millis(50)).await;
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    exchange?;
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

pub(crate) async fn check_roundtrips(
    tcp: TcpListener,
    udp: UdpSocket,
    target: Ipv4Addr,
) -> anyhow::Result<()> {
    let tcp_client = TestPhase::new("TCP source");
    let tcp_target = TestPhase::new("TCP target");
    let udp_client = TestPhase::new("UDP source");
    let udp_target = TestPhase::new("UDP target");
    timeout(TEST_TIMEOUT, async {
        tokio::try_join!(
            tcp_roundtrip(tcp, target, &tcp_client, &tcp_target),
            udp_roundtrip(udp, target, &udp_client, &udp_target),
        )
    })
    .await
    .with_context(|| {
        format!("TUN exchange timed out ({tcp_client}, {tcp_target}, {udp_client}, {udp_target})")
    })??;
    Ok(())
}

async fn tcp_roundtrip(
    listener: TcpListener,
    target: Ipv4Addr,
    source: &TestPhase,
    upstream: &TestPhase,
) -> anyhow::Result<()> {
    let target = (
        target,
        listener
            .local_addr()
            .context("get TCP target address")?
            .port(),
    );
    let client = async {
        let socket = TcpSocket::new_v4().context("create TCP source socket")?;
        socket
            .bind(HOST.parse().unwrap())
            .context("bind TCP source socket to TUN address")?;
        let mut stream = source
            .run("connect via TUN", socket.connect(target.into()))
            .await?;
        let mut received = [0; 3];
        source.run("send request", stream.write_all(b"tcp")).await?;
        source
            .run("receive reply", stream.read_exact(&mut received))
            .await?;
        assert_eq!(&received, b"tcp");
        source.step("complete");
        Ok(())
    };
    let target = async {
        let (mut stream, _) = upstream.run("accept connection", listener.accept()).await?;
        let mut received = [0; 3];
        upstream
            .run("receive request", stream.read_exact(&mut received))
            .await?;
        upstream
            .run("send reply", stream.write_all(&received))
            .await?;
        upstream.step("complete");
        Ok(())
    };
    tokio::try_join!(client, target).map(|_| ())
}

async fn udp_roundtrip(
    echo: UdpSocket,
    target: Ipv4Addr,
    source: &TestPhase,
    upstream: &TestPhase,
) -> anyhow::Result<()> {
    let target = (
        target,
        echo.local_addr().context("get UDP target address")?.port(),
    );
    let client = async {
        let socket = source
            .run("bind socket to TUN address", UdpSocket::bind(HOST))
            .await?;
        source
            .run("connect via TUN", socket.connect(target))
            .await?;
        let mut received = [0; 3];
        source.run("send request", socket.send(b"udp")).await?;
        let size = source
            .run("receive reply", socket.recv(&mut received))
            .await?;
        assert_eq!(&received[..size], b"udp");
        source.step("complete");
        Ok(())
    };
    let target = async {
        let mut received = [0; 3];
        let (size, sender) = upstream
            .run("receive request", echo.recv_from(&mut received))
            .await?;
        upstream
            .run("send reply", echo.send_to(&received[..size], sender))
            .await?;
        upstream.step("complete");
        Ok(())
    };
    tokio::try_join!(client, target).map(|_| ())
}
