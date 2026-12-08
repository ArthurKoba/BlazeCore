//! TUN device support for blazecore.
//!
//! This module provides VPN functionality by accepting IP packets from a TUN
//! device and routing TCP/UDP traffic through configured proxy chains.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
//! │   TUN Device    │ ←→  │  blazecore/smoltcp  │ ←→  │  Proxy Chain    │
//! │ (IP packets)    │     │ (our TCP stack) │     │ (VLESS, etc.)   │
//! └─────────────────┘     └─────────────────┘     └─────────────────┘
//! ```
//!
//! The smoltcp stack runs in a dedicated OS thread. Each packet adapter provides
//! its own readiness and can also be interrupted by a cross-thread wakeup.
//!
//! # Platform Support
//!
//! - **Linux**: Creates TUN device with specified name/address. Requires root
//!   privileges or `CAP_NET_ADMIN` capability.
//!
//! - **Windows**: Creates Wintun with a configured address using the bundled
//!   driver. Requires an elevated process.
//!
//! - **Android**: Accepts raw FD from `VpnService.Builder.establish()`. The
//!   VPN configuration (routes, DNS, etc.) is handled by the Android VpnService.
//!   You must pass the FD via `TunServerConfig::raw_fd()`.
//!
//! - **iOS**: Accepts IP packets through the public Network Extension packet
//!   flow and the packet-flow C ABI.
//!
//! - **macOS/iOS descriptor embedding**: Supports an existing tunnel FD,
//!   using `TunServerConfig::packet_information` to select its framing.

#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
mod descriptor;
#[cfg(any(unix, windows))]
mod device;
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
mod mobile;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
mod offload;
#[cfg(all(test, any(unix, windows), feature = "ffi"))]
mod packet_profile_tests;
#[cfg(all(test, windows, feature = "ffi"))]
pub(crate) use packet_profile_tests::udp::quinn_initial as test_quinn_initial;
#[cfg(all(
    target_os = "linux",
    not(feature = "flow-stack"),
    any(feature = "wireguard", feature = "amneziawg")
))]
mod raw_linux;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
mod retained;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::ip_stack::tcp_conn;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::ip_stack::{packet, wake};
#[cfg(all(test, windows))]
use crate::thread_util::WorkerCount;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
use descriptor::resolve_tun_fd;
#[cfg(all(
    target_os = "linux",
    not(feature = "flow-stack"),
    any(feature = "wireguard", feature = "amneziawg")
))]
pub(crate) use raw_linux::start_raw_tun;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
pub(crate) use retained::RetainedDevice;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
mod runtime;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
mod tcp_stack_direct;
#[cfg(all(unix, test, any(feature = "flow-stack", not(target_os = "linux"))))]
mod tcp_tests;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
mod tun_server;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(all(unix, test, any(feature = "flow-stack", not(target_os = "linux"))))]
use crate::ip_stack::test_gate;
#[cfg(all(unix, test, any(feature = "flow-stack", not(target_os = "linux"))))]
mod udp_tests;

// Platform module only needed for mobile FFI targets
#[cfg(all(unix, any(target_os = "android", target_os = "ios", feature = "ffi")))]
#[cfg_attr(
    all(feature = "ffi", not(any(target_os = "android", target_os = "ios"))),
    allow(dead_code)
)]
mod platform;
#[cfg(all(unix, any(target_os = "android", target_os = "ios", feature = "ffi")))]
#[cfg_attr(
    all(feature = "ffi", not(any(target_os = "android", target_os = "ios"))),
    allow(unused_imports)
)]
pub use platform::{
    FnSocketProtector, NoOpPlatformCallbacks, NoOpSocketProtector, PlatformCallbacks,
    PlatformInterface, SocketProtector,
};

#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
pub use tun_server::TunServerConfig;
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
pub(crate) use unix::run_tun_from_config_for_workers;
#[cfg(all(target_os = "linux", feature = "flow-stack"))]
pub(crate) use unix::start_tun_server_retained;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
pub use unix::{
    run_tun_from_config, run_tun_from_config_with_owned_fd, run_tun_server,
    run_tun_server_with_owned_fd, start_tun_server, start_tun_server_with_owned_fd,
};
#[cfg(all(unix, any(target_os = "android", target_os = "ios", feature = "ffi")))]
pub use unix::{run_tun_from_config_protected, run_tun_from_config_protected_with_owned_fd};
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
pub(crate) use unix::{start_tun_server_for_workers, start_tun_server_with_fd};
#[cfg(windows)]
pub(crate) use windows::{start_tun_server_for_workers, start_windows_tun};

#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use std::sync::Arc;

#[cfg(any(unix, windows))]
use tokio::sync::oneshot;
#[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
use tokio::task::JoinError;
#[cfg(any(all(target_os = "linux", feature = "flow-stack"), test))]
use tokio::task::JoinHandle;
#[cfg(any(unix, windows))]
use tokio_util::task::AbortOnDropHandle;

#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::client_proxy_selector::ClientProxySelector;
#[cfg(all(test, windows))]
use crate::clock::RuntimeClock;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::config::ResolvedTunConfig;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::resolver::Resolver;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::tcp::{
    chain_builder::ClientTransportFactory,
    tcp_client_handler_factory::create_tcp_client_proxy_selector_for_workers,
};

#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use runtime::relay_tun;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use tcp_stack_direct::{StackConfig, TcpStackDirect};

#[cfg(any(
    windows,
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
impl From<&crate::config::ResolvedTunConfig> for StackConfig {
    fn from(config: &crate::config::ResolvedTunConfig) -> Self {
        Self {
            mtu: config.mtu,
            tcp_enabled: config.tcp_enabled,
            udp_enabled: config.udp_enabled,
            icmp_enabled: config.icmp_enabled,
            resource_limits: config.resource_limits.clone(),
        }
    }
}

#[cfg(any(unix, windows))]
fn report_startup(
    result: std::io::Result<()>,
    ready: Option<oneshot::Sender<std::io::Result<()>>>,
) -> std::io::Result<()> {
    if let Some(ready) = ready {
        let _ = ready.send(result);
        Ok(())
    } else {
        result
    }
}

#[cfg(any(unix, windows))]
pub(crate) struct TunTask {
    task: AbortOnDropHandle<std::io::Result<()>>,
    stop: TunStop,
}

#[cfg(any(unix, windows))]
enum TunStop {
    #[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
    Abort,
    Signal(Option<oneshot::Sender<()>>),
}

#[cfg(any(unix, windows))]
impl TunTask {
    #[cfg(any(all(target_os = "linux", feature = "flow-stack"), test))]
    pub(crate) fn cooperative(
        shutdown: oneshot::Sender<()>,
        task: JoinHandle<std::io::Result<()>>,
    ) -> Self {
        Self {
            task: AbortOnDropHandle::new(task),
            stop: TunStop::Signal(Some(shutdown)),
        }
    }

    pub(crate) fn request_stop(&mut self) {
        match &mut self.stop {
            #[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
            TunStop::Abort => self.task.abort(),
            TunStop::Signal(shutdown) => {
                if let Some(shutdown) = shutdown.take() {
                    let _ = shutdown.send(());
                }
            }
        }
    }

    pub(crate) fn task_mut(&mut self) -> &mut AbortOnDropHandle<std::io::Result<()>> {
        &mut self.task
    }

    #[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
    pub(crate) async fn wait(self) -> Result<std::io::Result<()>, JoinError> {
        self.task.await
    }
}

#[cfg(any(unix, windows))]
enum TunShutdown {
    #[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
    RawHandle,
    Managed,
}

#[cfg(any(unix, windows))]
async fn spawn_tun_task<F>(
    mode: TunShutdown,
    run: impl FnOnce(oneshot::Receiver<()>, oneshot::Sender<std::io::Result<()>>) -> F + Send + 'static,
) -> std::io::Result<TunTask>
where
    F: Future<Output = std::io::Result<()>> + Send + 'static,
{
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (ready_tx, ready_rx) = oneshot::channel();
    let (stop, keep_alive): (_, Option<oneshot::Sender<()>>) = match mode {
        #[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
        TunShutdown::RawHandle => (TunStop::Abort, Some(shutdown_tx)),
        TunShutdown::Managed => (TunStop::Signal(Some(shutdown_tx)), None),
    };
    let task = AbortOnDropHandle::new(tokio::spawn(async move {
        let _keep_alive = keep_alive;
        run(shutdown_rx, ready_tx).await
    }));
    ready_rx
        .await
        .map_err(|_| std::io::Error::other("TUN task exited before startup completed"))??;
    Ok(TunTask { task, stop })
}

#[cfg(windows)]
pub(crate) use device::windows::{DeviceConfig as WindowsDeviceConfig, WindowsPacketIo, sockaddr};

#[cfg(all(windows, test))]
pub(crate) use device::windows::acceptance as windows_acceptance;

#[cfg(any(
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
pub(crate) use device::packet_flow::{PacketFlowDevice, PacketFlowInput};

#[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
pub(crate) use descriptor::duplicate_tun_fd as duplicate_mobile_tun_fd;
#[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
pub(crate) use mobile::run_mobile_tun_fd;

#[cfg(all(test, unix, feature = "ffi"))]
pub(crate) use mobile::run_packet_flow;
#[cfg(any(
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
pub(crate) use mobile::run_packet_flow_for_workers;

#[cfg(all(test, windows))]
pub(crate) fn proxy_selector(
    config: &ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<Arc<ClientProxySelector>> {
    proxy_selector_for_workers(
        config,
        resolver,
        &ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            &Arc::new(RuntimeClock::default()),
            &crate::socket_util::EgressSockets::Standalone,
        ),
    )
}

#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
#[derive(Clone)]
pub(crate) struct TunClientFactory<'a> {
    pub(crate) resolver: Arc<dyn Resolver>,
    transport: &'a ClientTransportFactory<'a>,
}

#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
impl<'a> TunClientFactory<'a> {
    pub(crate) fn new(
        resolver: Arc<dyn Resolver>,
        transport: &'a ClientTransportFactory<'a>,
    ) -> Self {
        Self {
            resolver,
            transport,
        }
    }

    pub(crate) fn build(
        &self,
        config: &ResolvedTunConfig,
    ) -> std::io::Result<Arc<ClientProxySelector>> {
        proxy_selector_for_workers(config, self.resolver.clone(), self.transport)
    }

    pub(crate) fn resources(&self) -> &'a Arc<crate::resources::ResourceScope> {
        self.transport.resources()
    }
}

#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
pub(crate) fn proxy_selector_for_workers(
    config: &ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    transport: &ClientTransportFactory<'_>,
) -> std::io::Result<Arc<ClientProxySelector>> {
    if config.stack == crate::config::tun::TunStack::RawIp {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "stack: raw_ip requires a prepared standalone Linux TUN",
        ));
    }
    let rules = config.rules.clone().into_vec();
    let mut selector =
        create_tcp_client_proxy_selector_for_workers(rules, resolver.clone(), transport)?
            .with_sniff(config.sniff);
    if let Some(enabled) = config.dns_hijack.or(config.auto_route.then_some(true)) {
        selector = selector.with_dns_interception(resolver, enabled);
    }
    Ok(Arc::new(selector))
}

#[cfg(all(test, any(feature = "flow-stack", not(target_os = "linux"))))]
mod tests {
    use super::*;
    use crate::{address::NetLocation, routing::packet_tcp::handle_tcp_connection};
    #[cfg(unix)]
    use std::os::fd::AsRawFd;
    use tokio::task::JoinSet;

    #[cfg(unix)]
    fn compiled_config(yaml: &str) -> ResolvedTunConfig {
        let mut config: ResolvedTunConfig = crate::config::test_support::from_yaml(yaml).unwrap();
        for rule in config.rules.iter_mut() {
            rule.compile(&mut crate::rules::Compiler::default())
                .unwrap();
        }
        config
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn startup_acknowledges_initialization_and_returns_errors() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let invalid = compiled_config("resource_limits: {tcp_buffer_size: 0}");
        assert_eq!(
            start_tun_server(invalid, resolver.clone(), &resources)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let (_peer, device) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let task = start_tun_server_with_owned_fd(
            compiled_config("packet_information: false"),
            device.into(),
            resolver,
            &resources,
        )
        .await
        .unwrap();
        assert!(!task.is_finished());
        task.abort();
        let _ = task.await;
    }

    #[cfg(unix)]
    #[test]
    fn invalid_raw_descriptors_return_errors_without_aborting() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        const CHILD: &str = "BLAZECORE_INVALID_TUN_FD_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tun::tests::invalid_raw_descriptors_return_errors_without_aborting",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed;"),
                "raw descriptor test failed: {}\n{stdout}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                for fd in [-1, -2, i32::MAX] {
                    for close in [false, true] {
                        let mut config = TunServerConfig::new();
                        config.raw_fd = Some(fd);
                        config.close_fd_on_drop = close;
                        let (_shutdown, stopped) = oneshot::channel();
                        let error = run_tun_server(
                            config,
                            Arc::new(ClientProxySelector::new(Vec::new())),
                            Arc::new(crate::resolver::NativeResolver::new()),
                            stopped,
                            &resources,
                        )
                        .await
                        .unwrap_err();
                        assert_eq!(error.raw_os_error(), Some(libc::EBADF));
                    }
                }
            });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn device_failure_propagates_before_and_after_readiness() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        for fail_before_start in [false, true] {
            let (peer, tun) = std::os::unix::net::UnixStream::pair().unwrap();
            let mut peer = Some(peer);
            if fail_before_start {
                peer.take();
            }
            let config = compiled_config("packet_information: false");
            let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
            let started =
                start_tun_server_with_owned_fd(config, tun.into(), resolver, &resources).await;
            let error = if fail_before_start {
                started.unwrap_err()
            } else {
                let task = started.unwrap();
                peer.take();
                tokio::time::timeout(std::time::Duration::from_secs(2), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_err()
            };
            assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        }
    }

    #[tokio::test]
    async fn proxy_handshake_bytes_reach_the_tun_connection_before_relay_data() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rule: crate::config::ResolvedRuleConfig = crate::config::test_support::from_yaml(&format!(
            "masks: '0.0.0.0/0'\nclient_proxy:\n  address: '{}'\n  protocol:\n    type: socks\n",
            proxy.local_addr().unwrap()
        ))
        .unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let selector = Arc::new(
            crate::tcp::tcp_client_handler_factory::create_test_selector(
                vec![rule],
                resolver.clone(),
                &resources,
            )
            .unwrap(),
        );
        let control = Arc::new(tcp_conn::TcpConnectionControl::new(1024, 1024));
        let (wake, _wake_rx) = wake::Wake::new().unwrap();
        let connection = tcp_conn::TcpConnection::new(control.clone(), wake);
        let (release, released) = tokio::sync::oneshot::channel();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let (mut socket, _) = proxy.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            socket.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            socket.read_exact(&mut request).await.unwrap();
            socket
                .write_all(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00greeting")
                .await
                .unwrap();
            released.await.unwrap();
            socket.write_all(b"later").await.unwrap();
            std::future::pending::<()>().await;
        });
        tasks.spawn(async move {
            handle_tcp_connection(
                connection,
                NetLocation::from_str("127.0.0.1:80", None).unwrap(),
                selector,
                resolver,
                None,
                &resources,
            )
            .await
            .unwrap();
        });
        let mut received = Vec::new();
        receive_tun_bytes(&control, &mut received, b"greeting").await;
        release.send(()).unwrap();
        receive_tun_bytes(&control, &mut received, b"greetinglater").await;
        tasks.shutdown().await;
    }

    #[tokio::test]
    async fn sniffed_ip_routes_and_replays_through_the_stack_connection() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut tasks = JoinSet::new();
            let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
            let (selector, resolver) =
                crate::tcp::ingress::tests::socks_target(hello.clone(), &mut tasks, &resources)
                    .await;
            let target = NetLocation::from_str(crate::tcp::ingress::tests::TARGET, None).unwrap();
            let control = Arc::new(tcp_conn::TcpConnectionControl::new(8192, 8192));
            let (wake, _wake_rx) = wake::Wake::new().unwrap();
            let connection = tcp_conn::TcpConnection::new(control.clone(), wake);
            assert_eq!(control.enqueue_recv_data(&hello), hello.len());
            control.set_recv_state(tcp_conn::TcpSocketState::Closed);
            tasks.spawn(async move {
                handle_tcp_connection(connection, target, selector, resolver, None, &resources)
                    .await
                    .unwrap();
            });
            let mut received = Vec::new();
            receive_tun_bytes(&control, &mut received, b"greetinglater").await;
            control.set_send_state(tcp_conn::TcpSocketState::Closing);
            control.wake_sender();
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fake_dns_adapter_contract() {
        use crate::tcp::ingress::tests::FakeTcpCase;
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            for case in [
                FakeTcpCase::Dns,
                FakeTcpCase::Tls,
                FakeTcpCase::Http,
                FakeTcpCase::Plain,
                FakeTcpCase::Unknown,
            ] {
                let resources = crate::resources::test_support::new_scope(Default::default());
                let mut tasks = JoinSet::new();
                let (selector, resolver, target, payload) =
                    case.fixture(&mut tasks, &resources).await;
                let control = Arc::new(tcp_conn::TcpConnectionControl::new(8192, 8192));
                let (wake, _wake_rx) = wake::Wake::new().unwrap();
                let connection = tcp_conn::TcpConnection::new(control.clone(), wake);
                assert_eq!(control.enqueue_recv_data(&payload), payload.len());
                control.set_recv_state(tcp_conn::TcpSocketState::Closed);
                let mut task = tokio::spawn(async move {
                    handle_tcp_connection(connection, target, selector, resolver, None, &resources)
                        .await
                });
                let mut received = Vec::new();
                loop {
                    let mut bytes = [0; 2048];
                    let count = control.dequeue_send_data(&mut bytes);
                    received.extend_from_slice(&bytes[..count]);
                    control.wake_sender();
                    if task.is_finished() {
                        break;
                    }
                    if case != FakeTcpCase::Unknown && !received.is_empty() {
                        let complete = if case == FakeTcpCase::Dns {
                            received.len() >= 2
                                && received.len()
                                    == 2 + u16::from_be_bytes([received[0], received[1]]) as usize
                        } else {
                            received == b"greetinglater"
                        };
                        if complete {
                            control.set_send_state(tcp_conn::TcpSocketState::Closing);
                            control.wake_sender();
                        }
                    }
                    tokio::task::yield_now().await;
                }
                let result = (&mut task).await.unwrap();
                assert_eq!(result.is_err(), case == FakeTcpCase::Unknown);
                if case == FakeTcpCase::Unknown {
                    assert!(received.is_empty());
                } else {
                    case.assert_reply(&received);
                }
                while let Some(result) = tasks.join_next().await {
                    result.unwrap();
                }
            }
        })
        .await
        .unwrap();
    }

    async fn receive_tun_bytes(
        control: &tcp_conn::TcpConnectionControl,
        received: &mut Vec<u8>,
        expected: &[u8],
    ) {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while received.len() < expected.len() {
                let mut bytes = [0; 64];
                let count = control.dequeue_send_data(&mut bytes);
                received.extend_from_slice(&bytes[..count]);
                control.wake_sender();
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(received, expected);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn startup_propagates_required_offload_validation_failure() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let (_peer, device) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let config = compiled_config(&format!(
            "device_fd: {}\nsegmentation_offload: true\n",
            device.as_raw_fd()
        ));
        let result = start_tun_server(
            config,
            Arc::new(crate::resolver::NativeResolver::new()),
            &resources,
        )
        .await;
        match result {
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput),
            Ok(handle) => {
                handle.abort();
                let _ = handle.await;
                panic!("TUN startup incorrectly succeeded");
            }
        }
        assert!(unsafe { libc::fcntl(device.as_raw_fd(), libc::F_GETFD) } >= 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn startup_propagates_device_creation_failure() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let config = compiled_config(&format!(
            "device_name: {}\nsegmentation_offload: true\n",
            "x".repeat(libc::IFNAMSIZ + 1)
        ));
        let result = start_tun_server(
            config,
            Arc::new(crate::resolver::NativeResolver::new()),
            &resources,
        )
        .await;
        match result {
            Err(error) => assert!(error.to_string().contains("Failed to create TUN device")),
            Ok(handle) => {
                handle.abort();
                let _ = handle.await;
                panic!("TUN startup incorrectly succeeded");
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn startup_initializes_device_before_returning_and_abort_releases_it() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        use std::io::Read;
        let (mut peer, device) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let fd = device.as_raw_fd();
        let handle = start_tun_server_with_owned_fd(
            compiled_config("packet_information: false"),
            device.into(),
            Arc::new(crate::resolver::NativeResolver::new()),
            &resources,
        )
        .await
        .unwrap();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_eq!(
            peer.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        assert!(flags >= 0 && flags & libc::O_NONBLOCK != 0);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn owned_tun_fd_closes_on_unpolled_drop_and_selector_failure() {
        use std::{io::Read, os::unix::net::UnixStream, time::Duration};

        let resources = crate::resources::test_support::new_scope(Default::default());
        for run in [false, true] {
            let (mut peer, device) = UnixStream::pair().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let mut config = compiled_config("rules: [{masks: '0.0.0.0/0', action: block}]");
            config.rules.iter_mut().next().unwrap().criteria.compiled = None;
            let startup = start_tun_server_with_owned_fd(
                config,
                device.into(),
                Arc::new(crate::resolver::NativeResolver::new()),
                &resources,
            );
            if run {
                let error = startup.await.unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
                assert_eq!(
                    error.to_string(),
                    "routing predicates must be compiled during config preparation"
                );
            } else {
                drop(startup);
            }
            assert_eq!(peer.read(&mut [0]).unwrap(), 0, "run={run}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn borrowed_tun_fd_remains_open_after_stop() {
        use std::io::{Read, Write};
        const CHILD: &str = "BLAZECORE_BORROWED_TUN_FD_CHILD";
        if std::env::var_os(CHILD).is_none() {
            blazecore_test_support::isolated::run_isolated(
                "tun::tests::borrowed_tun_fd_remains_open_after_stop",
                CHILD,
                "1",
            );
            return;
        }

        let resources = crate::resources::test_support::new_scope(Default::default());
        for close in [false, true] {
            let (mut peer, mut client) = std::os::unix::net::UnixStream::pair().unwrap();
            peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
                .unwrap();
            let config = TunServerConfig::new()
                .raw_fd(client.as_raw_fd())
                .close_fd_on_drop(close);
            let (tx, rx) = oneshot::channel();
            tx.send(()).unwrap();
            run_tun_server(
                config,
                Arc::new(ClientProxySelector::new(Vec::new())),
                Arc::new(crate::resolver::NativeResolver::new()),
                rx,
                &resources,
            )
            .await
            .unwrap();
            let mut received = [0];
            client.write_all(b"x").unwrap();
            peer.read_exact(&mut received).unwrap();
            assert_eq!(received, *b"x");
            drop(client);
            assert_eq!(
                peer.read(&mut [0]).unwrap(),
                0,
                "stack leaked its duplicate descriptor"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn explicit_offload_rejects_provided_fd_before_taking_ownership() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        for close in [false, true] {
            let (_peer, client) = std::os::unix::net::UnixDatagram::pair().unwrap();
            let config = TunServerConfig::new()
                .raw_fd(client.as_raw_fd())
                .close_fd_on_drop(close)
                .segmentation_offload(true);
            let (_tx, rx) = oneshot::channel();
            let error = run_tun_server(
                config,
                Arc::new(ClientProxySelector::new(Vec::new())),
                Arc::new(crate::resolver::NativeResolver::new()),
                rx,
                &resources,
            )
            .await
            .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(unsafe { libc::fcntl(client.as_raw_fd(), libc::F_GETFD) } >= 0);
        }
    }
}
