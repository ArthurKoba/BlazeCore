use std::{io, sync::Arc, time::Duration};

use serde_json::{Value, json};
use tokio::{
    sync::{mpsc, oneshot},
    time::timeout,
};
use tokio_util::task::AbortOnDropHandle;

use crate::{
    clock::RuntimeClock,
    config::{ResolvedConfig, ResolvedTunConfig, compile_for_runtime, load_config_str},
    resolver::{NativeResolver, Resolver},
    socket_util::EgressSockets,
    tcp::chain_builder::ClientTransportFactory,
    thread_util::WorkerCount,
    xhttp::browser::Dialer,
};

use super::{
    StackConfig, TcpStackDirect,
    device::packet_flow::{PacketFlowDevice, PacketFlowInput},
    proxy_selector_for_workers, relay_tun,
};

mod outbound_auto;
mod tcp;
pub(super) mod udp;

const STEP_TIMEOUT: Duration = Duration::from_secs(8);

struct PacketRelay {
    input: PacketFlowInput,
    output: mpsc::Receiver<Vec<u8>>,
    shutdown: oneshot::Sender<()>,
    worker: AbortOnDropHandle<io::Result<()>>,
}

impl PacketRelay {
    async fn start(profiles: Value, rules: Value, sniff: bool) -> Self {
        Self::start_with_egress(profiles, rules, sniff, &EgressSockets::Standalone).await
    }

    async fn start_with_egress(
        profiles: Value,
        rules: Value,
        sniff: bool,
        egress: &EgressSockets,
    ) -> Self {
        let config = compiled_config(profiles, rules, sniff, []).await;
        Self::start_resolved(config, egress).await
    }

    async fn start_with_entries(
        profiles: Value,
        rules: Value,
        sniff: bool,
        entries: impl IntoIterator<Item = Value>,
    ) -> Self {
        let config = compiled_config(profiles, rules, sniff, entries).await;
        Self::start_resolved(config, &EgressSockets::Standalone).await
    }

    async fn start_resolved(config: ResolvedTunConfig, egress: &EgressSockets) -> Self {
        let stack_config = StackConfig::from(&config);
        let resources = crate::resources::test_support::new_scope(Default::default());
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
        let selector = proxy_selector_for_workers(
            &config,
            resolver.clone(),
            &ClientTransportFactory::new(
                &resources,
                WorkerCount::STANDALONE,
                &Arc::new(RuntimeClock::default()),
                egress,
            ),
        )
        .unwrap();

        let (send_packet, output) = mpsc::channel(64);
        let (mut device, input) =
            PacketFlowDevice::new(move |packet| send_packet.try_send(packet.to_vec()).is_ok())
                .unwrap();
        let wake = device.take_wake();
        let stack =
            TcpStackDirect::with_device_and_wake(device, stack_config.clone(), None, wake).unwrap();
        let (shutdown, stop) = oneshot::channel();
        let (ready, started) = oneshot::channel();
        let worker = AbortOnDropHandle::new(tokio::spawn(async move {
            relay_tun(
                stack,
                stack_config,
                selector,
                resolver,
                stop,
                &mut Some(ready),
                &resources,
            )
            .await
        }));
        timeout(STEP_TIMEOUT, started)
            .await
            .expect("packet relay failed to start before the deadline")
            .unwrap()
            .unwrap();
        Self {
            input,
            output,
            shutdown,
            worker,
        }
    }

    fn send(&self, packet: &[u8]) {
        assert_eq!(self.input.submit([packet]), 1);
    }

    async fn recv(&mut self) -> Vec<u8> {
        timeout(STEP_TIMEOUT, self.output.recv())
            .await
            .expect("packet relay failed to return a packet before the deadline")
            .expect("packet relay closed its output")
    }

    async fn stop(self) {
        self.shutdown.send(()).unwrap();
        timeout(STEP_TIMEOUT, self.worker)
            .await
            .expect("packet relay failed to stop before the deadline")
            .unwrap()
            .unwrap();
        assert_eq!(self.input.submit([&[0x45; 20][..]]), 0);
    }
}

#[cfg(windows)]
fn managed_loopback_egress() -> (
    EgressSockets,
    Arc<crate::socket_policy::WindowsSocketPolicy>,
    std::num::NonZeroU32,
) {
    use std::{net::SocketAddr, num::NonZeroU32};

    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterfaceEx;

    let address = socket2::SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 0)));
    let mut index = 0;
    // The returned index only configures this test's local policy object.
    let status = unsafe { GetBestInterfaceEx(address.as_ptr().cast(), &mut index) };
    assert_eq!(
        status, 0,
        "Windows could not identify the loopback interface"
    );
    let index = NonZeroU32::new(index).unwrap();
    let interfaces = [Some(index), None];
    let policy = Arc::new(
        crate::socket_policy::WindowsSocketPolicy::new(
            interfaces,
            interfaces,
            Vec::new(),
            vec!["192.0.2.53:53".parse().unwrap()],
        )
        .unwrap(),
    );
    (EgressSockets::ManagedWindows(policy.clone()), policy, index)
}

async fn compiled_config(
    profiles: Value,
    rules: Value,
    sniff: bool,
    entries: impl IntoIterator<Item = Value>,
) -> ResolvedTunConfig {
    let tun = crate::config::test_support::tun_config_for_platform(json!({
        "device_name": "PacketProfileTest",
        "auto_route": false,
        "sniff": sniff,
        "rules": rules,
    }));
    let mut source = vec![json!({"global_settings": {"anti_dpi_profiles": profiles}})];
    source.extend(entries);
    source.push(tun);
    compile_for_runtime(
        load_config_str(&Value::Array(source).to_string()).unwrap(),
        None,
        true,
        WorkerCount::STANDALONE,
        Dialer::Native,
    )
    .await
    .unwrap()
    .configs
    .into_iter()
    .find_map(|config| match config {
        ResolvedConfig::TunServer(config) => Some(config),
        _ => None,
    })
    .expect("expected packet relay TUN configuration")
}
