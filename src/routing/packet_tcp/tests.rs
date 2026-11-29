use super::*;
use crate::{
    address::{NetLocationMask, ResolvedLocation},
    async_stream::AsyncMessageStream,
    client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry},
    client_proxy_selector::{ConnectAction, ConnectRule},
    resources::ResourceScope,
    tcp::socket_connector::SocketConnector,
};
use std::sync::Mutex;
use tokio::{
    io::{AsyncReadExt, DuplexStream},
    time::{Instant, sleep},
};

#[derive(Debug)]
struct SlowDial {
    outbound: Mutex<Option<DuplexStream>>,
    resources: Arc<ResourceScope>,
}

#[async_trait::async_trait]
impl SocketConnector for SlowDial {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        assert_eq!(self.resources.snapshot().streams.active, 1);
        sleep(Duration::from_secs(20)).await;
        Ok(Box::new(self.outbound.lock().unwrap().take().unwrap()))
    }

    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!("the packet TCP path never dials UDP")
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[tokio::test(start_paused = true)]
async fn packet_tcp_dial_and_prefix_replay_share_one_fresh_setup_deadline() {
    let resources = crate::resources::test_support::new_scope(crate::config::GlobalLimits {
        max_streams: Some(1),
        ..Default::default()
    });
    let (outbound, mut target_peer) = tokio::io::duplex(1);
    let group = ClientChainGroup::new(vec![ClientProxyChain::new(
        vec![InitialHopEntry::Direct(Arc::new(SlowDial {
            outbound: Mutex::new(Some(outbound)),
            resources: resources.clone(),
        }))],
        Vec::new(),
    )]);
    let selector = Arc::new(
        ClientProxySelector::new(vec![ConnectRule::new(
            vec![
                NetLocationMask::from("sniff.example").unwrap(),
                NetLocationMask::ANY,
            ],
            ConnectAction::new_allow(None, group),
        )])
        .with_sniff(true),
    );
    let (inbound, mut source_peer) = tokio::io::duplex(256);
    const SNIFF_DELAY: Duration = Duration::from_millis(200);
    let sender = tokio::spawn(async move {
        sleep(SNIFF_DELAY).await;
        source_peer
            .write_all(b"GET / HTTP/1.1\r\nHost: sniff.example\r\n\r\n")
            .await
            .unwrap();
    });

    let started = Instant::now();
    let error = handle_tcp_connection(
        inbound,
        NetLocation::from_str("192.0.2.1:80", None).unwrap(),
        selector,
        Arc::new(crate::resolver::NativeResolver::new()),
        None,
        &resources,
    )
    .await
    .unwrap_err();
    assert_eq!(started.elapsed(), SNIFF_DELAY + SETUP_PHASE_BUDGET);
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "TUN TCP setup timed out");
    assert_eq!(resources.snapshot().streams.active, 0);
    sender.await.unwrap();

    let mut prefix = Vec::new();
    target_peer.read_to_end(&mut prefix).await.unwrap();
    assert_eq!(prefix, b"G");
}
