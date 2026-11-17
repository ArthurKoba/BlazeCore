//! Relays traffic from the TUN stack and owns its async forwarding tasks.

use std::sync::Arc;

use log::{debug, info, warn};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
};

use crate::{
    address::NetLocation,
    client_proxy_selector::ClientProxySelector,
    ip_stack::{packet::PacketBuffer, wake::Wake},
    resolver::Resolver,
    resources::PacketResourceLimits,
    routing::{
        packet_tcp::handle_tcp_connection,
        packet_udp::{PacketUdpManager, UdpHandler},
    },
};

use super::tcp_stack_direct::{PACKET_QUEUE_CAPACITY, StackConfig, TcpStackDirect};

pub(super) async fn relay_tun(
    mut tcp_stack: TcpStackDirect,
    config: StackConfig,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    mut shutdown_rx: oneshot::Receiver<()>,
    ready: &mut Option<oneshot::Sender<std::io::Result<()>>>,
) -> std::io::Result<()> {
    // Get UDP receiver (stack thread filters UDP and sends here)
    let udp_from_stack_rx = tcp_stack.take_udp_rx().expect("udp_rx already taken");

    // Channel for sending UDP responses back (stack thread will write to TUN)
    let (udp_to_stack_tx, udp_to_stack_rx) = mpsc::channel::<PacketBuffer>(PACKET_QUEUE_CAPACITY);
    tcp_stack.set_udp_response_tx(udp_to_stack_rx);

    let mut tcp_conn_rx = tcp_stack.take_tcp_rx().expect("tcp_rx already taken");
    tcp_stack.ready().await?;

    let mut tasks = JoinSet::new();
    if config.tcp_enabled {
        let proxy_selector = proxy_selector.clone();
        let resolver = resolver.clone();

        tasks.spawn(async move {
            info!("Starting TCP connection handler");
            let mut connections = JoinSet::new();
            loop {
                let new_conn = tokio::select! {
                    conn = tcp_conn_rx.recv() => match conn {
                        Some(conn) => conn,
                        None => break,
                    },
                    _ = connections.join_next(), if !connections.is_empty() => continue,
                };
                let proxy_selector = proxy_selector.clone();
                let resolver = resolver.clone();

                connections.spawn(async move {
                    let remote_addr = new_conn.remote_addr;
                    let target = NetLocation::from_ip_addr(remote_addr.ip(), remote_addr.port());

                    debug!("Handling TCP connection to {:?}", target);

                    if let Err(e) = handle_tcp_connection(
                        new_conn.connection,
                        target,
                        proxy_selector,
                        resolver,
                        Some(new_conn.source_addr),
                    )
                    .await
                    {
                        debug!("TCP connection to {} failed: {}", remote_addr, e);
                    }
                });
            }

            debug!("TCP connection handler ended");
        });
    }

    if config.udp_enabled {
        let proxy_selector = proxy_selector.clone();
        let resolver = resolver.clone();
        let limits = config.resource_limits.clone();
        let wake = tcp_stack.wake_handle();

        tasks.spawn(async move {
            handle_udp_packets(
                udp_from_stack_rx,
                udp_to_stack_tx,
                proxy_selector,
                resolver,
                limits,
                wake,
            )
            .await;
        });
    }

    info!("TUN server started successfully");
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(()));
    }

    // Wait for shutdown signal or stack thread exit
    let result = tokio::select! {
        _ = &mut shutdown_rx => {
            info!("TUN server shutdown requested");
            Ok(())
        }
        result = tcp_stack.finished() => result.and_then(|()| {
            Err(std::io::Error::other("TUN stack stopped unexpectedly"))
        }),
    };

    tasks.shutdown().await;

    // tcp_stack is dropped here, which stops the stack thread

    info!("TUN server stopped");
    result
}

/// Handle UDP packets from the stack thread.
///
/// Uses the session-based PacketUdpManager which:
/// - Keys sessions by local (app) address, not by destination
/// - Stores the return address in each session
/// - Routes responses using the stored address (no NAT table lookup)
async fn handle_udp_packets(
    from_stack_rx: mpsc::Receiver<PacketBuffer>,
    to_stack_tx: mpsc::Sender<PacketBuffer>,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    limits: PacketResourceLimits,
    wake: Wake,
) {
    info!("Starting UDP handler (session-based)");

    let udp_handler = UdpHandler::new(from_stack_rx, to_stack_tx, wake);
    let (reader, writer) = udp_handler.split();

    let manager = PacketUdpManager::new(reader, writer, proxy_selector, resolver, limits);

    if let Err(e) = manager.run().await {
        warn!("UDP handler error: {}", e);
    }

    info!("UDP handler stopped");
}
