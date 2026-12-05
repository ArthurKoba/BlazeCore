//! Relays traffic from the TUN stack and owns its async forwarding tasks.

use std::{io, sync::Arc};

use log::{debug, info};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
};
use tokio_util::task::TaskTracker;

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
    shutdown_rx: oneshot::Receiver<()>,
    ready: &mut Option<oneshot::Sender<std::io::Result<()>>>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    // Get UDP receiver (stack thread filters UDP and sends here)
    let udp_from_stack_rx = tcp_stack.take_udp_rx().expect("udp_rx already taken");

    // Channel for sending UDP responses back (stack thread will write to TUN)
    let (udp_to_stack_tx, udp_to_stack_rx) = mpsc::channel::<PacketBuffer>(PACKET_QUEUE_CAPACITY);
    tcp_stack.set_udp_response_tx(udp_to_stack_rx);

    let mut tcp_conn_rx = tcp_stack.take_tcp_rx().expect("tcp_rx already taken");
    tcp_stack.ready().await?;

    let mut tasks = JoinSet::new();
    let flow_tasks = TaskTracker::new();
    if config.tcp_enabled {
        let proxy_selector = proxy_selector.clone();
        let resolver = resolver.clone();
        let resources = Arc::clone(resources);
        let flow_tasks = flow_tasks.clone();

        tasks.spawn(async move {
            info!("Starting TCP connection handler");
            let mut connections = JoinSet::new();
            loop {
                let new_conn = tokio::select! {
                    _conn = tcp_conn_rx.recv() => match _conn {
                        Some(_conn) => _conn,
                        None => break,
                    },
                    _ = connections.join_next(), if !connections.is_empty() => continue,
                };
                let proxy_selector = proxy_selector.clone();
                let resolver = resolver.clone();
                let resources = Arc::clone(&resources);

                connections.spawn(flow_tasks.track_future(async move {
                    let remote_addr = new_conn.remote_addr;
                    let target = NetLocation::from_ip_addr(remote_addr.ip(), remote_addr.port());

                    debug!("Handling TCP connection to {:?}", target);

                    if let Err(e) = handle_tcp_connection(
                        new_conn.connection,
                        target,
                        proxy_selector,
                        resolver,
                        Some(new_conn.source_addr),
                        &resources,
                    )
                    .await
                    {
                        debug!("TCP connection to {} failed: {}", remote_addr, e);
                    }
                }));
            }

            debug!("TCP connection handler ended");
            Ok(())
        });
    }

    if config.udp_enabled {
        let proxy_selector = proxy_selector.clone();
        let resolver = resolver.clone();
        let limits = config.resource_limits.clone();
        let wake = tcp_stack.wake_handle();
        let flow_tasks = flow_tasks.clone();

        tasks.spawn(async move {
            handle_udp_packets(
                udp_from_stack_rx,
                udp_to_stack_tx,
                proxy_selector,
                resolver,
                limits,
                wake,
                flow_tasks,
            )
            .await
        });
    }

    info!("TUN server started successfully");
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(()));
    }

    let result = supervise_relay(shutdown_rx, tcp_stack.finished(), tasks, flow_tasks).await;

    // tcp_stack is dropped here, which stops the stack thread

    info!("TUN server stopped");
    result
}

async fn supervise_relay(
    mut shutdown_rx: oneshot::Receiver<()>,
    stack_finished: impl Future<Output = io::Result<()>>,
    mut tasks: JoinSet<io::Result<()>>,
    flow_tasks: TaskTracker,
) -> io::Result<()> {
    tokio::pin!(stack_finished);
    let result = loop {
        tokio::select! {
            biased;
            _ = &mut shutdown_rx => {
                info!("TUN server shutdown requested");
                break Ok(());
            }
            _result = &mut stack_finished => break unexpected_stack_exit(_result),
            Some(_result) = tasks.join_next(), if !tasks.is_empty() => {
                let error = match _result {
                    // A closed stack input also ends its handler; use the stack's result.
                    Ok(Ok(())) => continue,
                    Ok(Err(error)) => error,
                    Err(error) => io::Error::other(error),
                };
                // The stack thread may have published its result during this select poll.
                if let std::task::Poll::Ready(result) = futures::poll!(&mut stack_finished) {
                    break unexpected_stack_exit(result);
                }
                break Err(error);
            },
        }
    };
    tasks.shutdown().await;
    flow_tasks.close();
    flow_tasks.wait().await;
    result
}

fn unexpected_stack_exit(result: io::Result<()>) -> io::Result<()> {
    result.and_then(|()| Err(io::Error::other("TUN stack stopped unexpectedly")))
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
    flow_tasks: TaskTracker,
) -> io::Result<()> {
    info!("Starting UDP handler (session-based)");

    let udp_handler = UdpHandler::new(from_stack_rx, to_stack_tx, wake);
    let (reader, writer) = udp_handler.split();

    let manager =
        PacketUdpManager::new(reader, writer, proxy_selector, resolver, limits, flow_tasks);

    let result = manager.run().await;
    info!("UDP handler stopped");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::pending, time::Duration};

    #[tokio::test(start_paused = true)]
    async fn relay_shutdown_waits_for_tracked_descendant_after_worker_drop() {
        let (shutdown, shutdown_rx) = oneshot::channel();
        let (parent_guard, parent_dropped) = oneshot::channel::<()>();
        let (child_guard, mut child_dropped) = oneshot::channel::<()>();
        let (started, child_started) = oneshot::channel();
        let (release, child_release) = oneshot::channel::<()>();
        let flow_tasks = TaskTracker::new();
        let child_tasks = flow_tasks.clone();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _parent_guard = parent_guard;
            let _child = child_tasks.spawn(async move {
                let _child_guard = child_guard;
                started.send(()).unwrap();
                child_release.await.unwrap();
            });
            pending().await
        });

        tokio::time::timeout(Duration::from_secs(1), async {
            child_started.await.unwrap();
            shutdown.send(()).unwrap();
            let supervisor = supervise_relay(shutdown_rx, pending(), tasks, flow_tasks.clone());
            tokio::pin!(supervisor);
            tokio::select! {
                _result = &mut supervisor => panic!("relay exited before reaping descendants: {_result:?}"),
                _result = parent_dropped => assert!(_result.is_err()),
            }
            assert!(futures::poll!(&mut supervisor).is_pending());
            assert_eq!(
                child_dropped.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            );

            release.send(()).unwrap();
            supervisor.await.unwrap();
            assert_eq!(
                child_dropped.try_recv(),
                Err(oneshot::error::TryRecvError::Closed)
            );
            assert!(flow_tasks.is_empty());
        })
        .await
        .expect("relay shutdown did not finish after releasing the descendant");
    }

    #[tokio::test(start_paused = true)]
    async fn worker_failure_stops_relay_and_reaps_sibling_with_stack_live() {
        let (_shutdown, shutdown_rx) = oneshot::channel();
        let (sibling, mut sibling_closed) = oneshot::channel::<()>();
        let (started, sibling_started) = oneshot::channel::<()>();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _sibling = sibling;
            started.send(()).unwrap();
            pending().await
        });
        tasks.spawn(async move {
            sibling_started.await.unwrap();
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "UDP relay failed",
            ))
        });

        let error = tokio::time::timeout(
            Duration::from_secs(1),
            supervise_relay(shutdown_rx, pending(), tasks, TaskTracker::new()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(error.to_string(), "UDP relay failed");
        assert_eq!(
            sibling_closed.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn closed_worker_input_leaves_stack_failure_as_relay_result() {
        let (_shutdown, shutdown_rx) = oneshot::channel();
        let (closed_worker, worker_finished) = oneshot::channel::<()>();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            closed_worker.send(()).unwrap();
            Ok(())
        });
        let stack_finished = async {
            worker_finished.await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            Err(io::Error::new(io::ErrorKind::InvalidData, "stack failed"))
        };

        let error = supervise_relay(shutdown_rx, stack_finished, tasks, TaskTracker::new())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "stack failed");
    }

    #[tokio::test]
    async fn stack_failure_takes_precedence_over_consequent_worker_error() {
        use std::task::Poll;

        let (_shutdown, shutdown_rx) = oneshot::channel();
        let mut tasks = JoinSet::new();
        let worker = tasks.spawn(std::future::ready(Err(io::ErrorKind::BrokenPipe.into())));
        while !worker.is_finished() {
            tokio::task::yield_now().await;
        }
        let mut polls = 0;
        let stack_finished = std::future::poll_fn(|_| {
            polls += 1;
            match polls {
                1 => Poll::Pending,
                _ => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stack failed",
                ))),
            }
        });
        let error = supervise_relay(shutdown_rx, stack_finished, tasks, TaskTracker::new())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "stack failed");
    }
}
