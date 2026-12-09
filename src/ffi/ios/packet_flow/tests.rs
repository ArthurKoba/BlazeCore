use std::{
    ffi::CString,
    io,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::mpsc,
    time::timeout,
};

use crate::{
    ip_stack::{driver::PacketStack, packet::PacketBuffer, udp_packet::build_udp_packet},
    resources::PacketResourceLimits,
};

use super::*;

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

static RELEASES: AtomicUsize = AtomicUsize::new(0);
extern "C" fn accept_socket(_: std::ffi::c_int) -> bool {
    true
}
extern "C" fn write_packet(_: *const u8, _: usize, _: usize) -> bool {
    true
}
extern "C" fn release(_: usize) {
    RELEASES.fetch_add(1, Ordering::Relaxed);
}

#[test]
fn start_rejects_missing_protector_and_releases_transferred_packet_context() {
    static RELEASES: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn release_context(_: usize) {
        RELEASES.fetch_add(1, Ordering::Relaxed);
    }

    let config = c"- device_name: PacketFlow\n  rules: block-all\n";
    // SAFETY: config is NUL-terminated and the fake callbacks use no pointer context.
    let fd_start = unsafe { super::super::blazecore_start(config.as_ptr(), None) };
    assert_eq!(fd_start, -1);
    let flow_start = unsafe {
        blazecore_start_packet_flow(
            config.as_ptr(),
            None,
            Some(write_packet),
            Some(release_context),
            42,
        )
    };
    assert_eq!(flow_start, -1);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
}

#[test]
fn packet_flow_handles_and_callback_ownership_follow_the_service_generation() {
    const CHILD: &str = "BLAZECORE_IOS_PACKET_FLOW_CHILD";
    const NAME: &str = "ffi::ios::packet_flow::tests::packet_flow_handles_and_callback_ownership_follow_the_service_generation";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(NAME, CHILD, "1");
        return;
    }
    let config = c"- device_name: PacketFlow\n  rules: block-all\n";
    let packet = [0x45; 20];
    let descriptor = BlazeCorePacket {
        data: packet.as_ptr(),
        length: packet.len(),
    };
    let start = || unsafe {
        blazecore_start_packet_flow(
            config.as_ptr(),
            Some(accept_socket),
            Some(write_packet),
            Some(release),
            42,
        )
    };
    let first = start();
    assert!(first > 1);
    assert_eq!(
        unsafe { blazecore_submit_packets(first, &descriptor, 1) },
        1
    );
    assert_eq!(start(), -1);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
    super::super::blazecore_stop(first);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 2);
    assert_eq!(
        unsafe { blazecore_submit_packets(first, &descriptor, 1) },
        0
    );

    assert!(!super::super::blazecore_notify_network_changed(first));
    let second = start();
    assert!(second > first);
    assert!(!super::super::blazecore_notify_network_changed(first));
    assert!(super::super::blazecore_notify_network_changed(second));
    assert!(!super::super::common::with_callback(|| {
        super::super::blazecore_notify_network_changed(second)
    }));
    super::super::blazecore_stop(first);
    assert_eq!(
        unsafe { blazecore_submit_packets(second, &descriptor, 1) },
        1
    );
    super::super::blazecore_stop(second);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 3);
}

#[test]
fn packet_flow_c_abi_round_trips_dual_stack_tcp_and_udp() -> anyhow::Result<()> {
    const CHILD: &str = "BLAZECORE_IOS_PACKET_FLOW_TRAFFIC_CHILD";
    const NAME: &str =
        "ffi::ios::packet_flow::tests::packet_flow_c_abi_round_trips_dual_stack_tcp_and_udp";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(NAME, CHILD, "1");
        return Ok(());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    for (local, source, target) in [
        ("127.0.0.1", "192.0.2.20", "198.51.100.88"),
        ("::1", "2001:db8::20", "2001:db8::88"),
    ] {
        let local: IpAddr = local.parse()?;
        let source: IpAddr = source.parse()?;
        let target: IpAddr = target.parse()?;
        let (tcp, udp) = runtime.block_on(async {
            let tcp = TcpListener::bind((local, 0)).await?;
            let udp = UdpSocket::bind(tcp.local_addr()?).await?;
            Ok::<_, io::Error>((tcp, udp))
        })?;
        let upstream = tcp.local_addr()?;
        let (session, mut output) = start_traffic_session(target, upstream)?;
        let destination = SocketAddr::new(target, upstream.port());
        let traffic = runtime.block_on(async {
            timeout(EXCHANGE_TIMEOUT, async {
                exchange_udp(session.0, &mut output, udp, source, destination).await?;
                exchange_tcp(session.0, &mut output, tcp, source, destination).await
            })
            .await
        });
        drop(session);
        assert!(output.is_closed(), "stop must release the write callback");
        traffic??;
    }
    Ok(())
}

struct PacketFlowHandle(c_long);

impl Drop for PacketFlowHandle {
    fn drop(&mut self) {
        super::super::blazecore_stop(self.0);
    }
}

type PacketOutput = mpsc::Sender<PacketBuffer>;

extern "C" fn store_packet(data: *const u8, length: usize, context: usize) -> bool {
    // The API borrows the packet and keeps the test's sender alive during this callback.
    let packet = unsafe { std::slice::from_raw_parts(data, length) };
    let output = unsafe { &*(context as *const PacketOutput) };
    output
        .try_send(PacketBuffer::copy_from_slice(packet))
        .is_ok()
}

extern "C" fn release_output(context: usize) {
    drop(unsafe { Box::from_raw(context as *mut PacketOutput) });
}

fn start_traffic_session(
    target: IpAddr,
    upstream: SocketAddr,
) -> anyhow::Result<(PacketFlowHandle, mpsc::Receiver<PacketBuffer>)> {
    let prefix = if target.is_ipv6() { 128 } else { 32 };
    let config = CString::new(format!(
        r#"- device_name: PacketFlow
  rules:
    - masks: '{target}/{prefix}'
      action: allow
      override_address: '{upstream}'
      client_chain:
        - protocol:
            type: direct
"#
    ))?;
    let (output, input) = mpsc::channel::<PacketBuffer>(16);
    let context = Box::into_raw(Box::new(output)) as usize;
    let handle = unsafe {
        blazecore_start_packet_flow(
            config.as_ptr(),
            Some(accept_socket),
            Some(store_packet),
            Some(release_output),
            context,
        )
    };
    anyhow::ensure!(handle > 1, "could not start the packet-flow service");
    Ok((PacketFlowHandle(handle), input))
}

fn submit(handle: c_long, packet: &[u8]) -> io::Result<()> {
    let descriptor = BlazeCorePacket {
        data: packet.as_ptr(),
        length: packet.len(),
    };
    if unsafe { blazecore_submit_packets(handle, &descriptor, 1) } == 1 {
        Ok(())
    } else {
        Err(io::Error::other(
            "packet-flow service did not accept the packet",
        ))
    }
}

async fn exchange_udp(
    handle: c_long,
    output: &mut mpsc::Receiver<PacketBuffer>,
    echo: UdpSocket,
    source: IpAddr,
    destination: SocketAddr,
) -> io::Result<()> {
    let source = SocketAddr::new(source, 40001);
    submit(
        handle,
        &build_udp_packet(b"udp request", source, destination)?,
    )?;
    let mut bytes = [0; 64];
    let (len, from) = echo.recv_from(&mut bytes).await?;
    assert_eq!(&bytes[..len], b"udp request");
    echo.send_to(b"udp reply", from).await?;
    let packet = output.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
    let expected = build_udp_packet(b"udp reply", destination, source)?;
    assert_eq!(&packet[..], &expected[..]);
    Ok(())
}

async fn exchange_tcp(
    handle: c_long,
    output: &mut mpsc::Receiver<PacketBuffer>,
    echo: TcpListener,
    source: IpAddr,
    destination: SocketAddr,
) -> io::Result<()> {
    let mut stack = PacketStack::new(vec![source], 1500, false, PacketResourceLimits::default())?;
    let client = stack.handle.clone();
    let exchange = async {
        let mut stream = client.connect(destination).await?;
        stream.write_all(b"tcp request").await?;
        stream.shutdown().await?;
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await?;
        assert_eq!(reply, b"tcp reply after FIN");
        Ok(())
    };
    let upstream = async {
        let (mut stream, _) = echo.accept().await?;
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await?;
        assert_eq!(request, b"tcp request");
        stream.write_all(b"tcp reply after FIN").await?;
        stream.shutdown().await
    };
    tokio::select! {
        _exchanged = async { tokio::try_join!(exchange, upstream).map(|_| ()) } => _exchanged,
        _relayed = relay_packets(handle, &mut stack, output) => _relayed,
    }
}

async fn relay_packets(
    handle: c_long,
    stack: &mut PacketStack,
    device_output: &mut mpsc::Receiver<PacketBuffer>,
) -> io::Result<()> {
    let mut output = stack.output.take().expect("TCP stack packet output");
    loop {
        tokio::select! {
            _outgoing = output.recv() => {
                let packet = _outgoing.ok_or(io::ErrorKind::BrokenPipe)?;
                submit(handle, &packet)?;
            }
            _incoming = device_output.recv() => {
                let packet = _incoming.ok_or(io::ErrorKind::BrokenPipe)?;
                stack.input.send(packet).await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                stack.handle.wake.notify();
            }
        }
    }
}
