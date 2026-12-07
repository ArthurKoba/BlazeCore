use std::{
    ffi::CString,
    io,
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use super::super::*;
use crate::{
    ffi::{
        common,
        ios::{self, packet_flow::*},
    },
    ip_stack::{packet::PacketBuffer, udp_packet::build_udp_packet},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::timeout,
};

static PROTECTED: AtomicUsize = AtomicUsize::new(0);
static CALLBACK_ERRORS: AtomicUsize = AtomicUsize::new(0);
extern "C" fn protect(_: i32) -> bool {
    PROTECTED.fetch_add(1, Ordering::Relaxed);
    if select_outbound(0, "route", "east") != SelectorStatus::Busy {
        CALLBACK_ERRORS.fetch_add(1, Ordering::Relaxed);
    }
    true
}
extern "C" fn write(data: *const u8, length: usize, context: usize) -> bool {
    let tx = unsafe { &*(context as *const mpsc::Sender<PacketBuffer>) };
    tx.try_send(PacketBuffer::copy_from_slice(unsafe {
        std::slice::from_raw_parts(data, length)
    }))
    .is_ok()
}
extern "C" fn release(context: usize) {
    drop(unsafe { Box::from_raw(context as *mut mpsc::Sender<PacketBuffer>) });
}

struct Session(c_long);
impl Drop for Session {
    fn drop(&mut self) {
        ios::blazecore_stop(self.0);
    }
}

fn start(config: &str) -> (Session, mpsc::Receiver<PacketBuffer>) {
    let config = CString::new(config).unwrap();
    let (tx, rx) = mpsc::channel::<PacketBuffer>(32);
    let id = unsafe {
        blazecore_start_packet_flow(
            config.as_ptr(),
            Some(protect),
            Some(write),
            Some(release),
            Box::into_raw(Box::new(tx)) as usize,
        )
    };
    assert!(id > 0);
    (Session(id), rx)
}

async fn egress(label: u8) -> io::Result<(SocketAddr, tokio_util::task::AbortOnDropHandle<()>)> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let address = tcp.local_addr()?;
    let udp = UdpSocket::bind(address).await?;
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        let mut bytes = [0; 2048];
        loop {
            tokio::select! {
                _accepted = tcp.accept() => {
                    let (mut socket, _) = _accepted.unwrap();
                    tasks.spawn(async move {
                        let mut bytes = [0; 2048];
                        while let Ok(n) = socket.read(&mut bytes).await {
                            if n == 0 { break; }
                            socket.write_all(&[label]).await?;
                            socket.write_all(&bytes[..n]).await?;
                        }
                        io::Result::Ok(())
                    });
                }
                _received = udp.recv_from(&mut bytes) => {
                    let (n, peer) = _received.unwrap();
                    udp.send_to(&[&[label], &bytes[..n]].concat(), peer).await.unwrap();
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    Ok((address, tokio_util::task::AbortOnDropHandle::new(task)))
}

fn config(
    entry: SocketAddr,
    east: SocketAddr,
    west: SocketAddr,
    endpoints: [SocketAddr; 2],
) -> String {
    let protocol = serde_json::json!({
        "type":"vless", "user_id":"550e8400-e29b-41d4-a716-446655440000"
    });
    let mut values = vec![
        serde_json::json!({"client_group":"route", "type":"selector", "default":"east", "client_chains":[
            {"chain":[{"name":"east", "address":endpoints[0], "protocol":protocol}]},
            {"chain":[{"name":"west", "address":endpoints[1], "protocol":protocol}]}
        ]}),
        serde_json::json!({"device_name":"SelectorPackets", "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":"route"}]}),
        serde_json::json!({"address":entry,"protocol":{"type":"socks","udp_enabled":true},
            "rules":[{"mask":"0.0.0.0/0","action":"allow","client_chain":"route"}]}),
    ];
    for (address, destination) in endpoints.into_iter().zip([east, west]) {
        values.push(serde_json::json!({"address":address, "protocol":protocol,
            "rules":[{"mask":"0.0.0.0/0","action":"allow","override_address":destination,"client_chain":"direct"}]}));
    }
    serde_json::to_string(&values).unwrap()
}

async fn tcp(entry: SocketAddr) -> io::Result<TcpStream> {
    blazecore_test_support::xray::connect(entry, "198.51.100.80:80".parse().unwrap()).await
}

async fn echo(stream: &mut TcpStream, label: u8) -> io::Result<()> {
    stream.write_all(b"tcp").await?;
    let mut bytes = [0; 4];
    stream.read_exact(&mut bytes).await?;
    assert_eq!(bytes, [label, b't', b'c', b'p']);
    Ok(())
}

async fn udp(
    handle: c_long,
    output: &mut mpsc::Receiver<PacketBuffer>,
    port: u16,
    label: u8,
) -> io::Result<()> {
    let source = SocketAddr::from(([192, 0, 2, 20], port));
    let target = "198.51.100.80:80".parse().unwrap();
    let bytes = build_udp_packet(b"udp", source, target)?;
    let packet = BlazeCorePacket {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    assert_eq!(unsafe { blazecore_submit_packets(handle, &packet, 1) }, 1);
    let reply = output.recv().await.unwrap();
    let expected = build_udp_packet(&[label, b'u', b'd', b'p'], target, source)?;
    assert_eq!(&reply[..], &expected[..]);
    Ok(())
}

#[test]
fn embedded_selector_preserves_live_tcp_udp_and_rejects_previous_session() -> anyhow::Result<()> {
    const NAME: &str = "ffi::selection::tests::traffic::embedded_selector_preserves_live_tcp_udp_and_rejects_previous_session";
    const CHILD: &str = "BLAZECORE_SELECTOR_TRAFFIC_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(NAME, CHILD, "1");
        return Ok(());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let (east, _east) = runtime.block_on(egress(b'E'))?;
    let (west, _west) = runtime.block_on(egress(b'W'))?;
    let reservations: Vec<_> = (0..3)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let ports: Vec<_> = reservations
        .iter()
        .map(|s| s.local_addr().unwrap())
        .collect();
    let yaml = config(ports[0], east, west, [ports[1], ports[2]]);
    drop(reservations);
    let (first, mut output) = start(&yaml);
    let entry = ports[0];
    let mut retained = runtime.block_on(async {
        timeout(Duration::from_secs(10), async {
            blazecore_test_support::xray::wait_socks(entry).await?;
            let mut stream = tcp(entry).await?;
            echo(&mut stream, b'E').await?;
            udp(first.0, &mut output, 40001, b'E').await?;
            io::Result::Ok(stream)
        })
        .await
    })??;
    let active_id = first.0;
    let status = runtime.block_on(async {
        tokio::task::spawn_blocking(move || select_outbound(active_id, "route", "west")).await
    })?;
    assert_eq!(status, SelectorStatus::Applied);
    runtime.block_on(async {
        timeout(Duration::from_secs(10), async {
            echo(&mut retained, b'E').await?;
            echo(&mut tcp(entry).await?, b'W').await?;
            udp(first.0, &mut output, 40001, b'E').await?;
            udp(first.0, &mut output, 40002, b'W').await?;
            io::Result::Ok(())
        })
        .await
    })??;
    assert!(PROTECTED.load(Ordering::Relaxed) > 0);
    assert_eq!(CALLBACK_ERRORS.load(Ordering::Relaxed), 0);
    let old_id = first.0;
    drop(first);
    assert!(output.is_closed());
    assert_eq!(
        select_outbound(old_id, "route", "east"),
        SelectorStatus::NotRunning
    );
    for port in &ports {
        drop(std::net::TcpListener::bind(port)?);
    }

    let (second, _output) = start(&yaml);
    assert!(second.0 > old_id);
    ios::blazecore_stop(old_id);
    assert_eq!(
        select_outbound(old_id, "route", "west"),
        SelectorStatus::NotRunning
    );
    runtime.block_on(async {
        timeout(Duration::from_secs(10), async {
            blazecore_test_support::xray::wait_socks(entry).await?;
            echo(&mut tcp(entry).await?, b'E').await
        })
        .await
    })??;
    drop(second);
    assert!(!common::is_service_running());
    let (peer, fd) = std::os::unix::net::UnixStream::pair()?;
    let start = common::ServiceStart::acquire().unwrap();
    let third = start.start(
        yaml,
        common::TunnelSource::AttachedFd(fd.into()),
        Arc::new(crate::tun::FnSocketProtector::new(|_| Ok(()))),
        None,
    )?;
    assert!(third > old_id);
    assert_eq!(
        select_outbound(old_id, "route", "west"),
        SelectorStatus::NotRunning
    );
    runtime.block_on(async {
        timeout(Duration::from_secs(10), async {
            blazecore_test_support::xray::wait_socks(entry).await?;
            echo(&mut tcp(entry).await?, b'E').await
        })
        .await
    })??;
    assert_eq!(
        select_outbound(third, "route", "west"),
        SelectorStatus::Applied
    );
    ios::blazecore_stop(old_id);
    assert!(common::is_service_running());
    ios::blazecore_stop(third);
    drop(peer);
    for port in ports {
        drop(std::net::TcpListener::bind(port)?);
    }
    Ok(())
}
