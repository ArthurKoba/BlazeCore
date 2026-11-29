use bytes::{Bytes, BytesMut};
use futures::{Sink, Stream, StreamExt};
use parking_lot::Mutex;
use std::{
    io,
    num::{NonZeroU16, NonZeroU32},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::windows::named_pipe::NamedPipeClient,
    sync::{mpsc, oneshot},
};
use tokio_util::task::AbortOnDropHandle;

use crate::ip_stack::{
    packet::PacketBuffer,
    packet_io::PacketIo,
    wake::{Wake, WakeReceiver},
};

use super::{
    super::spec::Spec,
    pipe,
    protocol::{self as wire, Open},
    service,
};

type Reply = oneshot::Sender<io::Result<()>>;

pub(in crate::desktop::windows) struct Client {
    index: NonZeroU32,
    device: Device,
    commands: mpsc::Sender<(u8, Reply)>,
    _task: AbortOnDropHandle<()>,
}

impl Client {
    pub(in crate::desktop::windows) async fn connect(spec: &Spec) -> io::Result<Option<Self>> {
        let Some(pid) = tokio::task::spawn_blocking(service::running_pid).await?? else {
            return Ok(None);
        };
        let pipe = pipe::open_when_idle(pipe::NAME).await?;
        service::verify_peer(&pipe, pid)?;
        let mut pipe = wire::framed(pipe);
        let open = serde_json::to_vec(&Open::from(spec)).map_err(io::Error::other)?;
        wire::send(&mut pipe, wire::OPEN, &open).await?;
        let index = wire::timeout(wire::CONTROL_TIMEOUT, read_index(&mut pipe)).await?;
        Self::with_pipe(pipe, index, spec.device.mtu()).map(Some)
    }

    fn with_pipe(
        pipe: wire::Transport<NamedPipeClient>,
        index: NonZeroU32,
        mtu: u16,
    ) -> io::Result<Self> {
        let (commands, command_rx) = mpsc::channel(1);
        let (sender, input) = mpsc::channel(64);
        let (output, outgoing) = mpsc::channel(64);
        let (wake, ready) = Wake::new()?;
        let device = Device {
            mtu,
            input: Arc::new(Mutex::new(Input {
                packets: input,
                event: ready,
            })),
            output,
            wake: wake.clone(),
        };
        let incoming = Incoming {
            sender: Some(sender),
            wake,
        };
        let task = tokio::spawn(async move {
            if let Err(error) = exchange(pipe, incoming, outgoing, command_rx, mtu).await {
                log::debug!("Windows TUN service connection ended: {error}");
            }
        });
        Ok(Self {
            index,
            device,
            commands,
            _task: AbortOnDropHandle::new(task),
        })
    }

    pub(in crate::desktop::windows) fn index(&self) -> NonZeroU32 {
        self.index
    }

    pub(in crate::desktop::windows) fn device(&self) -> Device {
        self.device.clone()
    }

    async fn command(&self, kind: u8) -> io::Result<()> {
        let (reply, result) = oneshot::channel();
        wire::timeout(wire::CONTROL_TIMEOUT, async {
            self.commands
                .send((kind, reply))
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            result.await.map_err(|_| io::ErrorKind::BrokenPipe)?
        })
        .await
    }

    pub(in crate::desktop::windows) async fn activate(&self) -> io::Result<()> {
        self.command(wire::ACTIVATE).await
    }

    pub(in crate::desktop::windows) async fn verify(&self) -> io::Result<()> {
        self.command(wire::VERIFY).await
    }

    pub(in crate::desktop::windows) async fn deactivate(&self) -> io::Result<()> {
        self.command(wire::DEACTIVATE).await
    }
}

async fn read_index(pipe: &mut wire::Transport<NamedPipeClient>) -> io::Result<NonZeroU32> {
    let (kind, payload) = wire::parse(wire::read(pipe).await?)?;
    let bytes = payload
        .as_ref()
        .try_into()
        .map_err(|_| wire::invalid("Invalid capture interface index"))?;
    if kind != wire::OPENED {
        return Err(wire::invalid(
            "Windows TUN service did not return an adapter",
        ));
    }
    NonZeroU32::new(u32::from_le_bytes(bytes))
        .ok_or_else(|| wire::invalid("Windows capture interface index is zero"))
}

async fn exchange(
    pipe: wire::Transport<NamedPipeClient>,
    incoming: Incoming,
    mut outgoing: mpsc::Receiver<PacketBuffer>,
    mut commands: mpsc::Receiver<(u8, Reply)>,
    mtu: u16,
) -> io::Result<()> {
    let (mut output, mut input) = pipe.split();
    let (control, mut requests) = mpsc::channel(1);
    tokio::select! {
        _result = receive(&mut input, incoming, &mut commands, control, mtu) => _result,
        _result = transmit(&mut output, &mut requests, &mut outgoing) => _result,
    }
}

async fn receive(
    input: &mut (impl Stream<Item = io::Result<BytesMut>> + Unpin),
    incoming: Incoming,
    commands: &mut mpsc::Receiver<(u8, Reply)>,
    control: mpsc::Sender<u8>,
    mtu: u16,
) -> io::Result<()> {
    let mut pending = None;
    loop {
        tokio::select! {
            biased;
            _command = commands.recv(), if pending.is_none() => {
                let Some((kind, reply)) = _command else { return Ok(()) };
                pending = Some(reply);
                control.send(kind).await.map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            _frame = wire::read(input) => receive_frame(_frame?, &incoming, &mut pending, mtu)?,
        }
    }
}

async fn transmit(
    output: &mut (impl Sink<Bytes, Error = io::Error> + Unpin),
    requests: &mut mpsc::Receiver<u8>,
    packets: &mut mpsc::Receiver<PacketBuffer>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            biased;
            _request = requests.recv() => {
                let Some(kind) = _request else { return Ok(()) };
                wire::send(output, kind, &[]).await?;
            }
            _packet = packets.recv() => {
                let Some(packet) = _packet else { return Ok(()) };
                wire::send(output, wire::PACKET, &packet).await?;
            }
        }
    }
}

fn receive_frame(
    frame: BytesMut,
    incoming: &Incoming,
    pending: &mut Option<Reply>,
    mtu: u16,
) -> io::Result<()> {
    let (kind, payload) = wire::parse(frame)?;
    match kind {
        wire::PACKET if wire::valid_packet(&payload, mtu) => incoming.packet(&payload),
        wire::OK if payload.is_empty() => complete(pending, Ok(())),
        _ => Err(wire::invalid("Invalid TUN service response")),
    }
}

fn complete(pending: &mut Option<Reply>, result: io::Result<()>) -> io::Result<()> {
    let sender = pending
        .take()
        .ok_or_else(|| wire::invalid("Unsolicited TUN service reply"))?;
    let _ = sender.send(result);
    Ok(())
}

struct Incoming {
    sender: Option<mpsc::Sender<PacketBuffer>>,
    wake: Wake,
}

impl Incoming {
    fn packet(&self, packet: &[u8]) -> io::Result<()> {
        let sender = self.sender.as_ref().unwrap();
        match sender.try_reserve() {
            Ok(permit) => {
                permit.send(PacketBuffer::copy_from_slice(packet));
                self.wake.notify();
            }
            Err(mpsc::error::TrySendError::Full(())) => {}
            Err(mpsc::error::TrySendError::Closed(())) => {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
        Ok(())
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        self.sender.take();
        self.wake.notify();
    }
}

struct Input {
    packets: mpsc::Receiver<PacketBuffer>,
    event: WakeReceiver,
}

#[derive(Clone)]
pub(crate) struct Device {
    mtu: u16,
    input: Arc<Mutex<Input>>,
    output: mpsc::Sender<PacketBuffer>,
    wake: Wake,
}

impl Device {
    fn send(&self, packet: &[u8]) -> io::Result<bool> {
        if !wire::valid_packet(packet, self.mtu) {
            return Ok(false);
        }
        match self.output.try_reserve() {
            Ok(permit) => {
                permit.send(PacketBuffer::copy_from_slice(packet));
                Ok(true)
            }
            Err(mpsc::error::TrySendError::Full(())) => Ok(false),
            Err(mpsc::error::TrySendError::Closed(())) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}

impl PacketIo for Device {
    fn receive(&mut self) -> io::Result<Option<PacketBuffer>> {
        let mut input = self.input.lock();
        let result = match input.packets.try_recv() {
            Err(mpsc::error::TryRecvError::Empty) => {
                // Recheck after clearing the event to catch a concurrent enqueue.
                input.event.drain()?;
                input.packets.try_recv()
            }
            result => result,
        };
        match result {
            Ok(packet) => Ok(Some(packet)),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        self.send(packet).map(|_| ())
    }

    fn send_stack(&self, packet: &mut [u8], _segment_size: Option<NonZeroU16>) -> io::Result<bool> {
        self.send(packet)
    }

    fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize> {
        None
    }

    fn wait(&self, wake: &WakeReceiver, delay: Option<Duration>) -> io::Result<bool> {
        // The stack can end a batch while the queue still holds packets.
        if !self.input.lock().packets.is_empty() {
            return Ok(true);
        }
        wake.wait_with(self.wake.as_handle(), delay)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::ResolvedConfig,
        desktop::windows::{
            WindowsTunDevice,
            tests::{SERVICE_TARGET, service_configs},
        },
        ip_stack::{
            driver::PacketStack,
            udp_packet::{build_udp_packet, parse_udp_packet},
        },
        resolver::NativeResolver,
        resources::PacketResourceLimits,
    };
    use std::net::SocketAddr;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{
            TcpListener, UdpSocket,
            windows::named_pipe::{NamedPipeServer, ServerOptions},
        },
        time::timeout,
    };

    const TEST_LIMIT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn service_device_forwards_udp_through_tun_and_stops_after_disconnect()
    -> anyhow::Result<()> {
        let echo = UdpSocket::bind("127.0.0.1:0").await?;
        let (_client, server, relay) = start_pipe_tun("udp", echo.local_addr()?).await?;
        timeout(TEST_LIMIT, forward_udp(server, echo)).await??;
        expect_pipe_disconnect(relay).await
    }

    #[tokio::test]
    async fn service_device_forwards_tcp_half_close_through_tun() -> anyhow::Result<()> {
        let echo = TcpListener::bind("127.0.0.1:0").await?;
        let (_client, server, relay) = start_pipe_tun("tcp", echo.local_addr()?).await?;
        timeout(TEST_LIMIT, forward_tcp(server, echo)).await??;
        expect_pipe_disconnect(relay).await
    }

    async fn start_pipe_tun(
        label: &str,
        echo: SocketAddr,
    ) -> anyhow::Result<(Client, NamedPipeServer, AbortOnDropHandle<io::Result<()>>)> {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let configs = service_configs(echo)?;
        let config = crate::config::compile_configs(configs)
            .await?
            .configs
            .remove(0);
        let ResolvedConfig::TunServer(tun) = config else {
            anyhow::bail!("expected a managed TUN profile");
        };
        let name = format!(
            r"\\.\pipe\BlazeCore.Tun.StackTest.{label}.{}",
            std::process::id()
        );
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)?;
        let pipe = pipe::open_when_idle(&name).await?;
        let client = Client::with_pipe(wire::framed(pipe), NonZeroU32::MIN, tun.mtu)?;
        let relay = AbortOnDropHandle::new(
            timeout(
                TEST_LIMIT,
                WindowsTunDevice::Service(client.device()).start(
                    tun,
                    Arc::new(NativeResolver::new()),
                    &resources,
                ),
            )
            .await??,
        );
        Ok((client, server, relay))
    }

    async fn expect_pipe_disconnect(
        relay: AbortOnDropHandle<io::Result<()>>,
    ) -> anyhow::Result<()> {
        let error = timeout(TEST_LIMIT, relay).await??.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        Ok(())
    }

    async fn forward_tcp(server: NamedPipeServer, echo: TcpListener) -> io::Result<()> {
        server.connect().await?;
        let mut stack = PacketStack::new(
            vec!["192.0.2.201".parse().unwrap()],
            1500,
            false,
            PacketResourceLimits::default(),
        )?;
        let client = stack.handle.clone();
        let exchange = async {
            let mut app = client
                .connect(SocketAddr::from((SERVICE_TARGET, 40001)))
                .await?;
            app.write_all(b"request").await?;
            app.shutdown().await?;
            let mut reply = Vec::new();
            app.read_to_end(&mut reply).await?;
            assert_eq!(reply, b"reply after FIN");
            Ok(())
        };
        let upstream = async {
            let (mut stream, _) = echo.accept().await?;
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await?;
            assert_eq!(request, b"request");
            stream.write_all(b"reply after FIN").await?;
            stream.shutdown().await
        };
        tokio::select! {
            _result = async { tokio::try_join!(exchange, upstream).map(|_| ()) } => _result,
            _result = relay_tcp_packets(&mut stack, wire::framed(server)) => _result,
        }
    }

    async fn relay_tcp_packets(
        stack: &mut PacketStack,
        mut pipe: wire::Transport<NamedPipeServer>,
    ) -> io::Result<()> {
        let mut output = stack.output.take().expect("packet output");
        loop {
            tokio::select! {
                _packet = output.recv() => {
                    let packet = _packet.ok_or(io::ErrorKind::BrokenPipe)?;
                    wire::send(&mut pipe, wire::PACKET, &packet).await?;
                }
                _frame = wire::read(&mut pipe) => {
                    let (kind, packet) = wire::parse(_frame?)?;
                    if kind != wire::PACKET {
                        return Err(wire::invalid("expected TCP packet frame"));
                    }
                    let packet = PacketBuffer::copy_from_slice(&packet);
                    stack.input.send(packet).await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                    stack.handle.wake.notify();
                }
            }
        }
    }

    async fn forward_udp(server: NamedPipeServer, echo: UdpSocket) -> anyhow::Result<()> {
        server.connect().await?;
        let mut pipe = wire::framed(server);
        let source = "192.0.2.201:40000".parse()?;
        let destination = SocketAddr::from((SERVICE_TARGET, 40001));
        let request = build_udp_packet(b"request", source, destination)?;
        wire::send(&mut pipe, wire::PACKET, &request).await?;

        let mut payload = [0; 64];
        let (length, sender) = echo.recv_from(&mut payload).await?;
        assert_eq!(&payload[..length], b"request");
        echo.send_to(b"reply", sender).await?;

        let (kind, packet) = wire::parse(wire::read(&mut pipe).await?)?;
        assert_eq!(kind, wire::PACKET);
        let (payload, actual_source, actual_destination) =
            parse_udp_packet(PacketBuffer::copy_from_slice(&packet)).expect("valid TUN UDP reply");
        assert_eq!(&*payload, b"reply");
        assert_eq!((actual_source, actual_destination), (destination, source));
        Ok(())
    }

    #[tokio::test]
    async fn pipe_relays_commands_and_packets_and_signals_disconnect() {
        let name = format!(r"\\.\pipe\BlazeCore.Tun.Test.{}", std::process::id());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .unwrap();
        let pipe = pipe::open_when_idle(&name).await.unwrap();
        service::verify_peer(&pipe, std::process::id()).unwrap();
        assert_eq!(
            service::verify_peer(&pipe, 0).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
        );
        let mut packet = [0; 20];
        packet[0] = 0x45;
        let runtime = tokio::spawn(echo_service(server, packet));
        let client = Client::with_pipe(wire::framed(pipe), NonZeroU32::MIN, 1400).unwrap();
        let mut device = client.device();
        client.activate().await.unwrap();
        device.send_ip(&packet).unwrap();
        let (_, ready) = Wake::new().unwrap();
        let (mut device, ready) = tokio::task::spawn_blocking(move || {
            assert!(device.wait(&ready, Some(Duration::from_secs(3))).unwrap());
            assert_eq!(&*device.receive().unwrap().unwrap(), &packet);
            assert!(device.receive().unwrap().is_none());
            (device, ready)
        })
        .await
        .unwrap();
        client.deactivate().await.unwrap();
        runtime.await.unwrap().unwrap();
        tokio::task::spawn_blocking(move || {
            assert!(device.wait(&ready, Some(Duration::from_secs(3))).unwrap());
            assert_eq!(
                device.receive().unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
        })
        .await
        .unwrap();
    }

    async fn echo_service(
        server: tokio::net::windows::named_pipe::NamedPipeServer,
        packet: [u8; 20],
    ) -> io::Result<()> {
        server.connect().await?;
        let mut pipe = wire::framed(server);
        for expected in [wire::ACTIVATE, wire::PACKET, wire::DEACTIVATE] {
            let (frame, bytes) = wire::parse(wire::read(&mut pipe).await?)?;
            assert_eq!(frame, expected);
            if frame == wire::PACKET {
                assert_eq!(bytes.as_ref(), &packet);
                wire::send(&mut pipe, wire::PACKET, &packet).await?;
            } else {
                assert!(bytes.is_empty());
                wire::send(&mut pipe, wire::OK, &[]).await?;
            }
        }
        Ok(())
    }
}
