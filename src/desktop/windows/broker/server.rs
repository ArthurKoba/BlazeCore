use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use bytes::{Bytes, BytesMut};
use futures::{Sink, Stream, StreamExt};
use tokio::{net::windows::named_pipe::NamedPipeServer, sync::mpsc};
use tokio_util::sync::CancellationToken;

use crate::ip_stack::{
    packet::PacketBuffer,
    packet_io::PacketIo,
    wake::{Wake, WakeReceiver},
};

use super::{
    super::capture::Capture,
    pipe as transport,
    protocol::{self as wire, Open},
};

pub(super) async fn run(
    mut pipe: NamedPipeServer,
    stop: CancellationToken,
    next_pipe: impl Fn() -> io::Result<NamedPipeServer>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _connected = pipe.connect() => _connected?,
        }
        if let Err(error) = serve(&mut pipe, &stop).await {
            log::debug!("Windows TUN client disconnected: {error}");
        }
        if stop.is_cancelled() {
            break;
        }
        // Keep the name bound while replacing the previous client's I/O state.
        pipe = next_pipe()?;
    }
    // Close any client that connected just before the service stopped.
    transport::disconnect(&pipe)
}

async fn serve(pipe: &mut NamedPipeServer, stop: &CancellationToken) -> io::Result<()> {
    let mut pipe = wire::framed(pipe);
    let open = tokio::select! {
        biased;
        _ = stop.cancelled() => return Ok(()),
        _open = wire::timeout(wire::CONTROL_TIMEOUT, read_open(&mut pipe)) => _open?,
    };
    let config = open.validate()?;
    // Join the adapter creation before returning so a stopped service owns no Wintun handles.
    let manage_dns = !open.dns.is_empty();
    let mut capture =
        tokio::task::spawn_blocking(move || Capture::open(config, manage_dns)).await??;
    let mut reader = PacketReader::start(capture.device())?;
    let result = tokio::select! {
        biased;
        _ = stop.cancelled() => Ok(()),
        _result = exchange(&mut pipe, &open, &mut capture, &mut reader.packets) => _result,
    };
    drop(reader);
    let cleanup = capture.deactivate().inspect_err(|error| {
        log::warn!("Failed to release Windows TUN capture: {error}");
    });
    result.and(cleanup)
}

async fn read_open(pipe: &mut wire::Transport<&mut NamedPipeServer>) -> io::Result<Open> {
    let (kind, payload) = wire::parse(wire::read(pipe).await?)?;
    if kind != wire::OPEN {
        return Err(wire::invalid(
            "Expected an open request from the TUN client",
        ));
    }
    serde_json::from_slice(&payload).map_err(io::Error::other)
}

async fn exchange(
    pipe: &mut wire::Transport<&mut NamedPipeServer>,
    open: &Open,
    capture: &mut Capture,
    packets: &mut mpsc::Receiver<io::Result<PacketBuffer>>,
) -> io::Result<()> {
    let index = capture.index().get().to_le_bytes();
    wire::send(pipe, wire::OPENED, &index).await?;
    let (mut output, mut input) = pipe.split();
    let (acknowledge, mut replies) = mpsc::channel(1);
    tokio::select! {
        _result = receive(&mut input, capture, open, acknowledge) => _result,
        _result = transmit(&mut output, &mut replies, packets) => _result,
    }
}

async fn receive(
    input: &mut (impl Stream<Item = io::Result<BytesMut>> + Unpin),
    capture: &mut Capture,
    open: &Open,
    replies: mpsc::Sender<u8>,
) -> io::Result<()> {
    let mut active = false;
    let device = capture.device();
    loop {
        let (kind, payload) = wire::parse(wire::read(input).await?)?;
        if kind == wire::PACKET && wire::valid_packet(&payload, open.mtu) {
            device.send(&payload)?;
            continue;
        }
        if !payload.is_empty() {
            return Err(wire::invalid("Invalid Windows TUN control frame"));
        }
        // A rejected operation ends the lease. Closing the pipe informs the client.
        control(kind, capture, open, &mut active)?;
        replies
            .send(wire::OK)
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
    }
}

async fn transmit(
    output: &mut (impl Sink<Bytes, Error = io::Error> + Unpin),
    replies: &mut mpsc::Receiver<u8>,
    packets: &mut mpsc::Receiver<io::Result<PacketBuffer>>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            biased;
            _reply = replies.recv() => {
                wire::send(output, _reply.ok_or(io::ErrorKind::BrokenPipe)?, &[]).await?;
            }
            _packet = packets.recv() => {
                let packet = _packet.ok_or(io::ErrorKind::BrokenPipe)??;
                wire::send(output, wire::PACKET, &packet).await?;
            }
        }
    }
}

fn control(kind: u8, capture: &mut Capture, open: &Open, active: &mut bool) -> io::Result<()> {
    match kind {
        wire::ACTIVATE if !*active => {
            capture.activate(&open.routes, &open.dns)?;
            *active = true;
        }
        wire::VERIFY if *active => capture.verify_routes()?,
        wire::DEACTIVATE => {
            capture.deactivate()?;
            *active = false;
        }
        _ => {
            return Err(wire::invalid(
                "Invalid Windows TUN command or capture state",
            ));
        }
    }
    Ok(())
}

const PACKET_QUEUE_CAPACITY: usize = 64;

struct PacketReader {
    packets: mpsc::Receiver<io::Result<PacketBuffer>>,
    running: Arc<AtomicBool>,
    wake: Wake,
    thread: Option<thread::JoinHandle<()>>,
}

impl PacketReader {
    fn start(mut device: impl PacketIo) -> io::Result<Self> {
        let (tx, packets) = mpsc::channel(PACKET_QUEUE_CAPACITY);
        let (wake, mut receiver) = Wake::new()?;
        let running = Arc::new(AtomicBool::new(true));
        let live = running.clone();
        let thread = thread::Builder::new()
            .name("blazecore-wintun-read".into())
            .spawn(move || {
                if let Err(error) = read_packets(&mut device, &mut receiver, &live, &tx) {
                    let _ = tx.blocking_send(Err(error));
                }
            })?;
        Ok(Self {
            packets,
            running,
            wake,
            thread: Some(thread),
        })
    }
}

fn read_packets(
    device: &mut impl PacketIo,
    receiver: &mut WakeReceiver,
    running: &AtomicBool,
    sender: &mpsc::Sender<io::Result<PacketBuffer>>,
) -> io::Result<()> {
    while running.load(Ordering::Acquire) {
        if let Some(packet) = device.receive()? {
            if sender.blocking_send(Ok(packet)).is_err() {
                return Ok(());
            }
            continue;
        }
        receiver.drain()?;
        if !running.load(Ordering::Acquire) {
            return Ok(());
        }
        device.wait(receiver, None)?;
    }
    Ok(())
}

impl Drop for PacketReader {
    fn drop(&mut self) {
        self.packets.close();
        self.running.store(false, Ordering::Release);
        self.wake.notify();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests;
