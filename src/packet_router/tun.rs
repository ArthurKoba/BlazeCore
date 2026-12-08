//! Bounded portable IP packet pump over the platform-owned PacketIo contract.

use super::PortHandle;
use crate::ip_stack::{
    packet_io::PacketIo,
    wake::{Wake, WakeReceiver},
};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};
use tokio::sync::oneshot;

pub(crate) async fn run(
    mut device: impl PacketIo,
    handle: PortHandle,
    (wake, mut receive): (Wake, WakeReceiver),
    mut shutdown: oneshot::Receiver<()>,
    ready: &mut Option<oneshot::Sender<io::Result<()>>>,
) -> io::Result<()> {
    let mut attachment = handle.attach(wake.clone())?;
    let running = Arc::new(AtomicBool::new(true));
    let active = running.clone();
    let worker_wake = wake.clone();
    let (completed, mut completion) = oneshot::channel();
    let worker = thread::Builder::new()
        .name("blazecore-packet-tun".into())
        .spawn(move || {
            let result = pump(&mut device, &mut attachment, &mut receive, &active);
            active.store(false, Ordering::Relaxed);
            worker_wake.notify();
            let _ = completed.send(result);
        })?;
    let worker = Worker {
        running,
        wake,
        thread: Some(worker),
    };
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(()));
    }
    let result = tokio::select! { biased; _ = &mut shutdown => Ok(()), _completion = &mut completion => _completion.map_err(io::Error::other)?, };
    drop(worker);
    result
}

fn pump(
    device: &mut impl PacketIo,
    attachment: &mut super::runtime::Attachment,
    wake: &mut WakeReceiver,
    running: &AtomicBool,
) -> io::Result<()> {
    while running.load(Ordering::Relaxed) {
        wake.drain()?;
        if attachment.input.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "raw IP router stopped",
            ));
        }
        let progress = receive_batch(device, attachment)? | send_batch(device, attachment)?;
        if !progress {
            let _ = device.wait(wake, None)?;
        }
    }
    Ok(())
}

fn receive_batch(
    device: &mut impl PacketIo,
    attachment: &super::runtime::Attachment,
) -> io::Result<bool> {
    let mut progress = false;
    for _ in 0..32 {
        let Some(packet) = device.receive()? else {
            break;
        };
        progress = true;
        let Some(packet) = packet.reserve(&attachment.budget) else {
            attachment.drops.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        match attachment.input.try_send(packet) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                attachment.drops.fetch_add(1, Ordering::Relaxed);
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
    }
    Ok(progress)
}

fn send_batch(
    device: &impl PacketIo,
    attachment: &mut super::runtime::Attachment,
) -> io::Result<bool> {
    let mut progress = false;
    for _ in 0..32 {
        match attachment.output.try_recv() {
            Ok(mut packet) => {
                progress = true;
                if !device.send_stack(&mut packet, None)? {
                    attachment.drops.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
    }
    Ok(progress)
}

struct Worker {
    running: Arc<AtomicBool>,
    wake: Wake,
    thread: Option<thread::JoinHandle<()>>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        self.wake.notify();
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}
