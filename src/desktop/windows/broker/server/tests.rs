use std::{num::NonZeroU16, sync::mpsc as sync_mpsc, time::Duration};

use tokio::{io::AsyncWriteExt, net::windows::named_pipe::ServerOptions, time::timeout};

use super::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn a_stopping_service_closes_the_listener_without_a_client() -> io::Result<()> {
    let name = format!(
        r"\\.\pipe\BlazeCore.Tun.ServerIdleTest.{}",
        std::process::id()
    );
    let server = ServerOptions::new().create(&name)?;
    let stop = CancellationToken::new();
    stop.cancel();
    run(server, stop, || {
        panic!("stopping service opened another listener")
    })
    .await
}

#[tokio::test]
async fn abandoned_pipe_clients_do_not_stop_the_service() -> io::Result<()> {
    let name = format!(r"\\.\pipe\BlazeCore.Tun.ServerTest.{}", std::process::id());
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)?;
    drop(transport::open_when_idle(&name).await?);
    let stop = CancellationToken::new();
    let serving =
        tokio_util::task::AbortOnDropHandle::new(tokio::spawn(run(server, stop.clone(), {
            let name = name.clone();
            move || ServerOptions::new().create(&name)
        })));

    let mut partial = wire::timeout(TEST_TIMEOUT, transport::open_when_idle(&name)).await?;
    partial.write_all(&[5, 0, wire::OPEN]).await?;
    drop(partial);

    let next = wire::timeout(TEST_TIMEOUT, transport::open_when_idle(&name)).await?;
    let mut next = wire::framed(next);
    wire::send(&mut next, wire::VERIFY, &[]).await?;
    timeout(TEST_TIMEOUT, wire::read(&mut next))
        .await
        .map_err(|_| io::Error::other("replacement pipe did not reject a command before OPEN"))?
        .expect_err("the server accepted a command before OPEN");

    let idle = wire::timeout(TEST_TIMEOUT, transport::open_when_idle(&name)).await?;
    stop.cancel();
    timeout(TEST_TIMEOUT, serving)
        .await
        .map_err(|_| io::Error::other("pipe server did not stop"))???;
    timeout(TEST_TIMEOUT, wire::read(&mut wire::framed(idle)))
        .await
        .map_err(|_| io::Error::other("idle client did not observe service shutdown"))?
        .expect_err("the stopping service sent an unexpected frame");
    Ok(())
}

struct TestDevice {
    fill: bool,
    reads: usize,
    entered: sync_mpsc::Sender<()>,
}

impl PacketIo for TestDevice {
    fn receive(&mut self) -> io::Result<Option<PacketBuffer>> {
        if !self.fill {
            return Ok(None);
        }
        self.reads += 1;
        if self.reads == PACKET_QUEUE_CAPACITY + 1 {
            let _ = self.entered.send(());
        }
        Ok(Some(PacketBuffer::copy_from_slice(&[0x45; 20])))
    }

    fn send_ip(&self, _: &[u8]) -> io::Result<()> {
        unreachable!("the service reader does not send packets")
    }

    fn send_stack(&self, _: &mut [u8], _: Option<NonZeroU16>) -> io::Result<bool> {
        unreachable!("the service reader does not send packets")
    }

    fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize> {
        None
    }

    fn wait(&self, wake: &WakeReceiver, delay: Option<Duration>) -> io::Result<bool> {
        let _ = self.entered.send(());
        wake.wait(-1, delay)
    }
}

#[test]
fn dropping_the_reader_unblocks_a_full_queue_and_an_idle_device() {
    for fill in [false, true] {
        let (entered, ready) = sync_mpsc::channel();
        let reader = PacketReader::start(TestDevice {
            fill,
            reads: 0,
            entered,
        })
        .unwrap();
        ready.recv_timeout(TEST_TIMEOUT).unwrap();
        assert_eq!(
            reader.packets.len(),
            if fill { PACKET_QUEUE_CAPACITY } else { 0 }
        );

        let (done, stopped) = sync_mpsc::channel();
        let close = thread::spawn(move || {
            drop(reader);
            let _ = done.send(());
        });
        stopped.recv_timeout(TEST_TIMEOUT).unwrap();
        close.join().unwrap();
    }
}
