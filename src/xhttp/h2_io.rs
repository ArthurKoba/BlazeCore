use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

use crate::async_stream::AsyncStream;

pub(super) fn permits_cipher(suite: rustls::SupportedCipherSuite) -> bool {
    use rustls::CipherSuite::*;
    suite.tls13().is_some()
        || matches!(
            suite.suite(),
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                | TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                | TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                | TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        )
}

pub(super) struct TimedIo {
    stream: Box<dyn AsyncStream>,
    last_read: Option<ReadActivity>,
    write_deadline: Option<WriteDeadline>,
}

type ReadActivity = Arc<parking_lot::Mutex<Instant>>;

impl TimedIo {
    pub(super) fn new(
        stream: Box<dyn AsyncStream>,
        ping: Option<(Duration, Duration)>,
        write_timeout: Option<Duration>,
    ) -> (Self, Option<IdlePing>) {
        let idle = ping.map(|(interval, timeout)| IdlePing {
            last_read: Arc::new(parking_lot::Mutex::new(Instant::now())),
            interval,
            timeout,
        });
        let io = Self {
            stream,
            last_read: idle.as_ref().map(|ping| ping.last_read.clone()),
            write_deadline: write_timeout.map(|timeout| WriteDeadline {
                timeout,
                sleep: None,
            }),
        };
        (io, idle)
    }
}

pub(super) struct IdlePing {
    last_read: ReadActivity,
    interval: Duration,
    timeout: Duration,
}

impl IdlePing {
    pub(super) async fn run(schedule: Option<Self>, ping: Option<h2::PingPong>) -> io::Result<()> {
        let (Some(schedule), Some(mut ping)) = (schedule, ping) else {
            return std::future::pending().await;
        };
        loop {
            let deadline = *schedule.last_read.lock() + schedule.interval;
            tokio::time::sleep_until(deadline).await;
            if schedule.last_read.lock().elapsed() < schedule.interval {
                continue;
            }
            tokio::time::timeout(schedule.timeout, ping.ping(h2::Ping::opaque()))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "XHTTP H2 PONG deadline exceeded")
                })?
                .map_err(io::Error::other)?;
        }
    }
}

struct WriteDeadline {
    timeout: Duration,
    sleep: Option<Pin<Box<Sleep>>>,
}

fn write_progress<T>(
    deadline: &mut Option<WriteDeadline>,
    result: Poll<io::Result<T>>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<T>> {
    let Some(deadline) = deadline else {
        return result;
    };
    if result.is_ready() {
        deadline.sleep = None;
        return result;
    }
    let sleep = deadline
        .sleep
        .get_or_insert_with(|| Box::pin(tokio::time::sleep(deadline.timeout)));
    if sleep.as_mut().poll(cx).is_ready() {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "XHTTP H2 write stalled",
        )));
    }
    Poll::Pending
}

impl AsyncRead for TimedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let filled = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if buf.filled().len() > filled
            && let Some(last_read) = &self.last_read
        {
            *last_read.lock() = Instant::now();
        }
        result
    }
}

impl AsyncWrite for TimedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        write_progress(&mut self.write_deadline, result, cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        write_progress(&mut self.write_deadline, result, cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        write_progress(&mut self.write_deadline, result, cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(cx);
        write_progress(&mut self.write_deadline, result, cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(start_paused = true)]
    async fn writes_expire_when_the_peer_stops_reading() {
        let (stream, mut peer) = tokio::io::duplex(1);
        let (mut stream, _) = TimedIo::new(Box::new(stream), None, Some(Duration::from_secs(2)));
        stream.write_all(b"a").await.unwrap();
        let error = stream.write_all(b"b").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(peer.read_u8().await.unwrap(), b'a');
    }
}
