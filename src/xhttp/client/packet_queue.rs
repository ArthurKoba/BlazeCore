use std::{collections::VecDeque, future::Future, io, sync::Arc, time::Duration};

use futures::{StreamExt, stream::FuturesUnordered};
use tokio::{sync::oneshot, time::Instant};

use super::{Lease, PacketWindow};
use crate::{
    resources::{Budget, BudgetPermit},
    xhttp::stream::{Allocation, Event, Reader},
};

pub(super) struct PacketQueue<F> {
    inflight: FuturesUnordered<F>,
    window: PacketWindow,
    idle_lane: Option<Lease>,
    pending: VecDeque<Event>,
    next_post_at: Instant,
    h1_lookahead: bool,
}

impl<F: Future<Output = io::Result<(Lease, u64)>>> PacketQueue<F> {
    pub(super) fn new(lane: Lease, h1_lookahead: bool) -> Self {
        Self {
            inflight: FuturesUnordered::new(),
            window: PacketWindow::default(),
            idle_lane: Some(lane),
            pending: VecDeque::new(),
            next_post_at: Instant::now(),
            h1_lookahead,
        }
    }

    fn acknowledge(&mut self, result: io::Result<(Lease, u64)>) -> io::Result<()> {
        self.idle_lane
            .get_or_insert(self.window.acknowledge(result?));
        Ok(())
    }

    pub(super) async fn event(
        &mut self,
        reader: &mut Reader,
        sequence: u64,
        concurrency: usize,
        pipeline: u64,
    ) -> io::Result<Event> {
        while !self.h1_lookahead
            && (self.inflight.len() >= concurrency || sequence - self.window.next >= pipeline)
        {
            let done = self.inflight.next().await.unwrap();
            self.acknowledge(done)?;
        }
        if let Some(event) = self.pending.pop_front() {
            return Ok(event);
        }
        loop {
            tokio::select! {
                _event = reader.receiver.recv() => return _event.ok_or(io::ErrorKind::BrokenPipe.into()),
                _done = self.inflight.next(), if !self.inflight.is_empty() => self.acknowledge(_done.unwrap())?,
            }
        }
    }

    pub(super) async fn stage(
        &mut self,
        reader: &mut Reader,
        initial: Allocation,
        capacity: usize,
    ) -> io::Result<(Vec<Allocation>, usize)> {
        let mut chunks = Vec::new();
        let mut size = 0;
        let mut event = Some(Event::Allocated(initial));
        while let Some(item) = event {
            match item {
                Event::Allocated(mut data) => {
                    let len = data.len().min(capacity - size);
                    data.split_to(len).retain(&mut chunks);
                    size += len;
                    if data.len() != 0 {
                        self.pending.push_front(Event::Allocated(data));
                        break;
                    }
                }
                Event::Flush(ack) => {
                    let _ = ack.send(());
                }
                barrier => {
                    self.pending.push_front(barrier);
                    break;
                }
            }
            if size == capacity {
                break;
            }
            event = self.stage_next(reader).await?;
        }
        Ok((chunks, size))
    }

    async fn stage_next(&mut self, reader: &mut Reader) -> io::Result<Option<Event>> {
        if let Ok(event) = reader.receiver.try_recv() {
            return Ok(Some(event));
        }
        if Instant::now() >= self.next_post_at && (!self.h1_lookahead || self.inflight.is_empty()) {
            return Ok(None);
        }
        loop {
            tokio::select! {
                biased;
                _done = self.inflight.next(), if !self.inflight.is_empty() => {
                    self.acknowledge(_done.unwrap())?;
                    if Instant::now() >= self.next_post_at { return Ok(None); }
                }
                _ = tokio::time::sleep_until(self.next_post_at),
                    if !self.h1_lookahead || self.inflight.is_empty() => return Ok(None),
                _event = reader.receiver.recv() => return Ok(_event),
            }
        }
    }

    pub(super) async fn pace(&mut self) -> io::Result<()> {
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(self.next_post_at) => return Ok(()),
                _done = self.inflight.next(), if !self.inflight.is_empty() => self.acknowledge(_done.unwrap())?,
            }
        }
    }

    pub(super) async fn request_credit(
        &mut self,
        requests: &Arc<Budget>,
    ) -> io::Result<BudgetPermit> {
        loop {
            let released = requests.released();
            tokio::pin!(released);
            released.as_mut().enable();
            if let Some(permit) = requests.acquire(1) {
                return Ok(permit);
            }
            tokio::select! {
                _ = released => {},
                _done = self.inflight.next(), if !self.inflight.is_empty() => {
                    self.acknowledge(_done.unwrap())?;
                }
            }
        }
    }

    pub(super) async fn byte_credit(
        &mut self,
        bytes: &Arc<Budget>,
        size: usize,
    ) -> io::Result<BudgetPermit> {
        loop {
            if let Some(permit) = bytes.acquire(size) {
                return Ok(permit);
            }
            let done = self
                .inflight
                .next()
                .await
                .ok_or_else(crate::resources::exhausted)?;
            self.acknowledge(done)?;
        }
    }

    pub(super) async fn take_lane(
        &mut self,
        dial: impl Future<Output = io::Result<Lease>>,
    ) -> io::Result<Lease> {
        if let Some(lane) = self.idle_lane.take() {
            return Ok(lane);
        }
        let done = tokio::select! {
            _result = dial => match _result {
                Ok(lane) => return Ok(lane),
                Err(error) => self.inflight.next().await.ok_or(error)?,
            },
            _done = self.inflight.next(), if !self.inflight.is_empty() => _done.unwrap(),
        };
        Ok(self.window.acknowledge(done?))
    }

    pub(super) async fn send(
        &mut self,
        request: F,
        interval: Duration,
        mut uploaded: oneshot::Receiver<()>,
    ) -> io::Result<()> {
        self.next_post_at = Instant::now() + interval;
        self.inflight.push(request);
        loop {
            tokio::select! {
                _result = &mut uploaded => return _result.map_err(|_| io::ErrorKind::BrokenPipe.into()),
                _done = self.inflight.next(), if !self.inflight.is_empty() => self.acknowledge(_done.unwrap())?,
            }
        }
    }

    pub(super) async fn drain(&mut self) -> io::Result<()> {
        while let Some(result) = self.inflight.next().await {
            self.acknowledge(result)?;
        }
        Ok(())
    }

    pub(super) fn take_idle(&mut self) -> Option<Lease> {
        self.idle_lane.take()
    }
}
