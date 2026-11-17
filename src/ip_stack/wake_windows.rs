use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr,
    sync::Arc,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects},
};

#[derive(Clone)]
pub(crate) struct Wake(Arc<OwnedHandle>);

pub(crate) struct WakeReceiver {
    wake: Wake,
}

impl Wake {
    pub fn new() -> io::Result<(Self, WakeReceiver)> {
        // A manual-reset event coalesces notifications until the stack drains work.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let wake = Self(Arc::new(unsafe { OwnedHandle::from_raw_handle(event) }));
        let receiver = WakeReceiver { wake: wake.clone() };
        Ok((wake, receiver))
    }

    pub fn notify(&self) {
        unsafe { SetEvent(self.0.as_raw_handle()) };
    }

    pub(crate) fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl WakeReceiver {
    /// Acknowledge notifications before the caller consumes shared work.
    pub fn drain(&mut self) -> io::Result<()> {
        if unsafe { ResetEvent(self.wake.0.as_raw_handle()) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn wait(&self, tun_fd: i32, delay: Option<Duration>) -> io::Result<bool> {
        debug_assert_eq!(tun_fd, -1);
        self.wait_for_handles(&[self.wake.0.as_raw_handle()], delay)
    }

    pub(crate) fn wait_with(
        &self,
        read: BorrowedHandle<'_>,
        delay: Option<Duration>,
    ) -> io::Result<bool> {
        self.wait_for_handles(&[self.wake.0.as_raw_handle(), read.as_raw_handle()], delay)
    }

    fn wait_for_handles(&self, handles: &[HANDLE], delay: Option<Duration>) -> io::Result<bool> {
        let Some(delay) = delay else {
            return wait_once(handles, INFINITE);
        };
        let started = Instant::now();
        let mut remaining = delay;
        loop {
            let timeout = remaining
                .as_nanos()
                .div_ceil(1_000_000)
                .min(u128::from(INFINITE - 1)) as u32;
            if wait_once(handles, timeout)? {
                return Ok(true);
            }
            // A millisecond wait can expire before the stack's monotonic deadline.
            remaining = delay.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Ok(false);
            }
        }
    }
}

fn wait_once(handles: &[HANDLE], timeout: u32) -> io::Result<bool> {
    let count = handles.len() as u32;
    // The owner of each handle is kept alive by its borrow for this wait.
    match unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, timeout) } {
        WAIT_TIMEOUT => Ok(false),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        index if (WAIT_OBJECT_0..WAIT_OBJECT_0 + count).contains(&index) => Ok(true),
        _ => Err(io::Error::other("unexpected Windows event wait result")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_stack::test_gate::TestGate;
    use std::{os::windows::io::AsHandle, sync::mpsc, thread};

    #[test]
    fn waiting_for_a_packet_event_also_handles_stack_wakeups() {
        let (wake, mut receiver) = Wake::new().unwrap();
        let (packets, mut packet_events) = Wake::new().unwrap();
        let ready = |receiver: &WakeReceiver| {
            receiver
                .wait_with(packets.0.as_handle(), Some(Duration::ZERO))
                .unwrap()
        };
        assert!(!ready(&receiver));
        packets.notify();
        assert!(ready(&receiver));
        packet_events.drain().unwrap();
        wake.notify();
        assert!(ready(&receiver));
        receiver.drain().unwrap();
        assert!(!ready(&receiver));
    }

    #[test]
    fn pending_notifications_coalesce_and_drain() {
        let (wake, mut receiver) = Wake::new().unwrap();
        for _ in 0..10_000 {
            wake.notify();
        }
        assert!(receiver.wait(-1, Some(Duration::ZERO)).unwrap());
        receiver.drain().unwrap();
        assert!(!receiver.wait(-1, Some(Duration::ZERO)).unwrap());
        wake.notify();
        assert!(receiver.wait(-1, Some(Duration::ZERO)).unwrap());
    }

    #[test]
    fn finite_wait_reaches_the_poll_deadline() {
        let (_, receiver) = Wake::new().unwrap();
        let delay = Duration::from_millis(10);
        let started = Instant::now();
        assert!(!receiver.wait(-1, Some(delay)).unwrap());
        assert!(started.elapsed() >= delay);
    }

    #[test]
    fn notification_racing_with_indefinite_wait_is_delivered() {
        let (wake, receiver) = Wake::new().unwrap();
        let (waiting, entered) = TestGate::new();
        let (result_tx, result_rx) = mpsc::channel();
        let waiter = thread::spawn(move || {
            waiting.pause();
            result_tx.send(receiver.wait(-1, None)).unwrap();
        });
        entered.wait();
        drop(entered);
        wake.notify();
        assert!(
            result_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap()
        );
        waiter.join().unwrap();
    }
}
