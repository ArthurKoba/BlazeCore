use std::sync::atomic::{AtomicU32, Ordering};
use std::{ffi::c_void, io, num::NonZeroU32, ptr, sync::Arc};

use tokio::sync::Notify;
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, HANDLE},
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
        NotifyUnicastIpAddressChange,
    },
    Networking::WinSock::AF_UNSPEC,
};

use crate::resources::{NetworkCheckpoint, NetworkObserver, NetworkRevision};

pub(crate) struct Events {
    context: Arc<EventContext>,
    _routes: Registration,
    _interfaces: Registration,
    _addresses: Option<Registration>,
}

struct EventContext {
    signal: Notify,
    observer: NetworkObserver,
    managed: bool,
    capture_index: AtomicU32,
}

impl Events {
    pub(crate) fn new(revision: NetworkRevision, managed: bool) -> io::Result<Self> {
        let context = Arc::new(EventContext {
            signal: Notify::new(),
            observer: revision.observer(),
            managed,
            capture_index: AtomicU32::new(0),
        });
        let routes = Registration::new(&context, |context, handle| unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(route_changed), context, false, handle)
        })?;
        let interfaces = Registration::new(&context, |context, handle| unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(interface_changed), context, false, handle)
        })?;
        let addresses = match Registration::new(&context, |context, handle| unsafe {
            NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address_changed), context, false, handle)
        }) {
            Ok(addresses) => {
                context.observer.start();
                Some(addresses)
            }
            Err(error) => {
                context.observer.start_degraded();
                log::warn!(
                    "Windows address observation unavailable: {error}; automatic profiles will probe without reusing cached decisions"
                );
                None
            }
        };
        Ok(Self {
            context,
            _routes: routes,
            _interfaces: interfaces,
            _addresses: addresses,
        })
    }

    pub(super) async fn changed(&self) {
        self.context.signal.notified().await;
    }

    pub(super) fn set_capture(&self, index: NonZeroU32) {
        self.context
            .capture_index
            .store(index.get(), Ordering::Relaxed);
    }

    pub(super) fn checkpoint(&self) -> NetworkCheckpoint {
        self.context.observer.checkpoint()
    }

    pub(super) fn with_binding_checkpoint<T>(
        &self,
        expected: NetworkCheckpoint,
        effect: impl FnOnce() -> T,
    ) -> Option<T> {
        self.context
            .observer
            .with_binding_checkpoint(expected, effect)
    }

    pub(super) fn binding_change(&self, before: NetworkCheckpoint) -> Option<NetworkCheckpoint> {
        self.context.observer.begin_reconcile_if_current(before)
    }

    pub(super) fn reconciled(&self, before: NetworkCheckpoint) {
        self.context.observer.finish_reconcile(before);
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        self.context.observer.stop();
    }
}

impl EventContext {
    fn changed(&self, interface: Option<u32>) {
        let capture_index = self.capture_index.load(Ordering::Relaxed);
        if capture_index == 0 || interface != Some(capture_index) {
            if self.managed {
                self.observer.begin_reconcile();
            } else {
                self.observer.advance();
            }
        }
        self.signal.notify_one();
    }
}

struct Registration {
    context: Arc<EventContext>,
    handle: usize,
}

impl Registration {
    fn new(
        signal: &Arc<EventContext>,
        register: impl FnOnce(*const c_void, &mut HANDLE) -> u32,
    ) -> io::Result<Self> {
        let context = signal.clone();
        let mut handle = ptr::null_mut();
        let result = register(Arc::as_ptr(&context).cast(), &mut handle);
        super::routes::check(result)?;
        Ok(Self {
            context,
            handle: handle.expose_provenance(),
        })
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let result =
            unsafe { CancelMibChangeNotify2(ptr::with_exposed_provenance_mut(self.handle)) };
        if result != ERROR_SUCCESS {
            // A failed cancellation may leave the callback registered.
            std::mem::forget(self.context.clone());
            log::warn!("Windows route notification cancellation failed with {result}");
        }
    }
}

unsafe extern "system" fn route_changed(
    context: *const c_void,
    row: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe { &*context.cast::<EventContext>() }
        .changed(unsafe { row.as_ref() }.map(|row| row.InterfaceIndex));
}

unsafe extern "system" fn interface_changed(
    context: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe { &*context.cast::<EventContext>() }
        .changed(unsafe { row.as_ref() }.map(|row| row.InterfaceIndex));
}

unsafe extern "system" fn address_changed(
    context: *const c_void,
    row: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe { &*context.cast::<EventContext>() }
        .changed(unsafe { row.as_ref() }.map(|row| row.InterfaceIndex));
}
