use std::{ffi::c_void, io, ptr, sync::Arc};

use tokio::sync::Notify;
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, HANDLE},
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        NotifyIpInterfaceChange, NotifyRouteChange2,
    },
    Networking::WinSock::AF_UNSPEC,
};

pub(super) struct Events {
    signal: Arc<Notify>,
    _routes: Registration,
    _interfaces: Registration,
}

impl Events {
    pub(super) fn new() -> io::Result<Self> {
        let signal = Arc::new(Notify::new());
        let routes = Registration::new(&signal, |context, handle| unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(route_changed), context, false, handle)
        })?;
        let interfaces = Registration::new(&signal, |context, handle| unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(interface_changed), context, false, handle)
        })?;
        Ok(Self {
            signal,
            _routes: routes,
            _interfaces: interfaces,
        })
    }

    pub(super) async fn changed(&self) {
        self.signal.notified().await;
    }
}

struct Registration {
    context: Arc<Notify>,
    handle: usize,
}

impl Registration {
    fn new(
        signal: &Arc<Notify>,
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
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe { &*context.cast::<Notify>() }.notify_one();
}

unsafe extern "system" fn interface_changed(
    context: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe { &*context.cast::<Notify>() }.notify_one();
}
