//! Borrow an operator-configured WireGuardNT link for the supervised process.

mod abi;
mod journal;
mod lease;
mod loader;
mod scope;
mod session;

pub(crate) use session::Session;

mod engine;
mod identity;
mod pipe;
mod policy;
mod ports;
mod protocol;
mod server;
mod service;
mod state;
mod wfp;
pub(crate) use service::run as run_native_guard_service;

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
pub(crate) fn bridge_transport_route(
    bridge: uuid::Uuid,
) -> std::io::Result<impl Fn(std::net::IpAddr) -> std::io::Result<bool>> {
    let index = scope::interface_index(bridge)?;
    Ok(move |address| {
        use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};

        if super::routes::best_interface(address)?.get() != index {
            return Ok(false);
        }
        let destination = crate::tun::sockaddr(address);
        let mut route = MIB_IPFORWARD_ROW2::default();
        let mut source = Default::default();
        super::routes::check(unsafe {
            GetBestRoute2(
                std::ptr::null(),
                index,
                std::ptr::null(),
                &destination,
                0,
                &mut route,
                &mut source,
            )
        })?;
        Ok(route.DestinationPrefix.PrefixLength == 0)
    })
}
