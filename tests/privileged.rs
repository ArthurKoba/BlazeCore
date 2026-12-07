#[path = "cases/privileged/naiveproxy_interop.rs"]
mod naiveproxy_interop;
#[path = "cases/privileged/naiveproxy_uot_integration.rs"]
mod naiveproxy_uot;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
#[path = "cases/privileged/tun_integration.rs"]
mod tun;
#[cfg(target_os = "linux")]
#[path = "cases/privileged/tun_kernel.rs"]
mod tun_kernel;
#[cfg(all(target_os = "linux", feature = "wireguard", feature = "flow-stack"))]
#[path = "cases/privileged/wireguard_kernel.rs"]
mod wireguard_kernel;
#[cfg(all(target_os = "linux", feature = "wireguard"))]
#[path = "cases/wireguard_support.rs"]
mod wireguard_support;
