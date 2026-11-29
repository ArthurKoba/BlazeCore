//! TUN server configuration and device creation.
//!
//! # Platform-Specific Usage
//!
//! ## Linux
//! On Linux, you can create a TUN device by specifying the device name and address:
//! ```ignore
//! let config = TunServerConfig::new()
//!     .tun_name("tun0")
//!     .address("10.0.0.1".parse().unwrap())
//!     .netmask("255.255.255.0".parse().unwrap());
//! ```
//!
//! ## Android
//! On Android, you must provide the FD from `VpnService.Builder.establish()`:
//! ```ignore
//! let config = TunServerConfig::new()
//!     .raw_fd(fd)
//!     .mtu(1500);
//! ```
//!
//! ## iOS
//! On iOS, you must provide the FD from `NEPacketTunnelProvider`:
//! ```ignore
//! // In Swift/Objective-C:
//! // let fd = packetFlow.value(forKeyPath: "socket.fileDescriptor") as! Int32
//!
//! let config = TunServerConfig::new()
//!     .raw_fd(fd)
//!     .packet_information(true)  // Set based on how you obtained the FD
//!     .mtu(1500);
//! ```

use std::net::IpAddr;
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd};

use log::info;
use tun::{Configuration as TunConfiguration, Device};

/// Configuration for the TUN server.
///
/// This struct supports all platforms (Linux, Android, iOS) with platform-specific
/// options. See module-level documentation for usage examples.
#[derive(Clone, Debug)]
pub struct TunServerConfig {
    /// None selects offload automatically for created Linux devices.
    pub segmentation_offload: Option<bool>,
    pub resource_limits: crate::resources::PacketResourceLimits,
    /// MTU size for the TUN interface.
    /// Default: platform-specific (iOS: 4064, Android: 9000, others: 1500)
    pub mtu: u16,
    /// Enable TCP connection handling.
    /// Default: true
    pub tcp_enabled: bool,
    /// Enable UDP packet handling.
    /// Default: true
    pub udp_enabled: bool,
    /// Enable ICMP (ping) handling.
    /// Default: true
    pub icmp_enabled: bool,
    /// TUN device name.
    /// - **Linux**: Used to name the TUN device (e.g., "tun0")
    /// - **Android/iOS**: Ignored (device is provided via FD)
    pub tun_name: Option<String>,
    /// TUN device address.
    /// - **Linux**: Sets the device's IP address
    /// - **Android/iOS**: Informational only (address is set by VPN service)
    pub address: Option<IpAddr>,
    /// TUN device netmask.
    /// - **Linux**: Sets the device's netmask
    /// - **Android/iOS**: Informational only
    pub netmask: Option<IpAddr>,
    /// TUN device destination/gateway.
    /// - **Linux**: Sets the device's destination address
    /// - **Android/iOS**: Not used
    pub destination: Option<IpAddr>,
    /// Raw file descriptor for the TUN device.
    /// - **Linux**: Optional (if not set, creates a new TUN device)
    /// - **Android**: Required (from `VpnService.Builder.establish()`)
    /// - **iOS**: Required (from `NEPacketTunnelProvider.packetFlow`)
    pub raw_fd: Option<i32>,
    /// Legacy compatibility field. Numeric descriptors are always duplicated.
    /// Use an API that accepts `OwnedFd` to transfer ownership.
    #[allow(dead_code)] // Used on non-Linux platforms
    pub close_fd_on_drop: bool,
    /// Enable packet information header.
    /// - **iOS**: Set to `true` if using socket FD from `NEPacketTunnelProvider.packetFlow`,
    ///   `false` if using `readPackets`/`writePackets` API
    /// - **Linux/Android**: Not used
    #[allow(dead_code)] // Used on iOS
    pub packet_information: bool,
}

impl Default for TunServerConfig {
    fn default() -> Self {
        // Platform-specific MTU defaults based on sing-box research:
        // - iOS Network Extension: 4064 max (4096 - 32 byte UTUN_IF_HEADROOM_SIZE)
        //   Performance drops significantly above this value
        // - Android: 9000 (some devices report ENOBUFS with 65535)
        // - Other platforms: 1500 (standard Ethernet MTU)
        #[cfg(target_os = "ios")]
        let default_mtu = 4064;
        #[cfg(target_os = "android")]
        let default_mtu = 9000;
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        let default_mtu = 1500;

        Self {
            segmentation_offload: None,
            resource_limits: Default::default(),
            mtu: default_mtu,
            tcp_enabled: true,
            udp_enabled: true,
            icmp_enabled: true,
            tun_name: None,
            address: None,
            netmask: None,
            destination: None,
            raw_fd: None,
            close_fd_on_drop: true,
            packet_information: false,
        }
    }
}

impl TunServerConfig {
    #[allow(dead_code)] // Public library API.
    pub fn segmentation_offload(mut self, enabled: bool) -> Self {
        self.segmentation_offload = Some(enabled);
        self
    }

    pub(crate) fn offload_enabled(&self) -> std::io::Result<bool> {
        self.offload_for_attachment(self.raw_fd.is_some())
    }

    pub(super) fn offload_for_attached(&self) -> std::io::Result<bool> {
        self.offload_for_attachment(true)
    }

    fn offload_for_attachment(&self, attached: bool) -> std::io::Result<bool> {
        let eligible = cfg!(target_os = "linux") && !attached && !self.packet_information;
        if self.segmentation_offload == Some(true) && !eligible {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TUN segmentation offload requires a created Linux device without packet information",
            ));
        }
        Ok(self
            .segmentation_offload
            .unwrap_or(eligible && self.tcp_enabled))
    }

    /// Create a new TunServerConfig with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the MTU.
    pub fn mtu(mut self, mtu: u16) -> Self {
        self.mtu = mtu;
        self
    }

    /// Set the TUN device name (Linux only).
    pub fn tun_name(mut self, name: impl Into<String>) -> Self {
        self.tun_name = Some(name.into());
        self
    }

    /// Set the TUN device address (Linux only).
    pub fn address(mut self, addr: IpAddr) -> Self {
        self.address = Some(addr);
        self
    }

    /// Set the TUN device netmask (Linux only).
    pub fn netmask(mut self, mask: IpAddr) -> Self {
        self.netmask = Some(mask);
        self
    }

    /// Set the TUN device destination/gateway (Linux only).
    pub fn destination(mut self, dest: IpAddr) -> Self {
        self.destination = Some(dest);
        self
    }

    /// Set a raw file descriptor to use (iOS/Android).
    ///
    /// On iOS, this should be the FD from:
    /// ```objc
    /// int32_t tunFd = [[packetFlow valueForKeyPath:@"socket.fileDescriptor"] intValue];
    /// ```
    ///
    /// On Android, this should be the FD from `VpnService.Builder.establish()`.
    pub fn raw_fd(mut self, fd: i32) -> Self {
        self.raw_fd = Some(fd);
        self
    }

    /// Set the legacy close flag. Numeric descriptors are always duplicated.
    #[allow(dead_code)] // Used on non-Linux platforms
    pub fn close_fd_on_drop(mut self, close: bool) -> Self {
        self.close_fd_on_drop = close;
        self
    }

    /// Set whether packet information header is present (iOS only).
    ///
    /// - `true` if using socket FD from `NEPacketTunnelProvider.packetFlow`
    /// - `false` if using `readPackets`/`writePackets` API
    #[allow(dead_code)] // Used on iOS
    pub fn packet_information(mut self, pi: bool) -> Self {
        self.packet_information = pi;
        self
    }

    /// Enable or disable TCP connection handling.
    pub fn tcp_enabled(mut self, enabled: bool) -> Self {
        self.tcp_enabled = enabled;
        self
    }

    /// Enable or disable UDP packet handling.
    pub fn udp_enabled(mut self, enabled: bool) -> Self {
        self.udp_enabled = enabled;
        self
    }

    /// Enable or disable ICMP (ping) handling.
    pub fn icmp_enabled(mut self, enabled: bool) -> Self {
        self.icmp_enabled = enabled;
        self
    }

    /// Create a synchronous TUN device from this configuration.
    ///
    /// Returns ordinary IP framing. Segmentation offload is managed by `run_tun_server`.
    #[allow(dead_code)] // Public library API.
    pub fn create_sync_device(&self) -> std::io::Result<Device> {
        self.create_sync_device_with_optional_fd(None)
    }

    /// Create an ordinary-framing synchronous device with a transferred descriptor.
    pub fn create_sync_device_with_owned_fd(&self, fd: OwnedFd) -> std::io::Result<Device> {
        self.create_sync_device_with_optional_fd(Some(fd))
    }

    fn create_sync_device_with_optional_fd(&self, fd: Option<OwnedFd>) -> std::io::Result<Device> {
        #[cfg(target_os = "freebsd")]
        if self.raw_fd.is_some() || fd.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "attached synchronous TUN descriptors are unsupported on FreeBSD",
            ));
        }
        let fd = super::resolve_tun_fd(self.raw_fd, fd)?;
        self.create_device_with_fd(false, fd)
    }

    pub(super) fn create_device(&self, offload: bool) -> std::io::Result<Device> {
        self.create_device_with_fd(offload, None)
    }

    fn create_device_with_fd(&self, offload: bool, fd: Option<OwnedFd>) -> std::io::Result<Device> {
        #[cfg(not(target_os = "linux"))]
        let _ = offload;
        let mut config = TunConfiguration::default();
        config.mtu(self.mtu);

        #[cfg(target_os = "linux")]
        {
            if let Some(ref name) = self.tun_name {
                config.tun_name(name);
            }
            if let Some(addr) = self.address {
                config.address(addr);
            }
            if let Some(mask) = self.netmask {
                config.netmask(mask);
            }
            if let Some(dest) = self.destination {
                config.destination(dest);
            }
            config.platform_config(|p| {
                p.ensure_root_privileges(true);
                p.vnet_hdr(offload);
            });
            config.up();
        }

        #[cfg(target_os = "ios")]
        {
            config.platform_config(|p| {
                p.packet_information(self.packet_information);
            });
        }

        #[cfg(target_os = "android")]
        {
            // Android requires raw_fd from VpnService.Builder.establish()
            if fd.is_none() {
                return Err(std::io::Error::other(
                    "Android requires raw_fd from VpnService.Builder.establish()",
                ));
            }
            if let Some(addr) = self.address {
                config.address(addr);
            }
            if let Some(mask) = self.netmask {
                config.netmask(mask);
            }
        }

        if let Some(fd) = fd {
            // The pinned tun constructors on descriptor-supported platforms wrap the
            // descriptor before any fallible operations and close it on drop.
            info!("Creating TUN device from owned FD: {}", fd.as_raw_fd());
            config.raw_fd(fd.into_raw_fd());
            config.close_fd_on_drop(true);
        }

        tun::create(&config)
            .map_err(|e| std::io::Error::other(format!("Failed to create TUN device: {}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires CAP_NET_ADMIN and /dev/net/tun"]
    fn public_device_factory_preserves_unframed_packets() {
        use std::os::fd::AsRawFd;
        for config in [
            TunServerConfig::new(),
            TunServerConfig::new().segmentation_offload(true),
        ] {
            let device = config.create_sync_device().unwrap();
            let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::ioctl(device.as_raw_fd(), libc::TUNGETIFF, &mut request) },
                0
            );
            assert_eq!(
                unsafe { request.ifr_ifru.ifru_flags } as libc::c_int & libc::IFF_VNET_HDR,
                0
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn synchronous_factory_owns_the_moved_descriptor() {
        use std::{io::Read, os::unix::net::UnixStream};

        let (mut peer, moved) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let device = TunServerConfig::new()
            .create_sync_device_with_owned_fd(moved.into())
            .unwrap();
        assert_eq!(
            peer.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(device);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn synchronous_factory_rejection_closes_only_the_moved_descriptor() {
        use std::{
            io::{Read, Write},
            os::fd::AsRawFd,
            os::unix::net::UnixStream,
            time::Duration,
        };

        let (mut moved_peer, moved) = UnixStream::pair().unwrap();
        let (mut retained_peer, mut retained) = UnixStream::pair().unwrap();
        moved_peer
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        retained_peer
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let config = TunServerConfig::new().raw_fd(retained.as_raw_fd());

        let error = config
            .create_sync_device_with_owned_fd(moved.into())
            .err()
            .unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(moved_peer.read(&mut [0]).unwrap(), 0);
        let mut byte = [0];
        retained.write_all(b"x").unwrap();
        retained_peer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"x");
    }

    #[test]
    fn offload_selection_never_mutates_provided_descriptors() {
        let owned = TunServerConfig::new();
        assert_eq!(owned.offload_enabled().unwrap(), cfg!(target_os = "linux"));
        assert!(
            !owned
                .clone()
                .segmentation_offload(false)
                .offload_enabled()
                .unwrap()
        );
        for close in [false, true] {
            let provided = owned.clone().raw_fd(-1).close_fd_on_drop(close);
            assert!(!provided.offload_enabled().unwrap());
            assert!(
                provided
                    .segmentation_offload(true)
                    .offload_enabled()
                    .is_err()
            );
        }
        let framed = owned.packet_information(true);
        assert!(!framed.offload_enabled().unwrap());
        assert!(framed.segmentation_offload(true).offload_enabled().is_err());
    }
}
