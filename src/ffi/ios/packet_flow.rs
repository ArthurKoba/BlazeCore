use std::ffi::{c_char, c_long};

use crate::tun::{PacketFlowDevice, PacketFlowInput};

use super::{AppleSocketProtector, ProtectSocketCallback, TUN_SERVICE, TunnelSource, start_apple};

pub(super) fn in_callback() -> bool {
    super::common::in_callback()
}

fn with_callback<T>(call: impl FnOnce() -> T) -> T {
    super::common::with_callback(call)
}

/// IP packet borrowed for the duration of a submit call.
#[repr(C)]
pub struct BlazeCorePacket {
    pub data: *const u8,
    pub length: usize,
}

/// Write one unframed IP packet to NEPacketTunnelFlow from the stack thread.
/// The bytes are borrowed until return. Return false to drop the packet.
pub type PacketFlowWriteCallback =
    Option<extern "C" fn(data: *const u8, length: usize, context: usize) -> bool>;

/// Release the context after use. This callback can run on any thread.
pub type PacketFlowReleaseCallback = Option<extern "C" fn(context: usize)>;

struct Callbacks {
    write: PacketFlowWriteCallback,
    release: PacketFlowReleaseCallback,
    context: usize,
}

impl Callbacks {
    fn write(&self, packet: &[u8]) -> bool {
        let callback = self.write.expect("packet flow has a writer");
        with_callback(|| callback(packet.as_ptr(), packet.len(), self.context))
    }
}

impl Drop for Callbacks {
    fn drop(&mut self) {
        if let Some(release) = self.release {
            with_callback(|| release(self.context));
        }
    }
}

/// Start an Apple packet-flow session. Pass IP packets from NEPacketTunnelFlow.
/// Use one TUN entry in config_yaml with no device_fd. Returns a positive
/// handle on success or -1 on immediate failure. The protect and write
/// callbacks are required.
///
/// A nonzero context requires a release callback. When release is supplied,
/// ownership transfers on entry, including on failure. Write and release
/// callbacks must return promptly and must not call start or stop.
///
/// # Safety
/// config_yaml must be a valid NUL-terminated string. The callback context
/// must remain valid until release runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_start_packet_flow(
    config_yaml: *const c_char,
    protect_callback: ProtectSocketCallback,
    write: PacketFlowWriteCallback,
    release: PacketFlowReleaseCallback,
    context: usize,
) -> c_long {
    let callbacks = Callbacks {
        write,
        release,
        context,
    };
    let Some(protect_callback) = protect_callback else {
        return -1;
    };
    if write.is_none() || in_callback() {
        return -1;
    }
    if context != 0 && release.is_none() {
        return -1;
    }
    let (device, input) = match PacketFlowDevice::new(move |packet| callbacks.write(packet)) {
        Ok(flow) => flow,
        Err(error) => {
            log::error!("Cannot create Apple packet flow: {error}");
            return -1;
        }
    };
    unsafe {
        start_apple(
            config_yaml,
            AppleSocketProtector(protect_callback),
            TunnelSource::PacketFlow(device),
            Some(input),
        )
    }
}

/// Copy the accepted prefix of a batch into the core. Returns the number of
/// packets accepted. An inactive handle, invalid packet, or full queue stops
/// acceptance. The caller owns every descriptor and its bytes throughout.
///
/// # Safety
/// packets must point to count readable descriptors. Each non-null data
/// pointer must point to length readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_submit_packets(
    handle: c_long,
    packets: *const BlazeCorePacket,
    count: usize,
) -> usize {
    if count == 0 || packets.is_null() || count > isize::MAX as usize / size_of::<BlazeCorePacket>()
    {
        return 0;
    }
    let Some(input) = packet_input(handle) else {
        return 0;
    };
    let batch = unsafe { std::slice::from_raw_parts(packets, count) };
    input.submit(batch.iter().map_while(|packet| {
        if packet.data.is_null() || packet.length == 0 || packet.length > usize::from(u16::MAX) {
            return None;
        }
        Some(unsafe { std::slice::from_raw_parts(packet.data, packet.length) })
    }))
}

fn packet_input(handle: c_long) -> Option<PacketFlowInput> {
    let service = TUN_SERVICE.get()?.lock();
    let (active, input) = service.as_ref()?.packet_flow.as_ref()?;
    (*active == handle).then(|| input.clone())
}

#[cfg(test)]
mod tests;
