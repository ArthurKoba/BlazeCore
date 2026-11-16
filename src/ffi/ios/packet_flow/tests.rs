use super::*;

static RELEASES: AtomicUsize = AtomicUsize::new(0);
extern "C" fn accept_socket(_: std::ffi::c_int) -> bool {
    true
}
extern "C" fn write_packet(_: *const u8, _: usize, _: usize) -> bool {
    true
}
extern "C" fn release(_: usize) {
    RELEASES.fetch_add(1, Ordering::Relaxed);
}

#[test]
fn packet_flow_handles_and_callback_ownership_follow_the_service_generation() {
    const CHILD: &str = "BLAZECORE_IOS_PACKET_FLOW_CHILD";
    const NAME: &str = "ffi::ios::packet_flow::tests::packet_flow_handles_and_callback_ownership_follow_the_service_generation";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(NAME, CHILD, "1");
        return;
    }
    let config = c"- device_name: PacketFlow\n  rules: block-all\n";
    let packet = [0x45; 20];
    let descriptor = BlazeCorePacket {
        data: packet.as_ptr(),
        length: packet.len(),
    };
    let start = || unsafe {
        blazecore_start_packet_flow(
            config.as_ptr(),
            accept_socket,
            Some(write_packet),
            Some(release),
            42,
        )
    };
    let first = start();
    assert!(first > 1);
    assert_eq!(
        unsafe { blazecore_submit_packets(first, &descriptor, 1) },
        1
    );
    assert_eq!(start(), -1);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
    super::super::blazecore_stop(first);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 2);
    assert_eq!(
        unsafe { blazecore_submit_packets(first, &descriptor, 1) },
        0
    );

    let second = start();
    assert!(second > first);
    super::super::blazecore_stop(first);
    assert_eq!(
        unsafe { blazecore_submit_packets(second, &descriptor, 1) },
        1
    );
    super::super::blazecore_stop(second);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 3);
}
