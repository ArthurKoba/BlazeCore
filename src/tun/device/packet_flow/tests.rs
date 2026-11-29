use super::*;

#[test]
fn only_the_first_accepted_batch_wakes_the_worker_until_the_queue_is_empty() {
    let (mut device, input) = PacketFlowDevice::new(|_| true).unwrap();
    let (_, mut wake) = device.take_wake();
    let mut first = [0; 20];
    first[0] = 0x45;
    let mut second = first;
    second[19] = 1;
    let ready = |wake: &WakeReceiver| wake.wait(-1, Some(Duration::ZERO)).unwrap();

    assert_eq!(input.submit([&[][..], &first[..]]), 0);
    assert!(!ready(&wake));
    assert_eq!(input.submit([&first[..]]), 1);
    assert!(ready(&wake));
    wake.drain().unwrap();
    assert_eq!(input.submit([&second[..]]), 1);
    assert!(!ready(&wake));

    assert_eq!(&*device.receive().unwrap().unwrap(), &first);
    assert_eq!(&*device.receive().unwrap().unwrap(), &second);
    assert!(device.receive().unwrap().is_none());

    assert_eq!(input.submit([&second[..]]), 1);
    assert!(ready(&wake));
}

#[test]
fn queue_bounds_preserve_the_accepted_prefix_and_release_capacity() {
    let (mut device, input) = PacketFlowDevice::new(|_| true).unwrap();
    let mut packet = [0; 20];
    packet[0] = 0x45;
    assert_eq!(
        input.submit(std::iter::repeat_n(&packet[..], 256)),
        MAX_QUEUED_PACKETS
    );
    assert_eq!(input.submit([&packet[..]]), 0);
    assert_eq!(&*device.receive().unwrap().unwrap(), &packet);
    assert_eq!(input.submit([&packet[..]]), 1);
    while device.receive().unwrap().is_some() {}

    let mut jumbo = vec![0; usize::from(u16::MAX)];
    jumbo[0] = 0x60;
    assert_eq!(
        input.submit(std::iter::repeat_n(&jumbo[..], 30)),
        MAX_QUEUED_BYTES / jumbo.len()
    );
    assert_eq!(input.submit([&[0; 20][..], &packet[..]]), 0);
    drop(device);
    assert_eq!(input.submit([&packet[..]]), 0);
}

#[tokio::test]
async fn packet_flow_relays_ipv4_and_ipv6_udp_and_closes_without_more_input() {
    use crate::{ip_stack::udp_packet::build_udp_packet, tun::run_packet_flow};
    use tokio::{
        net::UdpSocket,
        sync::{mpsc, oneshot},
        time::timeout,
    };

    let resources = crate::resources::test_support::new_scope(Default::default());
    let (output, mut responses) = mpsc::unbounded_channel();
    let (device, input) =
        PacketFlowDevice::new(move |packet| output.send(packet.to_vec()).is_ok()).unwrap();
    let configs =
        crate::config::load_config_str("- device_name: PacketFlow\n  rules: allow-all-direct\n")
            .unwrap();
    let mut validated = crate::config::compile_configs_with_attached_tun(configs)
        .await
        .unwrap();
    let crate::config::ResolvedConfig::TunServer(config) = validated.configs.remove(0) else {
        panic!("expected packet-flow TUN config");
    };

    // Queue more than one stack ingress batch before the worker starts.
    let mut filtered = [0; 20];
    filtered[0] = 0x45;
    assert_eq!(
        input.submit(std::iter::repeat_n(&filtered[..], MAX_QUEUED_PACKETS - 2)),
        MAX_QUEUED_PACKETS - 2
    );
    let mut upstreams = Vec::new();
    for (local, source) in [
        ("127.0.0.1:0", "192.0.2.2:41001"),
        ("[::1]:0", "[2001:db8::2]:41002"),
    ] {
        let echo = UdpSocket::bind(local).await.unwrap();
        let target = echo.local_addr().unwrap();
        let source = source.parse().unwrap();
        let outgoing = build_udp_packet(b"request", source, target).unwrap();
        assert_eq!(input.submit([&outgoing[..]]), 1);
        upstreams.push((echo, source, target));
    }
    let (shutdown, stopped) = oneshot::channel();
    let resolver = Arc::new(crate::resolver::NativeResolver::new());
    let worker = tokio::spawn(async move {
        run_packet_flow(config, device, stopped, resolver, &resources).await
    });
    let roundtrips = timeout(Duration::from_secs(5), async {
        for (echo, source, target) in upstreams {
            let mut buffer = [0; 64];
            let (len, upstream) = echo.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..len], b"request");
            echo.send_to(b"reply", upstream).await.unwrap();
            let reply = responses.recv().await.unwrap();
            let expected = build_udp_packet(b"reply", target, source).unwrap();
            assert_eq!(&reply[..], &expected[..]);
        }
    })
    .await;
    let _ = shutdown.send(());
    timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    roundtrips.unwrap();
    assert_eq!(input.submit([&[0x45; 20][..]]), 0);
}
