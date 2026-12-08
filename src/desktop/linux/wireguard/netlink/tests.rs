use super::*;

#[tokio::test]
async fn netlink_discovers_registered_families_without_a_module_lookup() {
    let mut connection = GenericNetlink::open().unwrap();
    if let Some(family) = connection.tunnel_family(Protocol::Wireguard).await.unwrap() {
        assert!((0x13..=1023).contains(&family.0));
        let index = NonZeroU32::new(u32::MAX).unwrap();
        assert!(
            connection
                .read_device(family, index, DeviceExpectation::default())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn netlink_refuses_invalid_set_before_sending_it() {
    let mut connection = GenericNetlink::open().unwrap();
    let index = NonZeroU32::new(u32::MAX).unwrap();
    let result = connection
        .set_device(
            WireguardFamily(42, Protocol::Wireguard),
            index,
            DeviceChanges::Configure {
                private_key: &[1; 32],
                listen_port: 0,
                fwmark: 0,
                peers: &[PeerConfig {
                    public_key: &[2; 32],
                    preshared_key: None,
                    endpoint: Some("192.0.2.2:51820".parse().unwrap()),
                    keepalive: 0,
                    allowed_ips: &[],
                }],
            },
        )
        .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
}
