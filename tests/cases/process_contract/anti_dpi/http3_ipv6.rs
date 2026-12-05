use std::net::{Ipv4Addr, Ipv6Addr};

use rustls::NamedGroup;

use super::retry::run_retry_exchange;

#[tokio::test]
async fn anti_dpi_http3_recovers_retry_initial_loss_over_ipv6_socks_and_direct() {
    run_retry_exchange(
        NamedGroup::X25519,
        1,
        Ipv6Addr::LOCALHOST.into(),
        Ipv6Addr::LOCALHOST.into(),
    )
    .await;
}

#[tokio::test]
async fn anti_dpi_http3_recovers_retry_initial_loss_from_ipv4_socks_to_ipv6_direct() {
    run_retry_exchange(
        NamedGroup::X25519,
        1,
        Ipv4Addr::LOCALHOST.into(),
        Ipv6Addr::LOCALHOST.into(),
    )
    .await;
}
