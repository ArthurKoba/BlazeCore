use super::*;

use crate::tun::windows_acceptance::TestPhase;
use anyhow::{Context, ensure};
use serde_json::json;

const TUN_SOURCE: &str = "192.0.2.201:0";
const TUN_TARGET: SocketAddr = SocketAddr::V4(SocketAddrV4::new(SERVICE_TARGET, 443));

fn profile_configs(quic: SocketAddr, control: SocketAddr) -> io::Result<Vec<Config>> {
    let target = format!("{SERVICE_TARGET}/32");
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": {"strategy": "quic_initial_repeat"}}}},
        {
            "auto_route": true,
            "auto_dns": false,
            "addresses": ["192.0.2.201/30"],
            "route_address": [target],
            "bootstrap_dns": ["203.0.113.53:53"],
            "sniff": false,
            "rules": [
                {
                    "conditions": {"all": [{"masks": target}, {"protocol": "quic"}]},
                    "override_address": quic,
                    "anti_dpi": "repeat",
                },
                {
                    "conditions": {"all": [{"masks": target}, {"network": "udp"}]},
                    "override_address": control,
                },
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ]);
    crate::config::load_config_str(&config.to_string())
}

async fn recv_exact(
    phase: &TestPhase,
    step: &'static str,
    socket: &UdpSocket,
    packet: &[u8],
) -> anyhow::Result<SocketAddr> {
    let mut buffer = [0; 2048];
    let (len, peer) = phase.run(step, socket.recv_from(&mut buffer)).await?;
    ensure!(
        &buffer[..len] == packet,
        "{phase}: unexpected UDP payload from {peer}"
    );
    Ok(peer)
}

async fn check_exchange(
    phase: &TestPhase,
    application: &UdpSocket,
    origin: &UdpSocket,
    request: &[u8],
    expected_copies: usize,
) -> anyhow::Result<()> {
    phase
        .run(
            "send source datagram",
            application.send_to(request, TUN_TARGET),
        )
        .await?;
    let peer = recv_exact(phase, "receive first target datagram", origin, request).await?;
    for _ in 1..expected_copies {
        ensure!(
            recv_exact(phase, "receive exact repeated datagram", origin, request).await? == peer,
            "{phase}: UDP source changed between copies"
        );
    }
    let reply = b"managed packet reply";
    phase
        .run("send target reply", origin.send_to(reply, peer))
        .await?;
    ensure!(
        recv_exact(phase, "receive source reply", application, reply).await? == TUN_TARGET,
        "{phase}: UDP reply did not come from the virtual target"
    );
    Ok(())
}

async fn check_traffic(
    phase: &TestPhase,
    quic: &UdpSocket,
    control: &UdpSocket,
    initial: &[u8],
    observed: &[IngressFlow; 2],
) -> anyhow::Result<()> {
    phase.begin("ordinary UDP", "begin exchange");
    let ordinary = phase
        .run(
            "bind source socket to TUN address",
            UdpSocket::bind(TUN_SOURCE),
        )
        .await?;
    set_source_port(&observed[0], &ordinary)?;
    check_exchange(phase, &ordinary, control, b"ordinary UDP", 1).await?;
    phase.begin("profiled QUIC", "begin exchange");
    let client = phase
        .run(
            "bind source socket to TUN address",
            UdpSocket::bind(TUN_SOURCE),
        )
        .await?;
    set_source_port(&observed[1], &client)?;
    check_exchange(phase, &client, quic, initial, 2).await?;

    phase.begin(
        "ordinary UDP and profiled QUIC",
        "check for extra datagrams",
    );
    let mut quic_buffer = [0; 2048];
    let mut control_buffer = [0; 2048];
    let extra = timeout(Duration::from_millis(150), async {
        tokio::select! {
            _datagram = quic.recv_from(&mut quic_buffer) => ("QUIC", _datagram),
            _datagram = control.recv_from(&mut control_buffer) => ("control", _datagram),
        }
    })
    .await;
    ensure!(extra.is_err(), "unexpected extra UDP datagram ({extra:?})");
    Ok(())
}

fn set_source_port(flow: &IngressFlow, socket: &UdpSocket) -> io::Result<()> {
    flow.source_port
        .as_ref()
        .expect("profile test ingress requires a source port")
        .store(socket.local_addr()?.port(), Ordering::Relaxed);
    Ok(())
}

async fn stop_service_session(
    mut session: Session,
    relay: Option<TunTask>,
    index: NonZeroU32,
    before: Option<NonZeroU32>,
) -> anyhow::Result<()> {
    let deactivate = timeout(TEST_TIMEOUT, session.deactivate()).await;
    drop(session);
    let relay = match relay {
        Some(relay) => Some(timeout(TEST_TIMEOUT, relay.wait()).await),
        None => None,
    };
    let adapter = timeout(TEST_TIMEOUT, async {
        while interface_exists(index)? {
            sleep(Duration::from_millis(50)).await;
        }
        Ok::<(), io::Error>(())
    })
    .await;

    ensure!(
        routes::best_interface(SERVICE_TARGET.into()).ok() == before,
        "the /32 did not restore its previous route"
    );
    adapter.context("BlazeCoreTun test adapter did not disappear")??;
    deactivate.context("service deactivation timed out")??;
    if let Some(relay) = relay {
        ensure!(
            relay.context("packet relay did not stop")??.is_err(),
            "the packet relay did not observe closure of the service device"
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires BlazeCoreTun already installed and running for the current non-elevated Windows user"]
async fn service_capture_applies_quic_repeat_on_a_specific_windows_route() -> anyhow::Result<()> {
    ensure!(
        !token::is_elevated()?,
        "use a normal Windows terminal for service acceptance"
    );
    ensure!(
        broker::running_pid()?.is_some(),
        "BlazeCoreTun must already be running"
    );
    let initial = crate::tun::test_quinn_initial().await;
    let quic = UdpSocket::bind(LOOPBACK_RELAY)
        .await
        .context("bind profiled QUIC target socket on loopback")?;
    let control = UdpSocket::bind(LOOPBACK_RELAY)
        .await
        .context("bind ordinary UDP target socket on loopback")?;
    let configs = profile_configs(
        quic.local_addr()
            .context("get profiled QUIC target address")?,
        control
            .local_addr()
            .context("get ordinary UDP target address")?,
    )?;
    let tun = compiled_tun(configs.clone()).await?;
    let resources = crate::resources::test_support::new_scope(Default::default());
    let clock = Arc::default();
    let factory = standalone_factory(&resources, &clock);
    let session = Session::prepare(&configs, &factory)
        .await?
        .context("managed session was not prepared")?;
    let service_route: ipnetwork::IpNetwork = format!("{SERVICE_TARGET}/32").parse()?;
    ensure!(
        session.spec.routes == [service_route],
        "the test must install only its /32"
    );
    ensure!(
        session.spec.dns.is_empty(),
        "the test must leave DNS unchanged"
    );
    run_service_test(session, tun, &factory, &quic, &control, &initial).await
}

async fn compiled_tun(configs: Vec<Config>) -> anyhow::Result<ResolvedTunConfig> {
    crate::config::compile_configs(configs)
        .await?
        .configs
        .into_iter()
        .find_map(|config| match config {
            ResolvedConfig::TunServer(tun) => Some(tun),
            _ => None,
        })
        .context("expected a managed Windows TUN config")
}

async fn run_service_test(
    mut session: Session,
    tun: ResolvedTunConfig,
    factory: &ClientTransportFactory<'_>,
    quic: &UdpSocket,
    control: &UdpSocket,
    initial: &[u8],
) -> anyhow::Result<()> {
    let before = routes::best_interface(SERVICE_TARGET.into()).ok();
    session
        .prepare_network()
        .await
        .context("prepare managed QUIC test network")?;
    let Some(NetworkCapture::Service(client)) = session.capture.as_ref() else {
        anyhow::bail!("the process did not connect to BlazeCoreTun");
    };
    let index = client.index();
    let observed = Arc::new([
        IngressFlow::new(IpProtocol::Udp, TUN_TARGET.port(), Some(AtomicU16::new(0))),
        IngressFlow::new(IpProtocol::Udp, TUN_TARGET.port(), Some(AtomicU16::new(0))),
    ]);
    let relay = match start_managed_stack(&session, tun, factory, Some(Arc::clone(&observed))).await
    {
        Ok(relay) => relay,
        Err(error) => {
            stop_service_session(session, None, index, before).await?;
            return Err(error).context("start managed QUIC test stack");
        }
    };
    let phase = TestPhase::new("managed QUIC/UDP route");
    let traffic = timeout(TEST_TIMEOUT, async {
        ensure!(
            before != Some(index) && routes::best_interface(SERVICE_TARGET.into()).ok() == before,
            "the route changed before activation"
        );
        phase
            .run("wait for service activation", session.activate())
            .await?;
        phase.step("verify active /32 route");
        ensure!(
            routes::best_interface(SERVICE_TARGET.into())
                .context("get interface for active /32")?
                == index,
            "the active /32 did not select the service adapter"
        );
        check_traffic(&phase, quic, control, initial, &observed).await
    })
    .await;
    stop_service_session(session, Some(relay), index, before).await?;
    traffic
        .with_context(|| format!("managed QUIC/UDP test timed out ({phase})"))
        .and_then(std::convert::identity)
        .with_context(|| {
            format!(
                "client PacketIo ingress observed (ordinary UDP={}, profiled QUIC={})",
                observed[0].seen(),
                observed[1].seen()
            )
        })?;
    Ok(())
}
