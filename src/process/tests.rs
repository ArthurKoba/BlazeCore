use super::*;

#[tokio::test]
async fn ntp_initial_sync_precedes_deferred_certificate_binds() {
    const CHILD: &str = "BLAZECORE_NTP_DEFERRED_BIND_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "process::tests::ntp_initial_sync_precedes_deferred_certificate_binds",
            CHILD,
            "1",
        );
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let challenge = occupied.local_addr().unwrap();
    let ntp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let old =
        serde_json::json!([{"address": challenge.to_string(), "protocol": {"type": "socks"}}]);
    std::fs::write(&path, old.to_string()).unwrap();
    let paths = [path.to_str().unwrap().to_owned()];
    let previous = prepare(&paths, None).await.unwrap();
    let config = serde_json::json!([
        {"global_settings": {"ntp": {"server": ntp.local_addr().unwrap().to_string(), "timeout_secs": 1}}},
        {"certificate_source": "managed", "type": "acme", "domains": ["proxy.test"],
         "directory_url": "http://127.0.0.1:9/directory", "state_dir": directory.path().join("state"),
         "challenge": {"type": "http01", "listen": [challenge.to_string()]}},
        {"address": "127.0.0.1:0", "protocol": {"type": "tls", "default_tls_target": {
            "certificate_source": "managed", "protocol": {"type": "socks"}}}}
    ]);
    std::fs::write(&path, config.to_string()).unwrap();
    let mut candidate = prepare_tracking(
        &paths,
        config::load_config_files(&paths).await.unwrap(),
        Some(&previous.dns),
        Some(&previous),
        &mut |_, _, _| {},
        &mut None,
        PreparationServices {
            browser: &previous.browser,
            security: &previous.security,
            egress: &previous.egress,
            network: &crate::desktop::NetworkSession::default(),
            resources: &previous.resources,
            workers: previous.workers,
        },
    )
    .await
    .unwrap();
    let mut packet = [0; 48];
    assert!(
        tokio::time::timeout(Duration::from_millis(20), ntp.recv_from(&mut packet))
            .await
            .is_err()
    );
    let mut running = RunningServers::default();
    let error = running.start(&mut candidate).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    assert!(error.to_string().contains("HTTP-01 bind"), "{error}");
    tokio::time::timeout(Duration::from_secs(1), ntp.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    running.shutdown(&[&candidate, &previous]).await.unwrap();
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn cancelled_listener_stop_can_be_resumed() {
    use tokio::sync::oneshot;

    let (shutdown, stop) = oneshot::channel();
    let (stopping, stop_requested) = oneshot::channel();
    let (finish, allow_exit) = oneshot::channel();
    let (cleaned_up, mut cleanup) = oneshot::channel();
    let task = tokio::spawn(async move {
        stop.await.unwrap();
        stopping.send(()).unwrap();
        allow_exit.await.unwrap();
        cleaned_up.send(()).unwrap();
        Ok(())
    });
    let mut running = RunningServers::default();
    running
        .tun
        .push(crate::tun::TunTask::cooperative(shutdown, task));

    let deadline = Duration::from_secs(5);
    {
        let stopping = running.stop_listeners();
        tokio::pin!(stopping);
        assert!(futures::poll!(&mut stopping).is_pending());
        tokio::time::timeout(deadline, stop_requested)
            .await
            .unwrap()
            .unwrap();
    }
    {
        let stopping = running.stop_listeners();
        tokio::pin!(stopping);
        assert!(futures::poll!(&mut stopping).is_pending());
        finish.send(()).unwrap();
        tokio::time::timeout(deadline, stopping).await.unwrap();
    }

    cleanup.try_recv().unwrap();
    assert!(running.tun.is_empty());
}

#[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
#[tokio::test]
async fn managed_capture_partial_reload_reuses_attachment_and_joins_workers() {
    use blazecore_application::runtime;
    use blazecore_domain::runtime::Replacement;
    use std::{
        collections::VecDeque,
        sync::{Mutex, Weak},
    };
    use tokio::sync::oneshot::{self, error::TryRecvError};

    use crate::tun::TunTask;

    const REDIRECT_ERROR: &str = "injected managed REDIRECT startup failure";

    struct CaptureProbe {
        starts: usize,
        workers: VecDeque<TunTask>,
        retired: oneshot::Receiver<()>,
        rejected: oneshot::Receiver<()>,
    }

    struct WorkerStop {
        requested: oneshot::Receiver<()>,
        finish: oneshot::Sender<()>,
    }

    async fn ready_worker() -> (TunTask, WorkerStop, oneshot::Receiver<()>) {
        let (entered, ready) = oneshot::channel();
        let (shutdown, stop) = oneshot::channel();
        let (acknowledge, requested) = oneshot::channel();
        let (finish, allow_exit) = oneshot::channel();
        let (completed, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            entered.send(()).unwrap();
            stop.await.unwrap();
            acknowledge.send(()).unwrap();
            allow_exit.await.unwrap();
            completed.send(()).unwrap();
            Ok(())
        });
        ready.await.unwrap();
        (
            TunTask::cooperative(shutdown, task),
            WorkerStop { requested, finish },
            stopped,
        )
    }

    async fn finish_worker(stop: WorkerStop, probe: &Weak<Mutex<CaptureProbe>>, starts: usize) {
        stop.requested.await.unwrap();
        assert_eq!(probe.upgrade().unwrap().lock().unwrap().starts, starts);
        stop.finish.send(()).unwrap();
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        std::fs::write(&path, "- address: '127.0.0.1:0'\n  protocol: {type: socks}\n").unwrap();
        let paths = [path.to_str().unwrap().to_owned()];
        let mut previous = prepare(&paths, None).await.unwrap();
        let mut candidate = prepare(&paths, Some(&previous)).await.unwrap();

        let raw = serde_yaml::from_str::<Vec<Config>>(
            "- device_name: capture-probe\n  auto_route: true\n  auto_dns: false\n  sniff: false\n  addresses: [192.0.2.181/30]\n  route_address: [198.51.100.211/32]\n  bootstrap_dns: ['203.0.113.53:53']\n  rules: block-all\n",
        )
        .unwrap();
        let mut compiled = config::create_server_configs(raw).unwrap();
        let ResolvedConfig::TunServer(mut tun) = compiled.configs.remove(0) else {
            panic!("expected managed TUN config");
        };
        previous.validated.configs = vec![ResolvedConfig::TunServer(tun.clone())];
        tun.sniff = true;
        candidate.validated.configs = vec![ResolvedConfig::TunServer(tun)];

        // The fake supplies already-ready workers. Real driver readiness is exercised separately.
        let (initial, initial_stop, retired) = ready_worker().await;
        let (partial, partial_stop, rejected) = ready_worker().await;
        let (restored, restored_stop, mut restored_stopped) = ready_worker().await;
        let probe = Arc::new(Mutex::new(CaptureProbe {
            starts: 0,
            workers: VecDeque::from([initial, partial, restored]),
            retired,
            rejected,
        }));
        let retained = Arc::downgrade(&probe);
        let attachment = crate::desktop::CaptureAttachment::for_test(move |tun, tasks| {
            let mut probe = probe.lock().unwrap();
            let attempt = probe.starts;
            let is_candidate = attempt == 1;
            assert!(tun.auto_route);
            assert_eq!(tun.sniff, is_candidate);
            assert!(tasks.is_empty());
            if is_candidate {
                assert_eq!(probe.retired.try_recv(), Ok(()));
            }
            if attempt == 2 {
                assert_eq!(probe.rejected.try_recv(), Ok(()));
            }

            tasks.push(probe.workers.pop_front().expect("unexpected TUN start"));
            probe.starts += 1;
            if is_candidate {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, REDIRECT_ERROR));
            }
            Ok(())
        });
        previous.capture = Some(attachment.clone());
        candidate.capture = Some(attachment);

        let mut running = RunningServers::default();
        running.start(&mut previous).await.unwrap();
        assert_eq!(running.tun.len(), 1);

        let mut effects = ReloadEffects::default();
        runtime::reserve(&mut effects, &mut previous, &mut candidate, &mut running)
            .await
            .unwrap();
        let (replacement, ()) = tokio::join!(
            runtime::replace(&mut effects, &mut previous, &mut candidate, &mut running),
            async {
                finish_worker(initial_stop, &retained, 1).await;
                finish_worker(partial_stop, &retained, 2).await;
            },
        );
        let Replacement::Restored(error) = replacement
        else {
            panic!("partially started capture candidate must restore the previous generation");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), REDIRECT_ERROR);
        assert_eq!(retained.upgrade().unwrap().lock().unwrap().starts, 3);
        assert_eq!(running.tun.len(), 1);
        assert_eq!(restored_stopped.try_recv(), Err(TryRecvError::Empty));

        let configurations = [&previous, &candidate];
        let (shutdown, ()) = tokio::join!(
            running.shutdown(&configurations),
            finish_worker(restored_stop, &retained, 3),
        );
        shutdown.unwrap();
        assert_eq!(restored_stopped.try_recv(), Ok(()));
        assert!(retained.upgrade().is_some());
        drop(candidate);
        assert!(retained.upgrade().is_some());
        drop(previous);
        assert!(retained.upgrade().is_none());
    })
    .await
    .expect("managed capture reload did not finish");
}

#[cfg(unix)]
#[tokio::test]
async fn network_reconciliation_does_not_cancel_inflight_refresh() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(10), async {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let cache = root.join("cache");
        std::fs::create_dir(&cache).unwrap();
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = cache.join("rules.json");
        std::fs::write(&path, br#"{"version":1,"rules":[{"domain":["old.example"]}]}"#).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(
            std::time::SystemTime::UNIX_EPOCH
        ).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = root.join("config.yaml");
        std::fs::write(&config, serde_json::json!([
            {"global_settings": {"rule_cache_dir": cache}},
            {"address":"127.0.0.1:0", "protocol":{"type":"socks"}, "rules":[{
                "masks":{"path":path, "url":format!("http://{}/rules.json", listener.local_addr().unwrap()),
                    "download":{"client_chain":"direct", "bootstrap_url":"system"}, "update_interval":"7d"},
                "action":"block"
            }]}
        ]).to_string()).unwrap();
        let mut prepared = prepare(&[config.to_str().unwrap().into()], None).await.unwrap();
        let (events, receiver) = mpsc::channel(1);
        let (ack, mut reconciled) = mpsc::channel(1);
        let mut network = crate::desktop::NetworkSession::with_test_events(receiver, ack);
        let body = br#"{"version":1,"rules":[{"domain":["new.example"]}]}"#;
        let fixture = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            for _ in 0..3 {
                events.send(()).await.unwrap();
                reconciled.recv().await.unwrap();
            }
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
            std::future::pending::<()>().await;
        };
        tokio::select! {
            _result = wait_with_reconciliation(remote_rule_change(&mut prepared), &mut network) => _result.unwrap(),
            _ = fixture => unreachable!(),
        }
        assert_eq!(std::fs::read(path).unwrap(), body);
    }).await.unwrap();
}

async fn load_validated(
    paths: &[String],
    discovered: &mut DiscoverDependencies<'_>,
) -> io::Result<ValidatedConfigs> {
    let configs = config::load_config_files(paths).await?;
    validate_configs(
        paths,
        configs,
        discovered,
        WorkerCount::STANDALONE,
        &Dialer::Native,
    )
    .await
}

#[cfg(unix)]
#[tokio::test]
async fn runtime_reload_retains_a_lost_lease_without_reacquiring_it() {
    for replace_root in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let cache = root.join("cache");
        let config = root.join("config.yaml");
        std::fs::write(
            &config,
            serde_json::json!([
                {"global_settings": {"rule_cache_dir": cache}},
                {"address":"127.0.0.1:0", "protocol":{"type":"socks"}}
            ])
            .to_string(),
        )
        .unwrap();
        let paths = [config.to_str().unwrap().to_owned()];
        let previous = prepare(&paths, None).await.unwrap();
        if replace_root {
            std::fs::rename(&cache, root.join("moved")).unwrap();
            crate::rule_updater::create_cache_directory(&cache).unwrap();
        } else {
            std::fs::remove_file(cache.join("owner.lock")).unwrap();
        }
        let _other = crate::rule_updater::cache_lease(&cache).unwrap();
        let mut lease = previous.cache_lease.clone();
        let configs = config::load_config_files(&paths).await.unwrap();
        load_candidate(
            &paths,
            configs,
            &mut |_, _, _| {},
            preparation::CandidateMode::Runtime,
            Some(&previous),
            CandidateServices {
                browser: &previous.browser,
                clock: &Arc::new(crate::clock::RuntimeClock::default()),
                egress: &EgressSockets::Standalone,
                cache_lease: &mut lease,
                resources: &previous.resources,
                workers: previous.workers,
            },
            &[],
        )
        .await
        .unwrap();
        assert!(std::sync::Arc::ptr_eq(
            lease.as_ref().unwrap(),
            previous.cache_lease.as_ref().unwrap()
        ));
        let error = lease.unwrap().check().unwrap_err();
        assert!(error.to_string().contains("lease lost"), "{error}");
        load_validated(&paths, &mut |_, _, _| {}).await.unwrap();
    }
}

#[tokio::test]
async fn validation_errors_preserve_io_kind_and_file_context() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let missing = directory.path().join("missing.pem");
    let yaml = serde_yaml::to_string(&serde_json::json!([
        {"pem": "missing", "path": missing}
    ]))
    .unwrap();
    std::fs::write(&path, yaml).unwrap();
    let paths = [path.to_str().unwrap().to_owned()];

    let Err(error) = load_validated(&paths, &mut |_, _, _| {}).await else {
        panic!("missing PEM file must reject");
    };
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    let diagnostic = error.to_string();
    assert!(
        diagnostic.contains(&format!("Could not validate config files {paths:?}:")),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("Failed to read PEM file"),
        "{diagnostic}"
    );
}

#[tokio::test]
async fn unchanged_tcp_socket_queues_connections_between_generations() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);
        std::fs::write(
            &path,
            format!("- address: '{address}'\n  protocol: {{type: socks}}\n"),
        )
        .unwrap();
        let paths = [path.to_str().unwrap().to_owned()];
        let mut previous = prepare(&paths, None).await.unwrap();
        let mut running = RunningServers::default();
        running.start(&mut previous).await.unwrap();
        let mut next = prepare(&paths, Some(&previous)).await.unwrap();
        next.tcp = TcpListeners::prepare(&next.validated.configs, &previous.tcp, &[]).unwrap();
        running.stop().await;
        previous.tcp.retain_shared(&next.tcp);
        let mut queued = tokio::net::TcpStream::connect(address).await.unwrap();
        queued.write_all(&[5, 1, 0]).await.unwrap();
        drop(previous);
        assert!(std::net::TcpListener::bind(address).is_err());
        running.start(&mut next).await.unwrap();
        let mut response = [0; 2];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), queued.read_exact(&mut response))
                .await
                .is_err()
        );
        next.tcp.activate();
        queued.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [5, 0]);
        drop(queued);
        running.shutdown(&[&next]).await.unwrap();
        drop(next);
        crate::socket_util::new_tcp_listener(address, 128, None).unwrap();
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn rejected_or_cancelled_activation_does_not_admit_candidate_dns_flows() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(10), async {
        for shutdown in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("config.yaml");
            let paths = [path.to_str().unwrap().to_owned()];
            std::fs::write(
                &path,
                "- address: '127.0.0.1:0'\n  protocol: {type: socks}\n",
            )
            .unwrap();
            let mut previous = prepare(&paths, None).await.unwrap();
            let mut running = RunningServers::default();
            running.start(&mut previous).await.unwrap();

            let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = reservation.local_addr().unwrap();
            drop(reservation);
            let unix_path = directory.path().join("listener.sock");
            std::fs::write(
                &path,
                serde_json::json!([
                    {"dns_group":"candidate", "dns_servers":"udp://127.0.0.1:9", "fake_ip":{
                        "state_file":directory.path().join("state.json"), "max_entries":16
                    }},
                    {"address":address.to_string(), "protocol":{"type":"socks"},
                     "dns":{"servers":"candidate"}},
                    {"path":unix_path, "protocol":{"type":"socks"},
                     "dns":{"servers":"candidate"}}
                ])
                .to_string(),
            )
            .unwrap();
            let mut candidate = prepare(&paths, Some(&previous)).await.unwrap();
            let resolver =
                std::sync::Arc::downgrade(&candidate.dns.get_by_name("candidate").unwrap());
            candidate.tcp =
                TcpListeners::prepare(&candidate.validated.configs, &previous.tcp, &[]).unwrap();
            running.stop().await;
            previous.tcp.retain_shared(&candidate.tcp);
            running.start(&mut candidate).await.unwrap();
            let mut tcp = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut unix = tokio::net::UnixStream::connect(&unix_path).await.unwrap();
            // Pipelined negotiation would open a lease-owning DNS stream without the gate.
            let request = [5, 1, 0, 5, 1, 0, 1, 198, 18, 0, 1, 0, 53];
            tcp.write_all(&request).await.unwrap();
            unix.write_all(&request).await.unwrap();
            for stream in [
                &mut tcp as &mut dyn crate::async_stream::AsyncStream,
                &mut unix,
            ] {
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), stream.read_u8())
                        .await
                        .is_err(),
                    "uncommitted listener admitted a flow"
                );
            }
            if shutdown {
                running.shutdown(&[&previous, &candidate]).await.unwrap();
            } else {
                // Covers failure after listener startup but before activation commits.
                blazecore_application::runtime::restore(
                    &mut ReloadEffects::default(),
                    &mut previous,
                    &mut candidate,
                    &mut running,
                )
                .await
                .unwrap();
            }
            drop(candidate);
            assert!(resolver.upgrade().is_none());

            // Queued clients stay open while the same persistent pool is acquired again.
            let mut next = prepare(&paths, Some(&previous)).await.unwrap();
            running.stop().await;
            next.tcp = TcpListeners::prepare(&next.validated.configs, &previous.tcp, &[]).unwrap();
            running.start(&mut next).await.unwrap();
            let mut queued = tokio::net::UnixStream::connect(&unix_path).await.unwrap();
            queued.write_all(&[5, 1, 0]).await.unwrap();
            next.tcp.activate();
            let mut response = [0; 2];
            queued.read_exact(&mut response).await.unwrap();
            assert_eq!(response, [5, 0]);
            drop((tcp, unix, queued));
            running.shutdown(&[&previous, &next]).await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn activation_discards_candidate_identity_events_but_preserves_reload_events() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("config.yaml");
        let cert = directory.path().join("cert.pem");
        let key = directory.path().join("key.pem");
        let trust = directory.path().join("ca.pem");
        let pair = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
        std::fs::write(&cert, pair.cert.pem()).unwrap();
        std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
        std::fs::write(&trust, pair.cert.pem()).unwrap();
        std::fs::write(
            &config,
            serde_yaml::to_string(&serde_json::json!([
                {"address": "127.0.0.1:18443", "protocol": {"type": "tls", "default_tls_target": {
                    "cert": cert, "key": key, "protocol": {"type": "socks"}
                }}}
            ]))
            .unwrap(),
        )
        .unwrap();
        let paths = [config.to_str().unwrap().to_owned()];
        let (tx, mut changes) = mpsc::channel(1);
        let mut watches = ConfigWatches::new(&paths, tx, false).unwrap();
        let validated = load_validated(&paths, &mut |reload, recovery, root| {
            assert!(!reload.contains(&cert) && !reload.contains(&key));
            assert!(recovery.contains(&cert) && recovery.contains(&key));
            watches.discovered(reload, recovery, root);
        })
        .await
        .unwrap();
        // Native fixture-creation events can arrive after watch registration.
        // Settle both setup queues before isolating the deliberate key write.
        let contents = std::fs::read(&config).unwrap();
        std::fs::write(&config, contents).unwrap();
        changes.recv().await.unwrap();
        while tokio::time::timeout(Duration::from_millis(100), watches.changed(&mut changes))
            .await
            .is_ok()
        {}
        assert!(changes.is_empty());
        assert!(watches.recovery_changes.is_empty());
        // A renewal while preparation is still in progress must not leak into
        // the active reload queue, even if a notifier callback arrives late.
        let late_callback = watches.recovery_tx.clone();
        std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
        while watches.recovery_changes.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(changes.is_empty());
        watches.activated(&validated.reload_files);
        assert!(late_callback.try_send(()).is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), watches.changed(&mut changes))
                .await
                .is_err()
        );

        for changed in [&config, &trust] {
            watches.discovered(
                std::slice::from_ref(&trust),
                &[cert.clone(), key.clone()],
                None,
            );
            let contents = std::fs::read(changed).unwrap();
            std::fs::write(changed, contents).unwrap();
            while changes.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            watches.activated(std::slice::from_ref(&trust));
            assert!(
                changes.try_recv().is_ok(),
                "activation must retain YAML and reload-only dependency events"
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dependencies_are_discovered_before_the_candidate_reads_them() {
    let resources = resources::test_support::new_scope(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("local.json");
    let config = dir.path().join("config.yaml");
    std::fs::write(
        &source,
        r#"{"version":1,"rules":[{"domain":["example.com"]}]}"#,
    )
    .unwrap();
    std::fs::write(
        &config,
        serde_json::json!([{
            "address": "127.0.0.1:0", "protocol": {"type": "socks"},
            "rules": [{"path": source, "action": "block"}]
        }])
        .to_string(),
    )
    .unwrap();
    let paths = [config.to_str().unwrap().to_owned()];
    let configs = config::load_config_files(&paths).await.unwrap();
    let error = load_candidate(
        &paths,
        configs,
        &mut |paths, _, _| {
            assert!(paths.contains(&source));
            std::fs::write(&source, "invalid").unwrap();
        },
        preparation::CandidateMode::Runtime,
        None,
        CandidateServices {
            browser: &Dialer::Native,
            clock: &Arc::new(crate::clock::RuntimeClock::default()),
            egress: &EgressSockets::Standalone,
            cache_lease: &mut None,
            resources: &resources,
            workers: WorkerCount::STANDALONE,
        },
        &[],
    )
    .await
    .err()
    .unwrap();
    assert!(error.to_string().contains("rule source"), "{error}");
}

#[cfg(unix)]
#[tokio::test]
async fn rejected_candidate_and_recovery_watches_exclude_managed_caches() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("cache");
    std::fs::create_dir(&root).unwrap();
    let cache = root.join("rules.json");
    let alias = directory.path().join("alias.json");
    std::fs::write(&cache, "old").unwrap();
    std::os::unix::fs::symlink(&cache, &alias).unwrap();
    let config = directory.path().join("config.yaml");
    std::fs::write(&config, "config").unwrap();
    let (tx, mut changes) = mpsc::channel(1);
    let mut watches = ConfigWatches::new(&[config.to_str().unwrap().into()], tx, false).unwrap();
    watches.discovered(
        std::slice::from_ref(&alias),
        std::slice::from_ref(&cache),
        Some(&root),
    );
    // FSEvents can deliver fixture-creation events after watch registration.
    tokio::time::timeout(Duration::from_secs(3), async {
        std::fs::write(&config, "ready").unwrap();
        changes.recv().await.unwrap();
        while tokio::time::timeout(Duration::from_millis(100), watches.changed(&mut changes))
            .await
            .is_ok()
        {}
    })
    .await
    .unwrap();
    std::fs::write(&cache, "new").unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(250), watches.changed(&mut changes))
            .await
            .is_err()
    );
    std::fs::write(&config, "changed").unwrap();
    tokio::time::timeout(Duration::from_secs(3), watches.changed(&mut changes))
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn reload_debounce_includes_candidate_recovery_events() {
    let (tx, mut changes) = mpsc::channel(1);
    let mut watches = ConfigWatches::new(&[], tx.clone(), true).unwrap();
    let recovery = watches.recovery_tx.clone();
    let task = tokio::spawn(async move { watches.debounce(&mut changes).await });
    tokio::task::yield_now().await;
    for sender in [tx, recovery] {
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(!task.is_finished());
        sender.send(()).await.unwrap();
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_secs(1)).await;
    task.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn fake_dns_rejected_reload_keeps_inherited_guards_without_freezing_live_pool() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let paths = [path.to_str().unwrap().to_owned()];
    std::fs::write(
        &path,
        r#"[{"dns_group":"fake","dns_servers":"udp://127.0.0.1:9","fake_ip":true}]"#,
    )
    .unwrap();
    let live = prepare(&paths, None).await.unwrap();
    let context = live
        .dns
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    context.allocate("before.example", false).unwrap();
    std::fs::write(
        &path,
        r#"[{"dns_group":"ordinary","dns_servers":"udp://198.18.0.5:53"}]"#,
    )
    .unwrap();
    load_validated(&paths, &mut |_, _, _| {}).await.unwrap();
    let error = prepare(&paths, Some(&live)).await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("running configuration until restart")
    );
    context.allocate("after.example", false).unwrap();
}

#[tokio::test]
async fn fake_dns_removed_context_rejects_forwarding_and_override_reload_targets() {
    use serde_json::json;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let paths = [path.to_str().unwrap().to_owned()];
    std::fs::write(
        &path,
        r#"[{"dns_group":"fake","dns_servers":"udp://127.0.0.1:9","fake_ip":true}]"#,
    )
    .unwrap();
    let live = prepare(&paths, None).await.unwrap();
    std::fs::write(&path, "[]").unwrap();
    let removed = prepare(&paths, Some(&live)).await.unwrap();
    assert!(!removed.dns.forbidden_ranges().is_empty());

    for server in [
        json!({"address":"127.0.0.1:1080", "protocol":{"type":"forward", "targets":["198.18.0.5:443"]}}),
        json!({"address":"127.0.0.1:1080", "protocol":{"type":"socks"}, "rules":[{
            "masks":"0.0.0.0/0", "action":"allow", "override_address":"198.18.0.5:443"
        }]}),
    ] {
        std::fs::write(&path, json!([server]).to_string()).unwrap();
        load_validated(&paths, &mut |_, _, _| {}).await.unwrap();
        let error = prepare(&paths, Some(&removed)).await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("running configuration until restart")
        );
    }
}

#[tokio::test]
async fn rollback_keeps_new_fake_dns_pool_unpublished_until_commit() {
    use hickory_resolver::proto::op::ResponseCode;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let paths = [path.to_str().unwrap().to_owned()];
    let shared = serde_json::json!({
        "dns_group":"shared", "dns_servers":"udp://127.0.0.1:9", "fake_ip":{
            "ipv4_range":"203.0.113.0/29", "max_entries":5
        }
    });
    let old = serde_json::json!([
        &shared,
        {"dns_group":"ordinary","dns_servers":"udp://198.18.0.5:53"}
    ]);
    std::fs::write(&path, old.to_string()).unwrap();
    let mut live = prepare(&paths, None).await.unwrap();
    let next = serde_json::json!([
        &shared,
        {"dns_group":"new","dns_servers":"udp://127.0.0.1:9","fake_ip":true}
    ]);
    std::fs::write(&path, next.to_string()).unwrap();

    let mut candidate = prepare(&paths, Some(&live)).await.unwrap();
    let mut running = RunningServers::default();
    let mut effects = ReloadEffects::default();
    assert_eq!(
        fake_dns_reply(&candidate, "new").await,
        (ResponseCode::ServFail, 0)
    );
    assert_eq!(
        fake_dns_reply(&candidate, "shared").await,
        (ResponseCode::NoError, 1)
    );
    blazecore_application::runtime::restore(&mut effects, &mut live, &mut candidate, &mut running)
        .await
        .unwrap();
    assert_eq!(
        fake_dns_reply(&candidate, "new").await,
        (ResponseCode::ServFail, 0)
    );
    assert_eq!(
        fake_dns_reply(&live, "shared").await,
        (ResponseCode::NoError, 1)
    );
    assert!(
        !live
            .dns
            .synthetic_ranges()
            .contains(&"198.18.0.0/15".parse().unwrap())
    );
    drop(candidate);

    let mut candidate = prepare(&paths, Some(&live)).await.unwrap();
    assert_eq!(
        fake_dns_reply(&candidate, "new").await,
        (ResponseCode::ServFail, 0)
    );
    assert!(matches!(
        blazecore_application::runtime::replace(
            &mut effects,
            &mut live,
            &mut candidate,
            &mut running,
        )
        .await,
        blazecore_domain::runtime::Replacement::Applied
    ));
    assert_eq!(
        fake_dns_reply(&candidate, "new").await,
        (ResponseCode::NoError, 1)
    );
    running.shutdown(&[&candidate, &live]).await.unwrap();
}

async fn fake_dns_reply(
    prepared: &PreparedServers,
    group: &str,
) -> (hickory_resolver::proto::op::ResponseCode, usize) {
    use hickory_resolver::proto::op::{Message, Query};
    use hickory_resolver::proto::rr::{Name, RecordType};

    let context = prepared
        .dns
        .get_by_name(group)
        .unwrap()
        .fake_dns_context()
        .unwrap();
    let mut request = Message::query();
    request.add_query(Query::query(
        Name::from_ascii("reload.example").unwrap(),
        RecordType::A,
    ));
    let bytes = context
        .exchange(request.to_vec().unwrap(), false)
        .await
        .unwrap()
        .unwrap();
    let reply = Message::from_vec(&bytes).unwrap();
    (reply.metadata.response_code, reply.answers.len())
}

#[tokio::test]
async fn fake_dns_retained_pools_reject_tun_endpoint_reload_collisions() {
    use crate::config::test_support::tun_config_for_platform;
    use serde_json::json;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let paths = [path.to_str().unwrap().to_owned()];
    std::fs::write(
        &path,
        json!([
            {"dns_group":"fake", "dns_servers":"udp://127.0.0.1:9", "fake_ip":{
                "ipv4_range":"198.18.0.0/29", "ipv6_range":"2001:2::/125", "max_entries":5
            }},
            tun_config_for_platform(json!({"device_name":"tun0", "device_fd":42, "address":"10.99.0.1"})),
        ])
        .to_string(),
    )
    .unwrap();
    let live = prepare(&paths, None).await.unwrap();
    let context = live
        .dns
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    let ip = context.allocate("before.example", false).unwrap();
    for config in [
        json!([{ "dns_group":"fake", "dns_servers":"udp://127.0.0.1:9", "fake_ip":false }]),
        json!([]),
    ] {
        std::fs::write(&path, config.to_string()).unwrap();
        let retained = prepare(&paths, Some(&live)).await.unwrap();
        for field in ["address", "destination"] {
            for (endpoint, allowed) in [
                ("198.18.0.5", false),
                ("::ffff:198.18.0.5", false),
                ("2001:2::5", false),
                ("198.18.0.1", true),
                ("::ffff:198.18.0.1", true),
                ("2001:2::1", true),
                ("10.99.0.1", true),
            ] {
                if cfg!(windows) && (field == "destination" || endpoint.starts_with("::ffff:")) {
                    continue;
                }
                let mut fields = json!({"device_name":"tun0", "device_fd":42});
                fields[field] = endpoint.into();
                let tun = tun_config_for_platform(fields);
                std::fs::write(&path, json!([tun]).to_string()).unwrap();
                load_validated(&paths, &mut |_, _, _| {}).await.unwrap();
                let result = prepare(&paths, Some(&retained)).await;
                if allowed {
                    result.unwrap();
                } else {
                    let error = result.err().expect("retained TUN collision accepted");
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                    assert!(
                        error.to_string().contains("TUN interface/gateway"),
                        "{error}"
                    );
                }
            }
        }
    }
    assert_eq!(
        context.restore(ip).unwrap().as_deref(),
        Some("before.example")
    );
    context.allocate("after.example", false).unwrap();
}

#[tokio::test]
async fn fake_dns_terminal_shutdown_closes_all_registries_after_checkpoint_error() {
    let directory = tempfile::tempdir().unwrap();
    let mut registries = Vec::new();
    let mut contexts = Vec::new();
    for index in 0..2 {
        let path = directory.path().join(format!("config-{index}.yaml"));
        let state = directory.path().join(format!("state-{index}.json"));
        std::fs::write(
            &path,
            serde_json::json!([
                {"dns_group":"fake", "dns_servers":"system", "fake_ip":{"state_file":state}}
            ])
            .to_string(),
        )
        .unwrap();
        let prepared = prepare(&[path.to_str().unwrap().to_owned()], None)
            .await
            .unwrap();
        let context = prepared
            .dns
            .get_by_name("fake")
            .unwrap()
            .fake_dns_context()
            .unwrap();
        context.allocate("before.example", false).unwrap();
        contexts.push(context);
        registries.push(prepared);
    }
    let failed_state = directory.path().join("state-0.json");
    std::fs::remove_file(&failed_state).unwrap();
    std::fs::create_dir(&failed_state).unwrap();
    let marker = std::sync::Arc::new(());
    let owned = marker.clone();
    let mut running = RunningServers::default();
    running.listeners.push(tokio::spawn(async move {
        let _owned = owned;
        std::future::pending::<()>().await;
    }));
    assert!(
        running
            .shutdown(&[&registries[0], &registries[1]])
            .await
            .is_err()
    );
    assert_eq!(std::sync::Arc::strong_count(&marker), 1);
    for context in contexts {
        assert!(context.allocate("after.example", false).is_err());
    }
    let snapshot: serde_json::Value = serde_json::from_reader(
        std::fs::File::open(directory.path().join("state-1.json")).unwrap(),
    )
    .unwrap();
    assert!(
        snapshot["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry[0] == "before.example")
    );
}

#[tokio::test]
async fn preparation_preserves_ipv6_scope_ids_and_port_ranges() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    std::fs::write(
        &path,
        "- address: '[fe80::1%2]:8080-8081'\n  protocol: {type: http}\n",
    )
    .unwrap();
    let prepared = prepare(&[path.to_str().unwrap().to_owned()], None)
        .await
        .unwrap();
    let crate::config::ResolvedConfig::Server(server) = &prepared.validated.configs[0] else {
        panic!()
    };
    let BindLocation::Address(addresses) = &server.bind_location else {
        panic!()
    };
    let resolved: Vec<_> = addresses
        .iter()
        .flat_map(|address| address.to_socket_addrs().unwrap())
        .collect();
    assert_eq!(
        resolved,
        [
            "[fe80::1%2]:8080".parse().unwrap(),
            "[fe80::1%2]:8081".parse().unwrap()
        ]
    );
}
