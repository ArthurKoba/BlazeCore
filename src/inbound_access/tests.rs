use super::*;

fn change(grant: Grant) -> PreparedChange {
    PreparedChange {
        change: Change::Upsert(grant),
        keys: ProtocolKeys::default(),
    }
}

fn vmess_grant(index: u16, clock: Clock) -> (Grant, (Credential, Arc<InboundKey>)) {
    let mut uuid = [0; 16];
    uuid[..2].copy_from_slice(&index.to_be_bytes());
    let credential = vmess_key(&uuid);
    (
        Grant {
            subject: Subject(uuid),
            credentials: vec![credential],
            expires_at: clock.wall.as_secs() + 60,
        },
        (credential, Arc::new(InboundKey::new(&uuid))),
    )
}

#[test]
fn vmess_capacity_rejects_replace_and_upsert_without_applying_either() {
    let access = InboundAccess::default();
    let clock = Clock::read().unwrap();
    let (grants, vmess_keys): (Vec<_>, Vec<_>) = (0..MAX_VMESS_KEYS as u16)
        .map(|index| vmess_grant(index, clock))
        .unzip();
    let (extra, extra_key) = vmess_grant(MAX_VMESS_KEYS as u16, clock);
    let mut state = access.state.lock();
    let replace = PreparedChange {
        change: Change::Replace(grants.clone()),
        keys: ProtocolKeys {
            vmess: vmess_keys.clone(),
            ..Default::default()
        },
    };
    state.apply(0, [0; 32], replace, clock).unwrap();
    let mut excess_grants = grants;
    excess_grants.push(extra.clone());
    let mut excess_keys = vmess_keys;
    excess_keys.push(extra_key.clone());
    let excess = PreparedChange {
        change: Change::Replace(excess_grants),
        keys: ProtocolKeys {
            vmess: excess_keys,
            ..Default::default()
        },
    };
    let upsert = PreparedChange {
        change: Change::Upsert(extra),
        keys: ProtocolKeys {
            vmess: vec![extra_key],
            ..Default::default()
        },
    };
    for rejected in [excess, upsert] {
        assert!(matches!(
            state.apply(1, [1; 32], rejected, clock),
            Err(ApplyError::VmessCapacity)
        ));
        assert_eq!(state.directory.revision(), 1);
        assert_eq!(state.vmess_keys.len(), MAX_VMESS_KEYS);
        assert_eq!(state.directory.grants().count(), MAX_VMESS_KEYS);
    }
}

#[tokio::test(start_paused = true)]
async fn renewing_an_active_grant_preserves_sessions_until_the_new_deadline() {
    let access = InboundAccess::default();
    let start = Clock::read().unwrap();
    let expires_at = start.wall.as_secs() + 10;
    let credential = vless_key(&[2; 16]);
    let grant = Grant {
        subject: Subject([1; 16]),
        credentials: vec![credential],
        expires_at,
    };
    access
        .state
        .lock()
        .apply(0, [0; 32], change(grant.clone()), start)
        .unwrap();
    let session = access.login(credential).unwrap();
    let task = tokio::spawn(session.run(std::future::pending::<io::Result<()>>()));
    tokio::time::advance(Duration::from_secs(2)).await;
    let renewal = Clock {
        wall: start.wall + Duration::from_secs(2),
        monotonic: Instant::now(),
    };
    let extended = Grant {
        expires_at: expires_at + 20,
        ..grant
    };
    access
        .state
        .lock()
        .apply(1, [1; 32], change(extended), renewal)
        .unwrap();

    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(!task.is_finished());
    assert!(access.login(credential).is_some());
    tokio::time::advance(Duration::from_secs(20)).await;
    assert_eq!(
        task.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert!(access.login(credential).is_none());
}

#[test]
fn vmess_capacity_is_checked_before_preparing_credentials() {
    let grant = GrantInput {
        subject: String::new(),
        credentials: (0..=MAX_VMESS_KEYS)
            .map(|_| CredentialInput::Vmess {
                uuid: String::new(),
            })
            .collect(),
        expires_at: 0,
    };
    assert!(matches!(
        GrantChange::Upsert(grant).prepare(),
        Err(PrepareError::VmessCapacity)
    ));
}
