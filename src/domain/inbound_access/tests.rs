use super::*;

fn grant(subject: u8, credential: u8, expires_at: u64) -> Grant {
    Grant {
        subject: Subject([subject; 16]),
        credentials: vec![Credential([credential; 32])],
        expires_at,
    }
}

#[test]
fn rejected_replace_keeps_all_grants_and_revision() {
    let mut directory = Directory::default();
    let first = grant(1, 21, 100);
    let second = grant(2, 22, 100);
    directory
        .apply(
            0,
            [0; 32],
            Change::Replace(vec![first.clone(), second.clone()]),
            50,
        )
        .unwrap();
    let invalid = vec![grant(1, 23, 100), grant(2, 23, 100)];
    assert_eq!(
        directory
            .apply(1, [1; 32], Change::Replace(invalid), 50)
            .err(),
        Some(Error::DuplicateCredential)
    );
    assert_eq!(directory.revision(), 1);
    assert!(directory.grant(first.subject) == Some(&first));
    assert!(directory.grant(second.subject) == Some(&second));
}

#[test]
fn rotate_and_replay_preserve_newer_updates_and_expiry() {
    let mut directory = Directory::default();
    let old = grant(1, 21, 100);
    let rotated = grant(1, 22, 100);
    let other = grant(2, 23, 110);
    directory
        .apply(0, [0; 32], Change::Upsert(old.clone()), 50)
        .unwrap();
    let rotation = directory
        .apply(1, [1; 32], Change::Upsert(rotated.clone()), 50)
        .unwrap();
    assert!(rotation.invalidated == [old.subject]);
    directory
        .apply(2, [2; 32], Change::Upsert(other.clone()), 50)
        .unwrap();
    let retry = directory
        .apply(1, [1; 32], Change::Upsert(rotated.clone()), 100)
        .unwrap();
    assert!(retry.replay);
    assert_eq!(retry.revision, 2);
    assert_eq!(directory.revision(), 3);
    assert!(directory.lookup(old.credentials[0]).is_none());
    assert!(directory.lookup(rotated.credentials[0]).is_some());
    assert!(directory.lookup(other.credentials[0]).is_some());
    assert_eq!(
        directory
            .apply(3, [4; 32], Change::Upsert(rotated), 100)
            .err(),
        Some(Error::InvalidExpiry)
    );
    assert_eq!(
        directory
            .apply(1, [3; 32], Change::Revoke(other.subject), 100)
            .err(),
        Some(Error::StaleRevision)
    );
}
