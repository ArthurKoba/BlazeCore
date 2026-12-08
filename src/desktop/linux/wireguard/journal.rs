//! One namespace lease and one durable record for the complete native generation.
use super::super::journal::Journal as NamespaceJournal;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, io, os::fd::BorrowedFd, sync::Arc};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FenceIdentity {
    pub(super) table: String,
    pub(super) policy_fingerprint: [u8; 32],
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Generation {
    version: u8,
    fingerprint: [u8; 32],
    interfaces: BTreeMap<String, serde_json::Value>,
    filter_pending: bool,
    fence_pending: bool,
    fence_authorized: bool,
    fence_identity: Option<FenceIdentity>,
    indices: std::collections::BTreeMap<String, u32>,
}
struct Shared {
    journal: NamespaceJournal,
    record: Mutex<Generation>,
}
#[derive(Clone)]
pub(super) struct Journal {
    shared: Arc<Shared>,
    key: String,
    pub(super) namespace: String,
}
impl Journal {
    pub(super) fn lock(fingerprint: [u8; 32]) -> io::Result<Self> {
        let journal = NamespaceJournal::lock_wireguard()?;
        let record = journal.load_record::<Generation>()?.unwrap_or(Generation {
            version: 5,
            fingerprint,
            interfaces: BTreeMap::new(),
            filter_pending: false,
            fence_pending: false,
            fence_authorized: false,
            fence_identity: None,
            indices: BTreeMap::new(),
        });
        if record.version != 5
            || record.fingerprint != fingerprint
            || record.fence_authorized != record.fence_identity.is_some()
        {
            return Err(io::Error::other(
                "native generation journal requires its original canonical interface and peer set",
            ));
        }
        let namespace = journal.namespace.clone();
        Ok(Self {
            shared: Arc::new(Shared {
                journal,
                record: Mutex::new(record),
            }),
            key: String::new(),
            namespace,
        })
    }
    pub(super) fn interface(&self, key: &str) -> Self {
        Self {
            shared: self.shared.clone(),
            key: key.to_owned(),
            namespace: self.namespace.clone(),
        }
    }
    pub(super) fn lease(&self) -> BorrowedFd<'_> {
        self.shared.journal.lease()
    }
    pub(super) fn pending_filter(&self) -> bool {
        self.shared.record.lock().filter_pending
    }
    pub(super) fn pending_fence(&self) -> bool {
        self.shared.record.lock().fence_pending
    }
    pub(super) fn fence_authorized(&self) -> bool {
        self.shared.record.lock().fence_authorized
    }
    pub(super) fn fence_matches(&self, identity: &FenceIdentity) -> bool {
        let record = self.shared.record.lock();
        record.fence_authorized && record.fence_identity.as_ref() == Some(identity)
    }
    pub(super) fn filter_indices(&self) -> Option<std::collections::BTreeMap<String, u32>> {
        let record = self.shared.record.lock();
        (record.filter_pending || record.fence_pending || record.fence_authorized)
            .then(|| record.indices.clone())
    }
    pub(super) fn arm_filter(
        &self,
        indices: &std::collections::BTreeMap<String, u32>,
        fence: &FenceIdentity,
    ) -> io::Result<()> {
        self.change(|record| {
            record.indices = indices.clone();
            record.filter_pending = true;
            record.fence_authorized = true;
            record.fence_identity = Some(fence.clone());
        })
    }
    pub(super) fn arm_fence(&self) -> io::Result<()> {
        self.change(|record| record.fence_pending = true)
    }
    pub(super) fn clear_filters(&self) -> io::Result<()> {
        self.change(|record| {
            record.filter_pending = false;
            record.fence_pending = false;
            record.fence_authorized = false;
            record.fence_identity = None;
            record.indices.clear();
        })
    }
    pub(super) fn load_record<T: DeserializeOwned>(&self) -> io::Result<Option<T>> {
        self.shared
            .record
            .lock()
            .interfaces
            .get(&self.key)
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(io::Error::other)
    }
    pub(super) fn save_record<T: Serialize>(&self, value: &T) -> io::Result<()> {
        let value = serde_json::to_value(value).map_err(io::Error::other)?;
        self.change(|record| {
            record.interfaces.insert(self.key.clone(), value);
        })
    }
    pub(super) fn clear(&self) -> io::Result<()> {
        self.change(|record| {
            record.interfaces.remove(&self.key);
        })
    }
    fn change(&self, edit: impl FnOnce(&mut Generation)) -> io::Result<()> {
        durable_update(&mut self.shared.record.lock(), edit, |next| {
            self.persist(next)
        })
    }
    fn persist(&self, record: &Generation) -> io::Result<()> {
        if record.interfaces.is_empty()
            && !record.filter_pending
            && !record.fence_pending
            && !record.fence_authorized
        {
            self.shared.journal.clear()
        } else {
            self.shared.journal.save_record(record)
        }
    }
}

fn durable_update(
    record: &mut Generation,
    edit: impl FnOnce(&mut Generation),
    persist: impl FnOnce(&Generation) -> io::Result<()>,
) -> io::Result<()> {
    let mut next = record.clone();
    edit(&mut next);
    persist(&next)?;
    *record = next;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_journal_clear_retains_recovery_authority_for_retry() {
        let mut record = Generation {
            version: 5,
            fingerprint: [1; 32],
            interfaces: BTreeMap::from([("native0".into(), serde_json::json!({"owned":true}))]),
            filter_pending: true,
            fence_pending: true,
            fence_authorized: true,
            fence_identity: Some(FenceIdentity {
                table: "owned_fence".into(),
                policy_fingerprint: [2; 32],
            }),
            indices: BTreeMap::from([("native0".into(), 2)]),
        };
        let error = durable_update(
            &mut record,
            |next| {
                next.interfaces.clear();
                next.filter_pending = false;
                next.fence_pending = false;
                next.indices.clear();
            },
            |_| Err(io::Error::other("injected durable failure")),
        );
        assert!(error.is_err());
        assert!(record.interfaces.contains_key("native0"));
        assert!(record.filter_pending && record.fence_pending);
        assert_eq!(record.indices["native0"], 2);
        durable_update(
            &mut record,
            |next| {
                next.interfaces.clear();
            },
            |_| Ok(()),
        )
        .unwrap();
        assert!(record.interfaces.is_empty());
        assert!(record.filter_pending && record.fence_pending);
    }
    #[test]
    fn failed_guard_journal_write_does_not_claim_guard_ownership() {
        let mut record = Generation {
            version: 5,
            fingerprint: [1; 32],
            interfaces: BTreeMap::new(),
            filter_pending: false,
            fence_pending: false,
            fence_authorized: false,
            fence_identity: None,
            indices: BTreeMap::new(),
        };
        assert!(
            durable_update(
                &mut record,
                |next| {
                    next.filter_pending = true;
                    next.fence_pending = true;
                },
                |_| Err(io::Error::other("injected durable failure"))
            )
            .is_err()
        );
        assert!(!record.filter_pending && !record.fence_pending);
    }
    #[test]
    fn failed_stop_phase_write_retains_predeclared_fence_authority() {
        let mut record = Generation {
            version: 5,
            fingerprint: [1; 32],
            interfaces: BTreeMap::new(),
            filter_pending: true,
            fence_pending: false,
            fence_authorized: true,
            fence_identity: Some(FenceIdentity {
                table: "owned_fence".into(),
                policy_fingerprint: [2; 32],
            }),
            indices: BTreeMap::from([("native0".into(), 2)]),
        };
        assert!(
            durable_update(
                &mut record,
                |next| next.fence_pending = true,
                |_| Err(io::Error::other("injected phase I/O failure"))
            )
            .is_err()
        );
        assert!(record.fence_authorized && record.filter_pending);
        assert!(!record.fence_pending);
        assert_eq!(record.indices["native0"], 2);
    }
}
