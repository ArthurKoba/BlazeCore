use std::collections::BTreeMap;
use std::sync::Arc;

use blazecore_domain::inbound_access::{Change, Credential, Error, Grant};
use zeroize::Zeroizing;

use super::{ApplyError, InboundAccess, State, credential_key};

pub(super) type TuicKeys = BTreeMap<[u8; 16], Arc<TuicCredential>>;

pub(crate) struct TuicCredential {
    uuid: [u8; 16],
    digest: Credential,
    password: Zeroizing<String>,
}

impl TuicCredential {
    pub(crate) fn new(uuid: [u8; 16], password: Zeroizing<String>) -> Self {
        let digest = credential_key(b"tuic", &[&uuid, password.as_bytes()]);
        Self {
            uuid,
            digest,
            password,
        }
    }

    pub(crate) fn digest(&self) -> Credential {
        self.digest
    }

    pub(crate) fn password(&self) -> &[u8] {
        self.password.as_bytes()
    }
}

impl InboundAccess {
    pub(crate) fn tuic_credential(&self, uuid: &[u8; 16]) -> Option<Arc<TuicCredential>> {
        self.state.lock().tuic_keys.get(uuid).cloned()
    }
}

impl State {
    pub(super) fn updated_tuic_keys(
        &self,
        change: &Change,
        incoming: Vec<TuicCredential>,
    ) -> Result<TuicKeys, ApplyError> {
        let mut keys = BTreeMap::new();
        if let Change::Upsert(Grant { subject, .. }) | Change::Revoke(subject) = change {
            keys.extend(self.tuic_keys.iter().filter_map(|(uuid, material)| {
                let grant = self.directory.lookup(material.digest)?;
                (grant.subject != *subject).then(|| (*uuid, material.clone()))
            }));
        }
        for material in incoming {
            if keys.insert(material.uuid, Arc::new(material)).is_some() {
                return Err(ApplyError::Change(Error::DuplicateCredential));
            }
        }
        Ok(keys)
    }
}
