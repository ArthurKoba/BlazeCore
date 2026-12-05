//! Grants for managed inbounds. The adapter supplies a serialized owner and clocks.
use std::collections::{BTreeMap, HashMap, VecDeque};

pub const MAX_SUBJECTS: usize = 4096;
pub const MAX_LEASE_SECS: u64 = 3600;
pub const MAX_CREDENTIALS: usize = 4;
const RECEIPT_LIMIT: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Subject(pub [u8; 16]);

/// A protocol-scoped digest. The directory never holds wire credentials.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Credential(pub [u8; 32]);

#[derive(Clone, PartialEq, Eq)]
pub struct Grant {
    pub subject: Subject,
    pub credentials: Vec<Credential>,
    pub expires_at: u64,
}

pub enum Change {
    Upsert(Grant),
    Revoke(Subject),
    Replace(Vec<Grant>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    StaleRevision,
    DuplicateSubject,
    DuplicateCredential,
    InvalidExpiry,
    CredentialCount,
    Capacity,
    RevisionExhausted,
}

#[derive(Default)]
struct Grants {
    by_subject: BTreeMap<Subject, Grant>,
    by_credential: HashMap<Credential, Subject>,
}

impl Grants {
    fn upsert(&mut self, mut grant: Grant, now: u64) -> Result<bool, Error> {
        validate_expiry(grant.expires_at, now)?;
        self.validate_credentials(&mut grant)?;
        if self.by_subject.len() == MAX_SUBJECTS && !self.by_subject.contains_key(&grant.subject) {
            return Err(Error::Capacity);
        }
        let changed = self
            .by_subject
            .get(&grant.subject)
            .is_some_and(|old| old.credentials != grant.credentials);
        self.revoke(grant.subject);
        for key in &grant.credentials {
            self.by_credential.insert(*key, grant.subject);
        }
        self.by_subject.insert(grant.subject, grant);
        Ok(changed)
    }

    fn validate_credentials(&self, grant: &mut Grant) -> Result<(), Error> {
        if !(1..=MAX_CREDENTIALS).contains(&grant.credentials.len()) {
            return Err(Error::CredentialCount);
        }
        grant.credentials.sort_unstable();
        if grant.credentials.windows(2).any(|pair| pair[0] == pair[1])
            || grant.credentials.iter().any(|key| {
                self.by_credential
                    .get(key)
                    .is_some_and(|owner| *owner != grant.subject)
            })
        {
            return Err(Error::DuplicateCredential);
        }
        Ok(())
    }

    fn revoke(&mut self, subject: Subject) {
        if let Some(old) = self.by_subject.remove(&subject) {
            for key in old.credentials {
                self.by_credential.remove(&key);
            }
        }
    }

    fn replacement(grants: Vec<Grant>, now: u64) -> Result<Self, Error> {
        let mut next = Self::default();
        for grant in grants {
            if next.by_subject.contains_key(&grant.subject) {
                return Err(Error::DuplicateSubject);
            }
            next.upsert(grant, now)?;
        }
        Ok(next)
    }
}

fn validate_expiry(expires_at: u64, now: u64) -> Result<(), Error> {
    match expires_at.checked_sub(now) {
        Some(1..=MAX_LEASE_SECS) => Ok(()),
        _ => Err(Error::InvalidExpiry),
    }
}

pub struct Applied {
    pub revision: u64,
    pub replay: bool,
    pub invalidated: Vec<Subject>,
}

#[derive(Default)]
pub struct Directory {
    revision: u64,
    grants: Grants,
    receipts: VecDeque<(u64, [u8; 32])>,
}

impl Directory {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn grants(&self) -> impl Iterator<Item = &Grant> {
        self.grants.by_subject.values()
    }

    pub fn grant(&self, subject: Subject) -> Option<&Grant> {
        self.grants.by_subject.get(&subject)
    }

    pub fn lookup(&self, credential: Credential) -> Option<&Grant> {
        self.grant(*self.grants.by_credential.get(&credential)?)
    }

    pub fn apply(
        &mut self,
        expected: u64,
        fingerprint: [u8; 32],
        change: Change,
        now: u64,
    ) -> Result<Applied, Error> {
        if expected != self.revision {
            return self.replay(expected, fingerprint);
        }
        let revision = expected.checked_add(1).ok_or(Error::RevisionExhausted)?;
        let invalidated = self.change(change, now)?;
        self.revision = revision;
        if self.receipts.len() == RECEIPT_LIMIT {
            self.receipts.pop_front();
        }
        self.receipts.push_back((expected, fingerprint));
        Ok(Applied {
            revision,
            replay: false,
            invalidated,
        })
    }

    fn replay(&self, expected: u64, fingerprint: [u8; 32]) -> Result<Applied, Error> {
        self.receipts
            .contains(&(expected, fingerprint))
            .then(|| Applied {
                revision: expected + 1,
                replay: true,
                invalidated: Vec::new(),
            })
            .ok_or(Error::StaleRevision)
    }

    fn change(&mut self, change: Change, now: u64) -> Result<Vec<Subject>, Error> {
        match change {
            Change::Upsert(grant) => {
                let subject = grant.subject;
                let changed = self.grants.upsert(grant, now)?;
                Ok(changed.then_some(subject).into_iter().collect())
            }
            Change::Revoke(subject) => {
                let existed = self.grant(subject).is_some();
                self.grants.revoke(subject);
                Ok(existed.then_some(subject).into_iter().collect())
            }
            Change::Replace(grants) => self.replace(grants, now),
        }
    }

    fn replace(&mut self, grants: Vec<Grant>, now: u64) -> Result<Vec<Subject>, Error> {
        let next = Grants::replacement(grants, now)?;
        let invalidated = self
            .grants()
            .filter(|old| {
                next.by_subject
                    .get(&old.subject)
                    .is_none_or(|new| new.credentials != old.credentials)
            })
            .map(|old| old.subject)
            .collect();
        self.grants = next;
        Ok(invalidated)
    }
}

#[cfg(test)]
mod tests;
