//! Validates managed credentials and prepares protocol-specific authentication material.
use std::sync::Arc;

use blazecore_domain::inbound_access::{Change, Credential, Grant, MAX_CREDENTIALS, Subject};
use uuid::{Uuid, Variant};

use super::{
    MAX_VMESS_KEYS, PreparedChange, ProtocolKeys, TuicCredential, anytls_key, hysteria2_key,
    naive_key, trojan_key, vless_key, vmess_key,
};

pub(crate) enum GrantChange {
    Upsert(GrantInput),
    Revoke(String),
    Replace(Vec<GrantInput>),
}

pub(crate) struct GrantInput {
    pub subject: String,
    pub credentials: Vec<CredentialInput>,
    pub expires_at: u64,
}

#[derive(Debug)]
pub(crate) enum PrepareError {
    VmessCapacity,
    InvalidCredential,
}

pub(crate) enum CredentialInput {
    Vless { uuid: String },
    Trojan { password: String },
    Vmess { uuid: String },
    Anytls { password: String },
    Naiveproxy { username: String, password: String },
    Hysteria2 { password: String },
    Tuic { uuid: String, password: String },
}

impl CredentialInput {
    fn into_key(self, subject: Uuid, keys: &mut ProtocolKeys) -> Option<Credential> {
        match self {
            Self::Vless { uuid } => {
                let credential = uuid_v4(&uuid)?;
                (credential != subject).then(|| vless_key(credential.as_bytes()))
            }
            Self::Trojan { password } if managed_password(&password, subject) => Some(trojan_key(
                &crate::trojan_handler::create_password_hash(&password),
            )),
            Self::Trojan { .. } => None,
            Self::Anytls { password } => managed_password(&password, subject)
                .then(|| anytls_key(&crate::anytls::password_hash(&password))),
            Self::Hysteria2 { password } => {
                managed_password(&password, subject).then(|| hysteria2_key(password.as_bytes()))
            }
            Self::Naiveproxy { username, password } => (base64url_characters(&username, 32)
                && managed_password(&password, subject))
            .then(|| {
                naive_key(crate::naiveproxy::encode_credentials(&username, &password).as_bytes())
            }),
            Self::Vmess { uuid } => {
                let uuid = uuid_v4(&uuid).filter(|uuid| *uuid != subject)?;
                let digest = vmess_key(uuid.as_bytes());
                let key = crate::vmess::inbound_key::InboundKey::new(uuid.as_bytes());
                keys.vmess.push((digest, Arc::new(key)));
                Some(digest)
            }
            Self::Tuic { uuid, password } => {
                let password = zeroize::Zeroizing::new(password);
                let uuid = uuid_v4(&uuid).filter(|uuid| *uuid != subject)?;
                if !managed_password(&password, subject) {
                    return None;
                }
                let credential = TuicCredential::new(*uuid.as_bytes(), password);
                let digest = credential.digest();
                keys.tuic.push(credential);
                Some(digest)
            }
        }
    }
}

fn managed_password(password: &str, subject: Uuid) -> bool {
    base64url_characters(password, 128) && uuid_v4(password) != Some(subject)
}

fn base64url_characters(value: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn uuid_v4(value: &str) -> Option<Uuid> {
    let uuid = Uuid::parse_str(value).ok()?;
    (uuid.get_version_num() == 4 && uuid.get_variant() == Variant::RFC4122).then_some(uuid)
}

impl GrantInput {
    fn vmess_count(&self) -> usize {
        self.credentials
            .iter()
            .filter(|key| matches!(key, CredentialInput::Vmess { .. }))
            .count()
    }

    fn into_grant(self, keys: &mut ProtocolKeys) -> Option<Grant> {
        if !(1..=MAX_CREDENTIALS).contains(&self.credentials.len()) {
            return None;
        }
        let subject = uuid_v4(&self.subject)?;
        let credentials = self
            .credentials
            .into_iter()
            .map(|credential| credential.into_key(subject, keys))
            .collect::<Option<_>>()?;
        Some(Grant {
            subject: Subject(*subject.as_bytes()),
            credentials,
            expires_at: self.expires_at,
        })
    }
}

impl GrantChange {
    fn vmess_count(&self) -> usize {
        match self {
            Self::Upsert(grant) => grant.vmess_count(),
            Self::Revoke(_) => 0,
            Self::Replace(grants) => grants.iter().map(GrantInput::vmess_count).sum(),
        }
    }

    pub(crate) fn prepare(self) -> Result<PreparedChange, PrepareError> {
        if self.vmess_count() > MAX_VMESS_KEYS {
            return Err(PrepareError::VmessCapacity);
        }
        self.prepare_keys().ok_or(PrepareError::InvalidCredential)
    }

    fn prepare_keys(self) -> Option<PreparedChange> {
        let mut keys = ProtocolKeys::default();
        let change = match self {
            Self::Upsert(grant) => Change::Upsert(grant.into_grant(&mut keys)?),
            Self::Revoke(subject) => Change::Revoke(Subject(*uuid_v4(&subject)?.as_bytes())),
            Self::Replace(grants) => Change::Replace(
                grants
                    .into_iter()
                    .map(|grant| grant.into_grant(&mut keys))
                    .collect::<Option<_>>()?,
            ),
        };
        Some(PreparedChange { change, keys })
    }
}
