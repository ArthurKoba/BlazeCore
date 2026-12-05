use blazecore_domain::inbound_access::{
    Change, Credential, Error, Grant, MAX_CREDENTIALS, Subject,
};
use hyper::{Method, Response, StatusCode};
use serde::Deserialize;
use uuid::{Uuid, Variant};

use super::{Body, error, json};
use crate::inbound_access::{
    ApplyError, InboundAccess, MAX_VMESS_KEYS, PreparedChange, ProtocolKeys, TuicCredential,
    anytls_key, hysteria2_key, naive_key, trojan_key, vless_key, vmess_key,
};

pub(super) fn route(method: &Method, access: &InboundAccess, body: &[u8]) -> Response<Body> {
    match *method {
        Method::GET => json(StatusCode::OK, &access.snapshot()),
        Method::POST => mutate(access, body),
        _ => error(StatusCode::METHOD_NOT_ALLOWED, "use GET or POST"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mutation {
    epoch: String,
    revision: u64,
    change: MutationKind,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum MutationKind {
    Upsert { grant: GrantFields },
    Revoke { subject: String },
    Replace { grants: Vec<GrantFields> },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantFields {
    subject: String,
    credentials: Vec<CredentialFields>,
    expires_at: u64,
}

#[derive(Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case", deny_unknown_fields)]
enum CredentialFields {
    Vless { uuid: String },
    Trojan { password: String },
    Vmess { uuid: String },
    Anytls { password: String },
    Naiveproxy { username: String, password: String },
    Hysteria2 { password: String },
    Tuic { uuid: String, password: String },
}

impl CredentialFields {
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
                keys.vmess.push((digest, std::sync::Arc::new(key)));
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

impl GrantFields {
    fn vmess_count(&self) -> usize {
        self.credentials
            .iter()
            .filter(|key| matches!(key, CredentialFields::Vmess { .. }))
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

impl MutationKind {
    fn vmess_count(&self) -> usize {
        match self {
            Self::Upsert { grant } => grant.vmess_count(),
            Self::Revoke { .. } => 0,
            Self::Replace { grants } => grants.iter().map(GrantFields::vmess_count).sum(),
        }
    }

    fn into_change(self) -> Option<PreparedChange> {
        let mut keys = ProtocolKeys::default();
        let change = match self {
            Self::Upsert { grant } => Change::Upsert(grant.into_grant(&mut keys)?),
            Self::Revoke { subject } => Change::Revoke(Subject(*uuid_v4(&subject)?.as_bytes())),
            Self::Replace { grants } => Change::Replace(
                grants
                    .into_iter()
                    .map(|grant| grant.into_grant(&mut keys))
                    .collect::<Option<_>>()?,
            ),
        };
        Some(PreparedChange { change, keys })
    }
}

fn mutate(access: &InboundAccess, body: &[u8]) -> Response<Body> {
    let Ok(input) = serde_json::from_slice::<Mutation>(body) else {
        return error(StatusCode::BAD_REQUEST, "invalid inbound access request");
    };
    if input.change.vmess_count() > MAX_VMESS_KEYS {
        return apply_error(ApplyError::VmessCapacity);
    }
    let Some(change) = input.change.into_change() else {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid subject or protocol credential",
        );
    };
    let fingerprint = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, body);
    match access.apply(
        &input.epoch,
        input.revision,
        fingerprint.as_ref().try_into().expect("SHA256 length"),
        change,
    ) {
        Ok(receipt) => json(StatusCode::OK, &receipt),
        Err(failure) => apply_error(failure),
    }
}

fn apply_error(failure: ApplyError) -> Response<Body> {
    let (status, message) = match failure {
        ApplyError::WrongEpoch | ApplyError::Change(Error::StaleRevision) => (
            StatusCode::CONFLICT,
            "inbound access epoch or revision changed",
        ),
        ApplyError::Clock | ApplyError::Change(Error::RevisionExhausted) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "inbound access update unavailable",
        ),
        ApplyError::Change(Error::Capacity) => (
            StatusCode::INSUFFICIENT_STORAGE,
            "inbound subject limit reached",
        ),
        ApplyError::VmessCapacity => (
            StatusCode::INSUFFICIENT_STORAGE,
            "managed VMess credential limit reached",
        ),
        ApplyError::Change(Error::DuplicateSubject | Error::DuplicateCredential) => (
            StatusCode::CONFLICT,
            "duplicate inbound subject or credential",
        ),
        ApplyError::Change(Error::InvalidExpiry) => (
            StatusCode::BAD_REQUEST,
            "lease expiry must be within the next hour",
        ),
        ApplyError::Change(Error::CredentialCount) => (
            StatusCode::BAD_REQUEST,
            "each grant requires one to four credentials",
        ),
    };
    error(status, message)
}
