use blazecore_domain::inbound_access::Error;
use hyper::{Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Body, error, json};
use crate::inbound_access::{
    ApplyError, CredentialInput, GrantChange, GrantInput, InboundAccess, PrepareError, Receipt,
    Snapshot, SubjectSnapshot,
};

pub(super) fn route(method: &Method, access: &InboundAccess, body: &[u8]) -> Response<Body> {
    match *method {
        Method::GET => json(StatusCode::OK, &SnapshotResponse::from(access.snapshot())),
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

impl From<CredentialFields> for CredentialInput {
    fn from(fields: CredentialFields) -> Self {
        match fields {
            CredentialFields::Vless { uuid } => Self::Vless { uuid },
            CredentialFields::Trojan { password } => Self::Trojan { password },
            CredentialFields::Vmess { uuid } => Self::Vmess { uuid },
            CredentialFields::Anytls { password } => Self::Anytls { password },
            CredentialFields::Naiveproxy { username, password } => {
                Self::Naiveproxy { username, password }
            }
            CredentialFields::Hysteria2 { password } => Self::Hysteria2 { password },
            CredentialFields::Tuic { uuid, password } => Self::Tuic { uuid, password },
        }
    }
}

impl From<GrantFields> for GrantInput {
    fn from(fields: GrantFields) -> Self {
        Self {
            subject: fields.subject,
            credentials: fields.credentials.into_iter().map(Into::into).collect(),
            expires_at: fields.expires_at,
        }
    }
}

impl From<MutationKind> for GrantChange {
    fn from(kind: MutationKind) -> Self {
        match kind {
            MutationKind::Upsert { grant } => Self::Upsert(grant.into()),
            MutationKind::Revoke { subject } => Self::Revoke(subject),
            MutationKind::Replace { grants } => {
                Self::Replace(grants.into_iter().map(Into::into).collect())
            }
        }
    }
}

#[derive(Serialize)]
struct MutationResponse<'a> {
    epoch: &'a str,
    revision: u64,
    replay: bool,
}

impl<'a> From<Receipt<'a>> for MutationResponse<'a> {
    fn from(receipt: Receipt<'a>) -> Self {
        Self {
            epoch: receipt.epoch,
            revision: receipt.revision,
            replay: receipt.replay,
        }
    }
}

#[derive(Serialize)]
struct SnapshotResponse<'a> {
    epoch: &'a str,
    revision: u64,
    subjects: Vec<SubjectResponse>,
}

impl<'a> From<Snapshot<'a>> for SnapshotResponse<'a> {
    fn from(snapshot: Snapshot<'a>) -> Self {
        Self {
            epoch: snapshot.epoch,
            revision: snapshot.revision,
            subjects: snapshot.subjects.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Serialize)]
struct SubjectResponse {
    subject: String,
    expires_at: Option<u64>,
    active_sessions: usize,
    upload: String,
    download: String,
}

impl From<SubjectSnapshot> for SubjectResponse {
    fn from(snapshot: SubjectSnapshot) -> Self {
        Self {
            subject: Uuid::from_bytes(snapshot.subject.0).to_string(),
            expires_at: snapshot.expires_at,
            active_sessions: snapshot.active_sessions,
            upload: snapshot.upload.to_string(),
            download: snapshot.download.to_string(),
        }
    }
}

fn mutate(access: &InboundAccess, body: &[u8]) -> Response<Body> {
    let Ok(input) = serde_json::from_slice::<Mutation>(body) else {
        return error(StatusCode::BAD_REQUEST, "invalid inbound access request");
    };
    let change = match GrantChange::from(input.change).prepare() {
        Ok(change) => change,
        Err(PrepareError::VmessCapacity) => return apply_error(ApplyError::VmessCapacity),
        Err(PrepareError::InvalidCredential) => {
            return error(
                StatusCode::BAD_REQUEST,
                "invalid subject or protocol credential",
            );
        }
    };
    let fingerprint = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, body);
    match access.apply(
        &input.epoch,
        input.revision,
        fingerprint.as_ref().try_into().expect("SHA256 length"),
        change,
    ) {
        Ok(receipt) => json(StatusCode::OK, &MutationResponse::from(receipt)),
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

#[cfg(test)]
mod tests {
    use blazecore_domain::inbound_access::Subject;
    use serde_json::json;

    use super::*;

    #[test]
    fn snapshot_preserves_uuid_and_full_width_decimal_counters() {
        let subject = "a39ed410-a5ee-404a-86a3-b7d9912000b7";
        let snapshot = Snapshot {
            epoch: "current-epoch",
            revision: 12,
            subjects: vec![SubjectSnapshot {
                subject: Subject(*Uuid::parse_str(subject).unwrap().as_bytes()),
                expires_at: None,
                active_sessions: 1,
                upload: u64::MAX,
                download: 9_007_199_254_740_993,
            }],
        };
        assert_eq!(
            serde_json::to_value(SnapshotResponse::from(snapshot)).unwrap(),
            json!({
                "epoch": "current-epoch",
                "revision": 12,
                "subjects": [{
                    "subject": subject,
                    "expires_at": null,
                    "active_sessions": 1,
                    "upload": "18446744073709551615",
                    "download": "9007199254740993"
                }]
            })
        );
    }
}
