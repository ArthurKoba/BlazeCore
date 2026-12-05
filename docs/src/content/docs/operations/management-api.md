---
title: "Local Management API"
description: Administer managed inbound access and the running BlazeCore configuration.
---

The standalone process exposes this versioned API on a private Unix socket when enabled.
BlazeCore owns the access, revocation, and accounting rules. The caller decides which
subjects are entitled to access and supplies the corresponding grants. A subject keeps
its identity and traffic totals when its protocol credential changes.

```yaml
- clash_api_path: /run/blazecore/admin.sock
  secret: replace-with-a-long-random-secret
  management_api: true

- name: managed-vless
  address: "127.0.0.1:8443"
  protocol:
    type: vless
    managed_users: true
```

The socket requires an owner-only directory and has mode `0600`. Every request uses
`Authorization: Bearer <secret>`. The management routes require a listener with
`management_api: true` and no CORS origins. See the [Clash controller](/routing/clash-controller/)
for socket setup and request limits. Managed VLESS, VMess, Trojan, AnyTLS, NaiveProxy,
Hysteria2, and TUIC inbounds in an instance share the same directory. Use either
`managed_users: true` or `user_id` on a VLESS or VMess inbound. Trojan and Hysteria2
inbounds use either `managed_users: true` or `password`.
AnyTLS and NaiveProxy inbounds use either `managed_users: true` or `users`.
TUIC accepts `managed_users: true` or a static `uuid` and `password` pair.
Managed VLESS and AnyTLS disallow protocol authentication fallback.

The OCI image runs as UID and GID `65532`. To place the socket on a volume,
give the socket directory to that UID in the container and set its mode to
`0700`. A controller sharing the socket needs the corresponding user identity
and must supply the bearer token. With rootless Docker, check ownership from
inside the container because the host maps these IDs to different values.

Admission belongs to the inner proxy protocol. TLS, REALITY, and XHTTP carry its
authenticated session. XHTTP over QUIC uses the same grants as XHTTP over TCP.
[WireGuard and AmneziaWG](/protocols/wireguard/) authenticate configured peer
public keys and enforce allowed IP ranges. Add, remove, or rotate peer keys
in the server configuration and apply it through `/v1/runtime/reload`.
Activation recreates the tunnel endpoints, so existing peers reconnect.
The subject snapshots apply to managed proxy sessions. WireGuard diagnostics
report peer handshake age and tunnel counters separately.

## Inbound grants and traffic totals

`GET /v1/inbound-access` returns the process `epoch`, access `revision`, and a `subjects`
array. A subject reports `subject`, `expires_at`, `active_sessions`, `upload`, and
`download`. Byte counts are cumulative across live and closed flows. They use the
Clash controller relay accounting points, saturate at the unsigned 64-bit maximum,
and are encoded as decimal strings for exact parsing. The snapshot omits credentials.
Read totals from this endpoint and keep the last collected values per epoch if you
need durable accounting. The active-flow view contains current connections only.
The `subjects` array is sorted by subject UUID. For H2Mux, AnyTLS, Hysteria2, and TUIC,
the authenticated carrier counts as one session and its child flows contribute
to the byte totals.
NaiveProxy authenticates each HTTP/2 CONNECT independently. Its session count
is the number of admitted CONNECT tunnels. Revocation affects the subject's
tunnels even when other subjects share the HTTP/2 connection.
An already-cancelled relay may still be winding down when a snapshot is taken.

`POST /v1/inbound-access` applies one JSON change against the given epoch and revision:

```json
{
  "epoch": "dbb1e58a-38f7-4e29-bcf9-b81a206c7e9e",
  "revision": 0,
  "change": {
    "op": "upsert",
    "grant": {
      "subject": "5b9726bc-f1b4-411f-b5ab-be64d13e599f",
      "credentials": [
        {"protocol": "vless", "uuid": "b7ffbaab-0f38-47c7-bbe3-3be37facbf1b"}
      ],
      "expires_at": 1800000000
    }
  }
}
```

Generate distinct random UUIDv4 values for subjects and VLESS, VMess, or TUIC credentials.
The `credentials` array accepts one to four entries. VLESS and VMess entries use
`protocol: vless` or `protocol: vmess`, and `uuid`. Trojan, AnyTLS, and Hysteria2
entries use `protocol: trojan`, `protocol: anytls`, or `protocol: hysteria2`, and
`password`. TUIC entries use `protocol: tuic`, `uuid`, and `password`. Each
TUIC credential UUID must be unique within the directory. Rotating its password
revokes the sessions authenticated by the previous grant. TUIC needs the
password for its session's TLS exporter. The directory keeps the password in
process memory and clears its stored copy when the credential is dropped.
NaiveProxy entries use
`protocol: naiveproxy`, `username`, and `password`. Usernames accept 1–32 unpadded
base64url characters. Passwords accept 1–128 characters from that alphabet.
Generate random protocol credentials and assign each one to a single subject.
`expires_at` is an absolute Unix timestamp in seconds, up to 3600 seconds ahead
of the server clock. Replace the illustrative timestamp with an expiry calculated
at request time.

| `op` | Field | Effect |
| --- | --- | --- |
| `upsert` | `grant` | Add or replace one grant. A different credential revokes the old one. |
| `revoke` | `subject` | Remove the grant by subject UUID. |
| `replace` | `grants` | Validate and replace all grants atomically. An empty array revokes all access. |

Duplicate subjects or credentials within a replacement are rejected. Revoking,
changes to a subject's credential set, and expiry cancel its sessions.
Renewing a still-valid lease with the same credential set preserves its sessions.
The server converts an accepted expiry into a monotonic deadline for new logins
and live sessions. Wall-clock corrections do not change that deadline.

Successful writes return `epoch`, applied `revision`, and `replay`. A byte-for-byte
retry of any of the last 64 accepted writes returns its original revision with
`replay: true`. Other stale writes return HTTP 409. Fetch the current snapshot before
reconciling. Inbound-grant writes accept up to 4 MiB, enough to replace 4096 subjects
in compact JSON. Each epoch can track up to 4096 subject identities, and each
subject may open up to 64 concurrent authenticated sessions. The instance accepts
up to 256 VMess credentials at once because VMess tests candidate keys against
the Auth ID during authentication.
Expired VMess credentials still occupy directory entries until removed by a
revoke or replacement request.

Reload preserves grants and totals. Restart creates an empty admission directory
and a new epoch. Until the caller restores valid grants, managed inbounds deny
access. Active leases expire even when the caller is unavailable. Revoked or expired
subjects remain queryable until restart. A consumer requiring durable totals must
collect them and detect epoch changes. A crash can lose bytes observed after the
last collection.

Credentials authenticate protocol sessions as a subject. Device enrollment
requires separate proof that a device controls its own key. Issuing distinct
credentials per device allows rotation, but a copied credential can open another
session with the same authority.

## Configuration and readiness

`GET /v1/runtime` returns the process `epoch` and a consistent snapshot of the
published configuration `generation` and `ready`. It returns HTTP 503 while the
runtime is starting, activating a configuration, or stopping. The generation is
`null` before the first publication. A ready runtime has activated its service graph.
Monitor route health separately.

`POST /v1/runtime/reload` accepts `epoch` and `generation` as JSON. Write the candidate
files out of band. The process reloads its configured files using the same validation,
activation and rollback as file-triggered reload. The endpoint works with
`--no-reload`. With watches enabled, a file change may already be applied before
the request arrives. The generation check detects that race.

A successful response carries the applied `epoch` and `generation`. Stale requests
return HTTP 409. Invalid or rolled-back candidates return HTTP 422. After a timeout
or interrupted response, read `GET /v1/runtime` to determine the applied generation.
Changes to the management listener require a restart.
