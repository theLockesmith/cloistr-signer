# Cloistr Signer API Reference

This document describes the HTTP API for Cloistr Signer.

**Base URL:** `https://signer.cloistr.xyz` (or your self-hosted instance)

## Table of Contents

- [Health](#health)
- [Keys](#keys)
- [Permissions](#permissions)
- [Policies](#policies)
- [Tokens](#tokens)
- [Pending Requests](#pending-requests)
- [Users](#users)
- [bunker:// URI](#bunker-uri)
- [nostrconnect://](#nostrconnect)
- [NIP-05](#nip-05)
- [Audit](#audit)
- [Metrics](#metrics)

---

## Health

### GET /health

Overall health status.

**Response:**
```json
{
  "status": "ok",
  "timestamp": "2026-02-18T12:00:00Z"
}
```

### GET /health/live

Liveness probe - is the process running?

**Response:** `200 OK` with same format as `/health`

### GET /health/ready

Readiness probe - can the service handle requests?

**Response:** `200 OK` with same format as `/health`

---

## Keys

### GET /api/v1/keys

List all signing keys.

**Response:**
```json
[
  {
    "id": "abc123",
    "name": "My Key",
    "pubkey": "0123456789abcdef...",
    "created_at": "2026-02-18T12:00:00Z"
  }
]
```

### POST /api/v1/keys

Create a new signing key.

**Request:**
```json
{
  "name": "My Key",
  "private_key": "nsec1... or hex (optional)",
  "single_grant": false
}
```

If `private_key` is omitted, a new keypair is generated.

`single_grant` (optional, default `false`, fixed at creation) chooses how the
key holds client grants:

- `false` (a person's key): one grant per signed-in app, side by side. Signing
  in to a second app never signs the first out. A grant stored without
  `expires_at` expires 30 days after its last use (each use pushes it back,
  written at most once a day).
- `true` (an automated role key, e.g. the fleet's): one live grant per slot. A
  new client takes the slot only with `replace`, and the previous grant is
  revoked. The fleet custody tooling sets this on the keys it creates.

Key responses include `single_grant`.

**Response:** `201 Created`
```json
{
  "id": "abc123",
  "name": "My Key",
  "pubkey": "0123456789abcdef...",
  "created_at": "2026-02-18T12:00:00Z"
}
```

### GET /api/v1/keys/{id}

Get a specific key by ID.

**Response:**
```json
{
  "id": "abc123",
  "name": "My Key",
  "pubkey": "0123456789abcdef...",
  "created_at": "2026-02-18T12:00:00Z"
}
```

**Errors:**
- `404 Not Found` - Key does not exist

### DELETE /api/v1/keys/{id}

Delete a key.

**Response:** `204 No Content`

**Errors:**
- `404 Not Found` - Key does not exist

---

## Permissions

### GET /api/v1/keys/{id}/permissions

List permissions for a key.

**Response:**
```json
[
  {
    "key_id": "pubkey123...",
    "user_pubkey": "clientpubkey456...",
    "methods": ["sign_event", "get_public_key"],
    "allowed_kinds": [1, 4],
    "expires_at": "2026-03-18T12:00:00Z"
  }
]
```

### POST /api/v1/keys/{id}/permissions

Create or update a permission.

**Request:**
```json
{
  "user_pubkey": "clientpubkey456...",
  "methods": ["sign_event", "get_public_key", "nip44_encrypt", "nip44_decrypt"],
  "allowed_kinds": [1, 4, 7],
  "expires_at": "2026-03-18T12:00:00Z"
}
```

| Field | Required | Description |
|-------|----------|-------------|
| `user_pubkey` | Yes | Client's public key (64 hex chars) |
| `methods` | Yes | Allowed NIP-46 methods |
| `allowed_kinds` | No | Restrict to specific event kinds |
| `expires_at` | No | Permission expiration, fixed (it does not slide). Omitted: an existing grant keeps its expiry; a new grant on a `single_grant` key never expires, and on any other key expires 30 days after its last use. A past time is refused (400). |
| `slot` | No | `default` (everyday) or `publisher`. Omitted: an existing grant keeps its slot; a new grant goes in `default`. |
| `replace` | No | `single_grant` keys only: must be `true` for a new client to take a slot another client's live grant holds (that grant is then revoked). On other keys a new client is simply added. |

If the client already holds a live grant on this key, the request amends it in
place: methods and kinds are replaced, while slot, expiry, app details and
creation time stay unless named. Naming a different slot for an existing grant
is refused (409); revoke it first. On a `single_grant` key, a new client in an
occupied slot without `replace` is refused (409), so a role's other grant is
never revoked as a side effect.

**Response:** `200 OK` with the stored permission, including its `slot`.

### DELETE /api/v1/keys/{id}/permissions/{pubkey}

Delete a permission.

**Response:** `204 No Content`

---

## Policies

Policies are reusable permission templates.

### GET /api/v1/policies

List all policies.

**Response:**
```json
[
  {
    "id": "policy123",
    "name": "Read Only",
    "description": "Can only read public key",
    "rules": [
      {
        "id": "rule1",
        "policy_id": "policy123",
        "method": "get_public_key",
        "max_usage": 0
      }
    ],
    "created_at": "2026-02-18T12:00:00Z"
  }
]
```

### POST /api/v1/policies

Create a policy.

**Request:**
```json
{
  "name": "Full Access",
  "description": "Can sign any event",
  "rules": [
    {
      "method": "sign_event",
      "allowed_kinds": [],
      "max_usage": 0
    },
    {
      "method": "get_public_key"
    }
  ]
}
```

**Response:** `201 Created`

### GET /api/v1/policies/{id}

Get a specific policy.

### DELETE /api/v1/policies/{id}

Delete a policy.

---

## Tokens

Tokens are one-time redeemable access grants.

### GET /api/v1/tokens?key_id={id}

List tokens for a key.

**Response:**
```json
[
  {
    "id": "token123",
    "policy_id": "policy456",
    "key_id": "key789",
    "client_name": "My App",
    "expires_at": "2026-02-19T12:00:00Z",
    "redeemed_at": null,
    "created_at": "2026-02-18T12:00:00Z"
  }
]
```

### POST /api/v1/tokens

Create a token.

**Request:**
```json
{
  "policy_id": "policy456",
  "key_id": "key789",
  "client_name": "My App",
  "expires_at": "2026-02-19T12:00:00Z"
}
```

**Response:** `201 Created`

### GET /api/v1/tokens/{id}

Get a specific token.

### POST /api/v1/tokens/{id}/redeem

Redeem a token to create permissions.

**Request:**
```json
{
  "user_pubkey": "clientpubkey..."
}
```

**Response:** `200 OK` with created permission

**Errors:**
- `400 Bad Request` - Token already redeemed
- `400 Bad Request` - Token expired

### DELETE /api/v1/tokens/{id}

Delete a token.

---

## Pending Requests

Authorization requests waiting for approval.

### GET /api/v1/requests?key_pubkey={pubkey}

List pending requests, optionally filtered by key.

**Response:**
```json
[
  {
    "id": "req123",
    "key_pubkey": "keypubkey...",
    "client_pubkey": "clientpubkey...",
    "method": "sign_event",
    "params": ["event-json"],
    "created_at": "2026-02-18T12:00:00Z",
    "expires_at": "2026-02-18T12:01:00Z"
  }
]
```

### GET /api/v1/requests/{id}

Get a specific pending request.

### POST /api/v1/requests/{id}/approve

Approve a pending request.

**Request (optional):**
```json
{
  "methods": ["sign_event"],
  "allowed_kinds": [1]
}
```

If body is provided, creates a permission with those settings.

**Response:** `200 OK`

### POST /api/v1/requests/{id}/deny

Deny a pending request.

**Response:** `200 OK`

---

## Users

User account management.

### POST /api/v1/users/register

Register a new user.

**Request:**
```json
{
  "username": "alice",
  "email": "alice@example.com",
  "password": "securepassword123"
}
```

**Response:** `201 Created`
```json
{
  "id": "user123",
  "username": "alice",
  "email": "alice@example.com",
  "role": "user",
  "created_at": "2026-02-18T12:00:00Z"
}
```

### POST /api/v1/users/login

Log in to get a JWT token.

**Request:**
```json
{
  "username": "alice",
  "password": "securepassword123",
  "mfa_code": "123456"
}
```

`mfa_code` is required if MFA is enabled.

**Response:**
```json
{
  "token": "eyJhbGciOiJIUzI1NiIs...",
  "user": {
    "id": "user123",
    "username": "alice",
    "role": "user"
  }
}
```

### POST /api/v1/users/logout

Sign out **everywhere**: ends every session of the account (and revokes their
Vault tokens), drops every stay-signed-in seal, unloads the account's keys and
revokes every app consent. Clears this browser's cookies.

**Headers:** `Authorization: Bearer <token>`

**Response:** `200 OK`

### POST /api/v1/users/session/logout

Sign out of **this session only**: ends the session the presented token
belongs to, revokes its Vault token, deletes its own stay-signed-in seals, and
clears this browser's auth and split-half cookies. Other sessions, their
seals and app consents are untouched. Loaded keys are untouched too, unless
this was the account's last unexpired session: then its keys are unloaded and
locked, as with signing out everywhere. Idempotent: no token, an
already-ended session or a session-less token still returns `200`. The web
UI's "Log Out" uses this; "Sign Out Everywhere" uses `/users/logout`.

**Headers:** `Authorization: Bearer <token>` (or the `auth_token` cookie)

**Response:** `200 {"message": "signed out of this session"}`

### GET /api/v1/session

"Am I signed in, and as whom?" for the shared login UI. Accepts the
`auth_token` cookie or a bearer token. No side effects: it never loads or
unlocks a key and never touches the session (for "can this sign-in still
sign?" use `GET /api/v1/users/session`). `Cache-Control: no-store`.

**Response:** always `200`
- signed out (no token, an invalid or expired token, or an ended session): `{"authenticated": false}`
- signed in: `{"authenticated": true, "pubkey": "<hex>"}`, the signing pubkey, else the account's platform pubkey

No keys are listed.

### GET /api/v1/users/me

Get current user info.

**Headers:** `Authorization: Bearer <token>`

**Response:**
```json
{
  "id": "user123",
  "username": "alice",
  "email": "alice@example.com",
  "role": "user",
  "mfa_enabled": true,
  "pubkey": "npub1...",
  "created_at": "2026-02-18T12:00:00Z"
}
```

### POST /api/v1/users/mfa/setup

Set up MFA (TOTP).

**Headers:** `Authorization: Bearer <token>`

**Response:**
```json
{
  "secret": "JBSWY3DPEHPK3PXP",
  "qr_url": "otpauth://totp/Coldforge:alice?secret=...",
  "backup_codes": ["12345678", "87654321", ...]
}
```

### POST /api/v1/users/mfa/verify

Verify MFA code and enable MFA.

**Request:**
```json
{
  "code": "123456"
}
```

**Response:** `200 OK`

### POST /api/v1/users/mfa/disable

Disable MFA.

**Request:**
```json
{
  "code": "123456"
}
```

**Response:** `200 OK`

### GET /api/v1/users/sessions

List active sessions.

**Headers:** `Authorization: Bearer <token>`

**Response:**
```json
[
  {
    "id": "session123",
    "created_at": "2026-02-18T12:00:00Z",
    "expires_at": "2026-02-19T12:00:00Z",
    "ip_address": "192.168.1.1",
    "user_agent": "Mozilla/5.0..."
  }
]
```

### DELETE /api/v1/users/sessions

Revoke all sessions (logout everywhere).

**Headers:** `Authorization: Bearer <token>`

**Response:** `200 OK`

---

## bunker:// URI

### GET /api/v1/bunker/{id}

Generate a bunker:// connection URI for a key.

**Response:**
```json
{
  "uri": "bunker://pubkey123...?relay=wss://relay.cloistr.xyz&secret=onetimesecret"
}
```

The secret is one-time use and expires after 24 hours.

---

## nostrconnect://

### POST /api/v1/nostrconnect

Connect to an app using a nostrconnect:// URI.

**Request:**
```json
{
  "uri": "nostrconnect://apppubkey?relay=wss://relay.example.com&metadata=...",
  "key_id": "key123"
}
```

**Response:**
```json
{
  "success": true,
  "app_pubkey": "apppubkey...",
  "relay": "wss://relay.example.com"
}
```

---

## NIP-05

### GET /.well-known/nostr.json

NIP-05 identifier verification.

**Query Parameters:**
- `name` - The name to look up. Without it, or when keys of different accounts share
  the name, the answer is empty.

**Response:**
```json
{
  "names": {
    "alice": "pubkey123..."
  }
}
```

---

## Audit

### GET /api/v1/audit

Query audit logs. **Requires sign-in** (`401` otherwise). An admin sees every
event. Anyone else sees only their own: events they performed, events about
their account, and events about their signing keys or Lightning wallet keys.
The filters narrow that set and never widen it, so `?actor=<someone else>`
returns nothing to a non-admin.

Events live in each pod's memory (newest first, at most 100 per response), so
a response covers only that pod, and only since its last restart.

**Query Parameters:**
- `type` - Event type filter
- `actor` - Actor filter (user ID or client pubkey)
- `target` - Target filter

**Response:**
```json
[
  {
    "id": "audit123",
    "type": "key_created",
    "actor": "pubkey...",
    "target": "key123",
    "metadata": {},
    "timestamp": "2026-02-18T12:00:00Z"
  }
]
```

---

## Metrics

### GET /metrics

Prometheus metrics endpoint.

**Response:** Prometheus text format

```
# HELP signer_keys_managed Number of signing keys managed
# TYPE signer_keys_managed gauge
signer_keys_managed 5

# HELP signer_requests_total Total signing requests
# TYPE signer_requests_total counter
signer_requests_total{method="sign_event"} 100
```

---

## NIP-46 Methods

The signer supports these NIP-46 methods via the Nostr relay protocol:

| Method | Description |
|--------|-------------|
| `connect` | Establish session |
| `ping` | Health check |
| `get_public_key` | Return signer pubkey |
| `get_relays` | List connected relays |
| `sign_event` | Sign a Nostr event |
| `nip04_encrypt` | NIP-04 encryption |
| `nip04_decrypt` | NIP-04 decryption |
| `nip44_encrypt` | NIP-44 encryption |
| `nip44_decrypt` | NIP-44 decryption |

---

## Error Responses

All errors return JSON:

```json
{
  "error": "error message"
}
```

Common HTTP status codes:

| Code | Meaning |
|------|---------|
| `400` | Bad request (invalid input) |
| `401` | Unauthorized (missing/invalid token) |
| `403` | Forbidden (insufficient permissions) |
| `404` | Not found |
| `409` | Conflict (resource already exists) |
| `500` | Internal server error |

---

## Authentication

Most endpoints require authentication via JWT token:

```
Authorization: Bearer eyJhbGciOiJIUzI1NiIs...
```

Obtain a token via `POST /api/v1/users/login`.

Some endpoints (like health checks and NIP-05) are public.


### Lightning (LNURL-auth) login confirmation

With `LIGHTNING_CONFIRM_FIRST_LOGIN=true`, a linking key's first Lightning login
in each browser does not sign in straight away. This defends against link-mode login CSRF: an
attacker links the victim's wallet key to the attacker's own account, and the
victim's later logins open the attacker's account.

`GET /api/v1/users/lightning/status?session_id=` then answers, for a key this
browser has not confirmed, `200 {"success": false, "status": "confirm_account", "username": "<account>"}`
and sets no cookie. Show "You are signing in as <username>. Is this your account?"

The confirmation is per browser, not per key. Answering yes sets an HttpOnly,
Secure, SameSite=Strict, host-only marker cookie (`ln_confirmed_<id>`, path
`/api/v1/users/lightning`, 400 days) signed over the key and the account it
opens. Only that marker skips the prompt. The key's stored `confirmed_at` is a
record and never skips it: otherwise an attacker who got the victim's wallet to
sign one attacker-started login challenge could answer yes in the attacker's
own browser and silence the prompt for the victim. The poll and confirm
requests must send cookies (`credentials: 'include'` or same-origin).

`POST /api/v1/users/lightning/confirm` `{"session_id": "...", "confirm": true|false}` (no auth;
the session_id from the challenge response is the proof):

| Result | Body |
|---|---|
| confirm=true | `200 {"success": true, "username"}` + auth cookie, exactly as a status poll, plus the browser's marker cookie; later logins with this key in this browser sign in directly, other browsers still ask |
| confirm=false | `200 {"success": false, "status": "unlinked"}`, no cookie; the key is unlinked from that account (audit `lightning_key.rejected`) |
| unknown / expired / used | `400 {"success": false, "status": "expired"}` |
| wallet not signed yet | `409 {"success": false, "status": "pending"}` |
| no confirmation needed (a link challenge, or this browser already confirmed the key) | `409 {"success": false, "status": "not_required"}`; poll status instead |

Link challenges carry LUD-04 `action=link` (login challenges `action=login`), so
wallets show "link" rather than "log in". Every link records `lightning_key.linked`.
