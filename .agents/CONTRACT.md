# Authentication API — Contract

<!-- index -->
Read this file in parts. Each range is `first-last` as the file stands now — open one with the Read
tool's `offset`/`limit`, or `sed -n 'first,lastp'`.

- `108-122` **At a glance**
- `123-893` **API**
  - `130-135` Health
    - `132-135` GET /api/health
  - `136-149` Bootstrap
    - `141-144` GET /api/v1/dev/setup
    - `145-149` POST /api/v1/dev/setup
  - `150-412` Accounts & Sessions
    - `152-168` POST /api/v1/users/create
    - `169-175` POST /api/v1/users/login/available
    - `176-200` POST /api/v1/users/login
    - `201-204` GET /api/v1/users/logout
    - `205-225` Login gate
    - `226-247` Credential gate
    - `248-279` Mobile clients
    - `280-288` Session flags
    - `289-298` GET /api/v1/users/me/available
    - `299-334` GET /api/v1/users/me · PATCH /api/v1/users/me · DELETE /api/v1/users/me
    - `335-357` Deletion requirements
    - `358-392` Verification
    - `393-401` Email confirmation
    - `402-412` Password reset
  - `413-451` OAuth providers
    - `425-451` Sign-in from a native app
  - `452-475` Personal JWT Tokens
  - `476-603` Two-Factor Authentication
    - `487-490` GET /api/v1/users/2fa
    - `491-503` TOTP
    - `504-511` WebAuthn / Passkeys
    - `512-521` Backup codes
    - `522-587` Mobile approval
    - `588-603` Delegated approvals
  - `604-722` Mobile devices
    - `616-621` POST /api/v1/mobile/challenge
    - `622-629` GET /api/v1/mobile
    - `630-637` GET /api/v1/mobile/keylog
    - `638-656` Key-log statements
    - `657-661` GET /api/v1/mobile/actions
    - `662-688` POST /api/v1/mobile
    - `689-703` PUT /api/v1/mobile
    - `704-722` POST /api/v1/mobile/login
  - `723-772` Administration
    - `729-743` Users — grant `users:read` / `users:write`
    - `744-761` Roles — grant `roles:read` / `roles:write`
    - `762-772` Permissions — grant `permissions:read` / `permissions:write`
  - `773-785` Username gate and setup defaults
  - `786-792` Token revocations at start
  - `793-812` Browser helpers
  - `813-893` Errors
- `894-1275` **Events / Queries**
  - `900-1029` Triggers
    - `902-913` auth_user:created
    - `914-924` auth_user:registered
    - `925-930` auth_user:confirmed
    - `931-946` user:role-update
    - `947-956` auth_send:confirm
    - `957-961` auth_send:reset
    - `962-998` auth_oauth:first-callback
    - `999-1005` auth_token:expires
    - `1006-1020` auth_mobile:approval
    - `1021-1029` auth_mobile:replaced
  - `1030-1133` Provides
    - `1037-1050` auth_user-encrypt *(query)*
    - `1051-1062` auth_verify-signature *(query)*
    - `1063-1067` auth_keylog:state *(query)*
    - `1068-1075` auth_keylog:append *(query)*
    - `1076-1084` auth_keylog:unlink *(query)*
    - `1085-1092` auth_action:accept *(query)*
    - `1093-1097` auth_action:result *(query)*
    - `1098-1102` auth_ledger:flush *(query)*
    - `1103-1112` auth_mobile:verify-client *(query)*
    - `1113-1119` auth_mobile:fingerprint *(query)*
    - `1120-1125` auth_mobile:approval-state *(query)*
    - `1126-1133` auth_mobile:resolve *(query)*
  - `1134-1275` Consumes
    - `1136-1166` auth_user:delete *(query, fan-out)*
    - `1167-1185` auth_user:delete:requirements *(query, fan-out)*
    - `1186-1194` auth_delete:unconfirmed *(signal)*
    - `1195-1208` peering_integrity *(provider, only with `peering`)*
    - `1209-1243` peering_record *(only with `peering`)*
    - `1244-1251` auth_login:admit *(query, fan-out)*
    - `1252-1259` auth_credentials:admit *(query, fan-out)*
    - `1260-1269` auth_mobile:delegate *(query)*
    - `1270-1275` auth_page:confirmation · auth_page:reset · auth_page:invalid *(queries)*
<!-- /index -->

The public integration surface of the `auth` additive: the REST API it exposes
and the event-bus contracts it emits and consumes.

`auth` is headless. All routes are served under the additive's API mount
(`<prefix>/api`), versioned under `/v1`. It has no frontend and registers no app
pages.

Terminology used throughout this document:

- **Signal** — a fire-and-forget event (`events.trigger` / `events.event`).
- **Query** — a request/response contract (`events.query` / `events.request`).
- **public** — declared with `internal=False`; also reachable by browser clients
  over the events websocket. **internal** contracts are server-side only but may
  still be consumed across additives.

## At a glance

|                  |                                                                                                                                                                                                                                                                                                                                                   |
|------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Mount            | REST under `/auth/api`, versioned `/v1`; no pages, no frontend                                                                                                                                                                                                                                                                                    |
| Requires         | WebFluid `>=1.0.0rc1`; extensions `scheduling`, `sqlalchemy`, `security`, `events`, `cache`, `jwt`                                                                                                                                                                                                                                                |
| Gates            | session (`require_user` → verified email → `require_2fa`), admin `is_admin` + grant, **mobile client** (`X-Client-Ident` + platform user agent)                                                                                                                                                                                                   |
| Secret           | `MOBILE_SECRET` → `AUTH_MOBILE_SECRET` (`[auth]` in the app config, generated)                                                                                                                                                                                                                                                                    |
| Config           | `AUTH_2FA_ISSUER`, `AUTH_2FA_BACKUP_CODE_COUNT`, `AUTH_2FA_BACKUP_CODE_DIGITS`, `AUTH_2FA_WEBAUTHN_RP_ID`, `AUTH_2FA_WEBAUTHN_RP_NAME`, `AUTH_2FA_WEBAUTHN_ORIGIN`, `AUTH_ADMIN_ROLE_REQUIRES_2FA`, `AUTH_PROVIDER_APP_REDIRECTS`, `AUTH_PROVIDER_APP_TTL`, `AUTH_JWT_MAX_DAYS`, `AUTH_TOKEN_EXPIRY_EVENT_DEADLINE`, `AUTH_LEDGER_FLUSH_INTERVAL` |
| Emits            | `auth_user:created`, `auth_user:registered`, `auth_user:confirmed`, `user:role-update`, `auth_send:confirm`, `auth_send:reset`, `auth_oauth:first-callback`, `auth_token:expires`, `auth_mobile:approval`, `auth_mobile:replaced`                                                                                                                 |
| Provides         | `auth_mobile:verify-client`, `auth_user-encrypt`, `auth_verify-signature`, `auth_keylog:*`, `auth_action:*`, `auth_ledger:flush`, `auth_mobile:fingerprint`, `auth_mobile:approval-state`, `auth_mobile:resolve`                                                                                                                                  |
| Extension points | `auth_user:delete` (fan-out), `auth_user:delete:requirements` (fan-out), `auth_login:admit` (fan-out), `auth_credentials:admit` (fan-out), `auth_mobile:delegate`, `auth_page:*`, `auth_delete:unconfirmed`                                                                                                                                       |

---

# API

Authentication for most routes is a session cookie established at login. Admin
routes additionally require the caller to be an administrator **and** hold a
named permission grant. Selected routes are rate-limited or CSRF-protected as
noted.

## Health

### GET /api/health

Liveness probe. Returns `{ "status": "ok", "timestamp": <iso8601> }`. No auth.

## Bootstrap

One-time initial setup, only available in debug builds before any user or role
exists.

### GET /api/v1/dev/setup

Returns `{ "available": bool }` — whether initial setup can still run.

### POST /api/v1/dev/setup

Creates the first administrator account and its role.
Request: `InitialSetup` (`admin_user: CreateUser`, `admin_role: RoleSchema`).

## Accounts & Sessions

### POST /api/v1/users/create

Registers a new user (rate-limited 10/hour). Request: `CreateUser` (`username`,
`email`, `password`, `roles`). On success signs the caller in and emits
`auth_user:created`. Subject to the *Login gate* (method `register`).

- `roles` exists only because the schema is shared with the admin API: a registration must leave it out
  or send `[]`; any role answers `400 ROLES_NOT_ALLOWED`. Roles are granted through *Administration*.
- A username or email in use answers `409 CREDENTIALS_TAKEN`; a username refused by a gate answers the
  gate's code (see *Username gate and setup defaults*).
- An invalid `username` or `password` answers FastAPI's `422` (see *Errors*): the username carries
  `msg: "Value error, INVALID_USERNAME"`, the password the policy codes in `ctx.error.errors`
  (`MIN_LENGTH_8`, `MIN_LOWER_1`, `MIN_UPPER_1`, `MIN_DIGITS_1`, `MIN_SPECIAL_1`).
- The answer is `{ "status": "ok" }` with the `csrf_token` cookie set. The address is verified at once
  when nobody handles `auth_user:created` (see *Verification*); otherwise the account answers
  `401 EMAIL_NOT_VERIFIED` on gated routes until the link of the confirmation mail is opened.

### POST /api/v1/users/login/available

A gated session check, not a lookup of an identity: behind `require_user` (with CSRF), it answers
`{ "available": false }` to a signed-in session and a `4xx` to anyone else (`401` without a session, `403`
without a valid CSRF token). `utils.js` does not use it; it and every client deciding between a login and
an account screen read `GET /api/v1/users/me/available`, which never fails for an anonymous visitor.

### POST /api/v1/users/login

Signs a user in (rate-limited 10/minute). Request: `LoginUser` (`username`,
`password`). Establishes the session; may require a second factor (see 2FA).
Subject to the *Login gate* (method `password`). An unknown account and a wrong
password take the same time and answer the same `401 INVALID_CREDENTIALS`: for an
unknown account the password is verified against a decoy hash. An account that
only signs in through a provider answers `400 PROVIDER_ONLY`.

For an account with a mobile device the password alone establishes **nothing**:
the answer is `{ "status": "mobile_2fa", "delegated": false, "number": <10–99>,
"expires": <seconds>, "fallback": bool }` instead of `{ "status": "ok" }`, and the
session only holds the open approval — see *Mobile approval* below. When another
additive took over the approval (see *Delegated approvals*), the answer carries
`"delegated": true` and the approval's id as `approval` instead of a number.

**Second factor after the password.** For an account with TOTP, WebAuthn or backup codes (and no
device) the answer is `{ "status": "ok" }` with the `csrf_token` cookie, but the session has not passed
the second factor: every route behind `require_2fa` answers `401 TWO_FA_REQUIRED` until the client
completes one of `POST /api/v1/users/2fa/totp/verify` (`{ "code" }`),
`POST /api/v1/users/2fa/webauthn/verify` → `/verify/complete`, or `POST /api/v1/users/2fa/backup/verify`
(`{ "code" }`), which mark the session as verified (`2fa_verified`). `GET /api/v1/users/2fa` tells the
client which factors the account has. Signing in again with a signed-in session answers
`400 ALREADY_LOGGED_IN`.

### GET /api/v1/users/logout

Ends the current session.

### Login gate

Every route that would establish a session from credentials first asks the
fan-out query `auth_login:admit` (see *Consumes*) with
`{ "method": <method>, "provider": <name, provider methods only> }`:

| Method         | Route                                                                            |
|----------------|----------------------------------------------------------------------------------|
| `password`     | `POST /api/v1/users/login`                                                       |
| `register`     | `POST /api/v1/users/create`                                                      |
| `setup`        | `POST /api/v1/dev/setup`                                                         |
| `provider`     | `GET /api/v1/{provider}/login` and its callback, unless they carry an app ticket |
| `app-provider` | `POST /api/v1/{provider}/app` and `POST /api/v1/{provider}/app/exchange`         |
| `device`       | `POST /api/v1/mobile/login`                                                      |

A handler answers `null` (or `true`) to admit, or a refusal code
(`^[A-Z][A-Z0-9_]{2,63}$`), which `auth` answers as `403 <code>`; any other
answer refuses with `403 LOGIN_NOT_ADMITTED`. A handler that raises refuses the
sign-in with `503 LOGIN_GATE_FAILED`. Handlers run inside the request, so they
can inspect it. Without a handler nothing changes.

### Credential gate

Every route that changes a credential of the signed-in account first asks the
fan-out query `auth_credentials:admit` (see *Consumes*) with
`{ "credential": <credential>, "user_id": <int> }`:

| Credential     | Route                                                                                                                                    |
|----------------|------------------------------------------------------------------------------------------------------------------------------------------|
| `password`     | `PATCH /api/v1/users/me` with `new_password`                                                                                             |
| `username`     | `PATCH /api/v1/users/me` with a `username` that differs from the current one                                                             |
| `totp`         | `POST /api/v1/users/2fa/totp`, `DELETE /api/v1/users/2fa/totp`, and `POST /api/v1/users/2fa/totp/verify` while the secret is unconfirmed |
| `webauthn`     | `POST /api/v1/users/2fa/webauthn/register`, `POST …/webauthn/register/verify`, `DELETE /api/v1/users/2fa/webauthn`                       |
| `backup_codes` | `POST /api/v1/users/2fa/backup`, `DELETE /api/v1/users/2fa/backup`                                                                       |

Checking a second factor (a confirmed TOTP, a WebAuthn assertion, a backup code)
changes nothing and is not gated. The gate runs before the current password or
the submitted code is checked, after the 2FA routes' own `401 TWO_FA_REQUIRED`
for an unverified session. Answers follow the login
gate: `null` (or `true`) admits, a refusal code is answered as `403 <code>`, any
other answer as `403 CREDENTIAL_NOT_ADMITTED`, and a handler that raises refuses
the change with `503 CREDENTIAL_GATE_FAILED`. Without a handler nothing changes.

### Mobile clients

Routes that only an app on the account's phone calls are restricted to **mobile
clients**. A mobile client sends two headers:

- `X-Client-Ident` with the deployment's `AUTH_MOBILE_SECRET` (environment
  `MOBILE_SECRET` in the `[auth]` section of the app config; `wf create app`
  generates it). `auth` refuses to start without it under `wf run`.
- `User-Agent` in product form with the platform first:
  `<product>/<version> (<android|ios>[; <detail>])`, for example
  `myapp/1.0.0 (android; com.example.app)`. Browsers, crawlers, monitors and
  generic HTTP libraries do not identify like this.

Anything else is answered `401 INVALID_CLIENT` (missing or wrong secret) or
`401 INVALID_USER_AGENT`. The secret is compared in constant time. It ships inside
the app binary, so it keeps foreign apps and casual scripts off a deployment; it
is not a cryptographic guarantee — every sensitive device route additionally
requires the device's signature.

| Route                                            | Why it is mobile-only                 |
|--------------------------------------------------|---------------------------------------|
| `POST /api/v1/mobile/challenge`                  | starts a device registration or login |
| `GET` / `POST` / `PUT /api/v1/mobile`            | reads or binds the device keys        |
| `GET /api/v1/mobile/keylog`, `/mobile/actions`   | the device's own trust data           |
| `POST /api/v1/mobile/login`                      | device sign-in                        |
| `GET /api/v1/users/2fa/mobile/pending`           | the device asks for its open approval |
| `POST /api/v1/users/2fa/mobile/approve`, `/deny` | the device settles an approval        |

Other additives apply the same check to their own app-only routes through the
query `auth_mobile:verify-client` (see *Provides*), so a deployment has one mobile
secret and one definition of a mobile client.

### Session flags

The session cookie carries `user_id` and `2fa_verified` (framework) and, for a
session opened by the account's device or on its behalf, `mobile: true`. Such a
session cannot replace the device keys (`PUT /api/v1/mobile` answers
`403 REAUTHENTICATION_REQUIRED`) and deletes the account only with a signed
action. `auth` sets it on `POST /api/v1/mobile/login`; another additive that opens
a session on the device's behalf sets it as well.

### GET /api/v1/users/me/available

Session probe. Answers `{ "available": bool, "mobile_2fa": bool }` for *any*
caller — it resolves the session without gating it, so a client can tell "signed
in" from "signed out" before it knows whether the account is fully activated.
`mobile_2fa` is `true` while the session waits for a mobile approval, which is how
a client finds its way back to the number after a provider sign-in or a reload.
**This is the endpoint a client should use to decide between a login screen and
an account screen.**

### GET /api/v1/users/me · PATCH /api/v1/users/me · DELETE /api/v1/users/me

Reads, updates, or deletes the authenticated user. All three sit behind the full
`require_2fa` chain, so an account that is not fully activated is answered with
`401 EMAIL_NOT_VERIFIED` or `401 TWO_FA_REQUIRED` — see *Verification* below for
how a client walks the caller out of those states.

`GET` responds with `UserResponse`: `id`, `username`, `email`,
`pending_email`, `email_verified`, `roles` (`name`, `permissions`,
`requires_2fa`), `is_admin`, `has_2fa` (a confirmed TOTP or a WebAuthn
credential) and `has_mobile` (the account has a mobile device). A role's
`requires_2fa` is satisfied by **either** — the device is a second factor — so a
client that enforces the role should ask for TOTP or WebAuthn only when both are
`false`, and may recommend one as a fallback when only `has_mobile` is `true`.
`PATCH` accepts `UpdateUser` (`username`,
`current_password`, `new_password`; rate-limited 10/minute) — **the email address
is not part of it**; the address lifecycle belongs to `/verification/email`. A
`new_password` and a changed `username` pass the *Credential gate* first.
`DELETE` first checks the *Deletion requirements* (`409 DELETION_REQUIREMENTS_UNMET`),
then fans out `auth_user:delete` before removing the row and answers
`500 DELETION_INCOMPLETE`, keeping the account, when a handler answers `None`.
From a session carrying the `mobile` flag, `DELETE` requires a signed action
`auth:account.delete` on target `auth:account` in the header `X-WF-Action`
(`401 ACTION_SIGNATURE_REQUIRED`, `400 INVALID_ACTION`, `401` with the
verification code).

Once every handler succeeded, `auth` retires the account before the row is
removed: every live personal token is revoked (its id stays on the revocation
list until it would have expired), and a key log that anchors anything is closed
with a host statement `device.revoke` carrying `reset: true`, which is handed to
the ledger at once. The host's own rows of the log go with the account; the
ledger keeps the handle's log continuous and closed, and a new account that is given
the same id later (SQLite reuses the highest id in a `users` table created before
WebFluid `1.0.0rc1`, which creates it with `AUTOINCREMENT`) starts without device,
recovery key, browsers or links of its predecessor.

### Deletion requirements

`GET /api/v1/users/me/deletion` (same gates as `DELETE /api/v1/users/me`) answers what still
stands between the account and its deletion:

```json
{ "deletable": false,
  "requirements": [
    { "id": "shop:export", "description": "Download your documents first.",
      "requirement_met": false, "link": "/shop/export" } ] }
```

The entries come from the fan-out query `auth_user:delete:requirements` (see *Consumes*) and are
translated for the caller's locale by the additive that contributes them. `link` is optional and
is either a path on this host (`/…`) or an absolute `http(s)` URL. `deletable` is `true` when
every entry has `requirement_met: true`, and when nobody contributes an entry.

The same check runs on the server before every deletion: `DELETE /api/v1/users/me` and
`DELETE /api/v1/admin/users/{user_id}` answer `409 DELETION_REQUIREMENTS_UNMET` while an entry is
unmet, and the unconfirmed-account sweep skips such an account with a warning. A contributing
handler that raises or answers something else than a list fails closed with
`503 DELETION_GATE_FAILED`.

### Verification

The activation surface. Every route here is gated at `require_user` — the lowest
rung of the chain — and applies its own checks inside, so an account that has not
passed the email or 2FA gates can still complete its activation. Where an
operation is as sensitive as a fully authenticated one, the handler escalates to
the equivalent of `require_2fa` internally.

- **GET /api/v1/verification/email** — the state of the caller's email address.
  Answers `{ "email": <address|null>, "verified": bool }` while verification is
  outstanding, and `{ "email": null, "verified": true }` once it is done: the
  address is disclosed only while a client needs it to render the activation
  step. A client distinguishes "no address on file" (`email: null`,
  `verified: false`) from "address awaiting confirmation" (`email` set,
  `verified: false`).
- **POST /api/v1/verification/email** — sets or changes the address
  (`SetEmail`, rate-limited 6/hour). On an account with **no verified address**
  this runs at `require_user`, which is what makes the address recoverable after
  a provider sign-in that carried none. On an account **with** a verified
  address this is a change of an established credential and escalates
  internally: `401 EMAIL_NOT_VERIFIED` / `401 TWO_FA_REQUIRED` apply exactly as
  they would on `require_2fa`. Posting the address the account already holds
  cancels a pending change (`type: "CANCELLED"`).
  Emits `auth_send:confirm`; answers `{ "status": "ok", "type": ... }` with
  `REGISTRATION`, `CHANGE`, `CANCELLED`, or `VERIFIED`.
- **POST /api/v1/verification/email/resend** — resends the pending confirmation
  (rate-limited 2/hour). Gated at `require_user`; escalates internally for a
  `CHANGE`, stays at `require_user` for a `REGISTRATION`, because a registration
  resend is by definition reachable only from an unactivated account.

`VERIFIED` is answered when **no** `auth_send:confirm` handler is registered: an
application with no confirmation channel cannot demand a confirmation, so the
address is accepted and marked verified rather than locking the account behind a
gate nothing can open. The same fallback applies to registration.

### Email confirmation

- **GET /api/v1/users/confirm** — confirms an email from a `?token=`. Renders the
  confirmation/invalid page (supplied by a page-provider additive, see
  `auth_page:*`) or returns `{ "status": "ok" }`.
  Emits `auth_user:confirmed` on the first successful verification. A token
  issued for an email *change* carries the new address and is accepted only
  while that address is still the pending one.

### Password reset

- **POST /api/v1/users/reset/request** — starts a reset for an email
  (rate-limited 2/hour). Request: `ResetRequest`. Answers `{ "status": "ok" }` for every
  address and emits `auth_send:reset` only for an existing account, so the answer never tells
  whether an account exists; `400 NO_HANDLER` while no Additive answers `auth_send:reset`. The link
  starts with `BASE_URL`, never with the request's `Host`.
- **GET /api/v1/users/reset** — renders the reset page from a `?token=`.
- **POST /api/v1/users/reset** — sets the new password (rate-limited 10/hour).
  Request: `ResetPassword`. CSRF-protected.

## OAuth providers

Provider-driven sign-in and account linking. `{provider}` selects the OAuth
provider.

- **GET /api/v1/{provider}/login** and **GET|POST /api/v1/{provider}/login/callback**
  — sign in through an external provider. For an existing account with a mobile
  device the callback opens a mobile approval instead of a session, exactly like
  the password login.
- **GET /api/v1/{provider}/connect** and **GET|POST /api/v1/{provider}/connect/callback**
  — link a provider to the signed-in account.

### Sign-in from a native app

A native app never shows the provider in an embedded web view (RFC 8252): it opens
the sign-in in the system browser and receives a single-use code on a private-use
redirect it registered, bound to a PKCE verifier only the app holds (RFC 7636).
The browser itself is never signed in.

- **POST /api/v1/{provider}/app** — `ProviderAppStart` (`redirect`, `challenge`;
  rate-limited 10/minute). `challenge` is the base64url SHA-256 of the app's
  verifier (43 characters). `redirect` must be listed exactly in
  `AUTH_PROVIDER_APP_REDIRECTS` (default `[]`, which turns the flow off). Answers
  `{ "ticket", "url", "expires" }`; the ticket lives `AUTH_PROVIDER_APP_TTL` seconds
  (600). `400 PROVIDER_APP_DISABLED`, `400 INVALID_REDIRECT`,
  `400 INVALID_CODE_CHALLENGE`, `400 UNKNOWN_PROVIDER`.
- **GET /api/v1/{provider}/login?device=mobile&app=<ticket>** — the `url` the app
  opens in the system browser. `400 PROVIDER_APP_EXPIRED` for an unknown or expired
  ticket. After the provider, the callback does not sign the browser in: it
  consumes the ticket, issues a code that is valid for 120 seconds and redirects
  (`303`) to `<redirect>?code=…&ticket=…`.
- **POST /api/v1/{provider}/app/exchange** — `ProviderAppExchange` (`code`,
  `verifier`; rate-limited 20/minute), sent by the app's own HTTP client. The code
  is consumed before it is checked, so a wrong verifier burns it; the SHA-256 of
  `verifier` must equal the challenge (`400 INVALID_CODE` otherwise). On success
  the app's session is signed in exactly like a password login — including the
  mobile approval of an account that already has a device
  (`{ "status": "mobile_2fa", … }`).

## Personal JWT Tokens

Programmatic-access tokens for the authenticated user. These endpoints back a
personal-token management UI.

- **POST /api/v1/users/jwt** — issue a token. Request: `CreateToken`
  (`name`, `payload`, optional `expires`). `name` is trimmed and must be 1–64
  characters (`400 INVALID_TOKEN_NAME`) and unique among the user's live tokens
  (`400 TOKEN_EXISTS`). `payload` may only carry `permissions`, a list of at most
  256 grant strings of up to 128 characters (`400 INVALID_TOKEN_PAYLOAD`); `sub`
  and `jti` are set by the server. `expires` is the lifetime in days, 1 to
  `AUTH_JWT_MAX_DAYS` (365), defaulting to `JWT_EXPIRY_DAYS`
  (`400 INVALID_EXPIRY`). Answers `{ "token" }`.
- **GET /api/v1/users/jwts** — list the user's live tokens as
  `[{ "name", "exp", "iat" }]`.
- **GET /api/v1/users/jwt/metadata** — issuance metadata for the token UI.
- **PATCH /api/v1/users/jwt** — rename a token (`UpdateToken`: `iat`, `name`).
  `iat` identifies one of the caller's live tokens; anything else — another
  user's token, a revoked one, an unparsable value — is `400 UNKNOWN_TOKEN`.
- **DELETE /api/v1/users/jwt** — revoke one of the caller's live tokens
  (`UpdateToken`: `iat`), with the same `400 UNKNOWN_TOKEN`.

With `peering`, issuing and revoking are recorded as `auth:token` (see *peering_record*).

## Two-Factor Authentication

Enrolling a factor is gated at `require_user` so a fresh account can set up 2FA
before it has verified its email — but every route that **adds** a factor, or
hands out credentials for one, escalates internally: once the account already
holds a second factor, the session must have passed it (`401 TWO_FA_REQUIRED`).
The challenge routes (`.../verify`, `.../webauthn/verify`, backup-code verify)
stay at `require_user`, since passing them is what marks the session verified.
Removing a factor requires a session that has passed 2FA, but not a verified
email.

### GET /api/v1/users/2fa

Returns the user's configured second factors.

### TOTP

- **POST /api/v1/users/2fa/totp** — begin TOTP setup (`TOTPSetupResponse`:
  `secret`, `uri`, `qr`).
- **POST /api/v1/users/2fa/totp/verify** — confirm setup / verify a code
  (`TOTPVerify`; rate-limited 10/minute). A code is accepted once: a code of the
  same or an earlier time step is refused as `401 INVALID_OTP`.
- **DELETE /api/v1/users/2fa/totp** — remove TOTP.

Ten failed TOTP or backup-code verifications of an account within 15 minutes
answer `429 TOO_MANY_ATTEMPTS` until the window passes, whatever address they
come from; a successful verification resets the counter.

### WebAuthn / Passkeys

- **POST /api/v1/users/2fa/webauthn/register** → **/register/verify** — register a
  credential (`WebAuthnRegister`).
- **POST /api/v1/users/2fa/webauthn/verify** → **/verify/complete** — authenticate
  with a credential (`WebAuthnVerify`; the completion is rate-limited 20/minute).
- **DELETE /api/v1/users/2fa/webauthn** — remove a credential (`WebAuthnDelete`).

### Backup codes

- **POST /api/v1/users/2fa/backup** — (re)generate codes (`BackupCodesResponse`).
- **POST /api/v1/users/2fa/backup/verify** — consume a code (`BackupCodeVerify`;
  rate-limited 10/minute, counted per account as above).
- **DELETE /api/v1/users/2fa/backup** — remove backup codes.

`GET /api/v1/users/2fa` also answers `mobile: bool` — whether the account has a
mobile device.

### Mobile approval

Once an account has a mobile device (see *Mobile devices*), the device **is** its
second factor, ranked above TOTP and WebAuthn: every password or provider sign-in
— in a browser or in an app on another phone — has to be approved on it. The
other factors remain as the **fallback** for when the device is not at hand.

The approval works by number matching. The sign-in shows a number from 10 to 99;
the device is asked to approve the sign-in, and the user has to type that number
into it. The device signs the number with its signing key, so neither an attacker
nor a careless tap can approve a sign-in the user is not looking at.

Until an approval is complete the session carries **no user** — only the open
approval. Every gate of every additive therefore answers
`401 NOT_AUTHENTICATED` in the meantime, without any of them knowing about mobile
approvals. An approval expires after 120 seconds.

Routes for the signing-in client (the session of the sign-in):

- **GET /api/v1/users/2fa/mobile** — the approval's state (rate-limited
  120/minute): `{ "pending": false }` without one, otherwise
  `{ "pending": true, "state", "number", "fallback", "delegated", "expires" }`
  with `state` one of `pending`, `approved`, `denied`, `cancelled`, `used` — or
  `{ "pending": true, "state": "expired" }`. A delegated approval has no number
  and carries its id as `approval`, so a client finds its way back to the
  delegate's flow after a reload. Poll it while waiting.
- **POST /api/v1/users/2fa/mobile/complete** — turns an approved approval into
  the session, marked as having passed the second factor, and sets the CSRF
  cookie (rate-limited 20/minute). `409 MOBILE_APPROVAL_PENDING` while it is
  still open, `401 MOBILE_APPROVAL_DENIED` or `401 MOBILE_APPROVAL_EXPIRED`
  otherwise.
- **POST /api/v1/users/2fa/mobile/fallback** — gives up on the device and opens
  an ordinary session that still has to pass TOTP, WebAuthn or a backup code
  (rate-limited 10/minute). Only offered — `fallback: true` — when the account
  has one of them, or when the delegate declared the approval skippable;
  `400 TWO_FA_NOT_SETUP` otherwise.
- **POST /api/v1/users/2fa/mobile/cancel** — abandons the sign-in and clears the
  session.

Routes for the device:

- **GET /api/v1/users/2fa/mobile/pending** — the open approval of the account,
  `{ "approval": <id>|null, "expires" }`. Gated at `require_2fa`; a device asks
  after it signed in or came back to the foreground, since the push below only
  reaches a running app.
- **POST /api/v1/users/2fa/mobile/approve** (`MobileApproval`: `user_id`,
  `approval`, `number`, `signature`; rate-limited 30/minute) — no session needed,
  the device signs

  ```text
  auth_mobile:approve
  <user_id>
  <approval>
  <number>
  ```

  A wrong number answers `400 WRONG_NUMBER`; the third wrong number denies the
  approval (`409 MOBILE_APPROVAL_DENIED`).
- **POST /api/v1/users/2fa/mobile/deny** (`MobileDenial`: `user_id`, `approval`,
  `signature`; rate-limited 30/minute) — rejects the sign-in, signed
  `auth_mobile:deny` / `<user_id>` / `<approval>`.

`409 MOBILE_APPROVAL_UNAVAILABLE` for an approval that is no longer open or
delegated, and `401 INVALID_SIGNATURE` for a signature of anything but the
account's device.

### Delegated approvals

An additive that runs a second factor of its own on the account's device can take
the approval over by registering the singleton query `auth_mobile:delegate` (see
*Consumes*). `auth` then still opens the approval and holds the session in it —
every rule above about the session carrying no user applies unchanged — but it
neither picks a number nor pushes `auth_mobile:approval`, and the approval never
shows up in `GET /api/v1/users/2fa/mobile/pending`. The device routes `approve`
and `deny` answer `409 MOBILE_APPROVAL_UNAVAILABLE` for it.

The delegate drives the approval through the `auth_mobile:approval-state` and
`auth_mobile:resolve` queries (see *Provides*); the signing-in client completes,
falls back or cancels through the same routes as above. Without a delegate, or
when the delegate fails or answers anything but a dict, `auth` uses its own
number matching.

## Mobile devices

A mobile app can bind one device to an account and sign in with it afterwards.
The device holds two key pairs; `auth` only ever sees the public halves. An
account has **at most one** device. A device is never removed on its own — it can
only be *replaced*, and only by a session that signed in the traditional way.

Keys and signatures are base64url without padding: `enc_pubkey` is a raw X25519
public key (32 bytes), `sig_pubkey` a raw Ed25519 public key (32 bytes), and a
signature is a raw Ed25519 signature (64 bytes) over the UTF-8 message lines
listed below, joined with `\n`.

### POST /api/v1/mobile/challenge

Issues a single-use challenge (rate-limited 30/minute). No auth. Answers
`{ "challenge": <43 chars>, "expires": 120 }`. A challenge is consumed by the
first request that presents it, whether that request succeeds or not.

### GET /api/v1/mobile

The verification endpoint. Gated at `require_2fa`. Answers
`{ "enrolled": bool, "enc_pubkey": str|null, "sig_pubkey": str|null, "account",
"keylog": { "seq", "head", "broken", "recovery": bool } }` for the caller's
account, so a client can compare the server's copy — and the key-log head — with
its own.

### GET /api/v1/mobile/keylog

Gated at `require_2fa`. Answers `{ account, origin, state, consistent,
statements }`: the pseudonymous account handle, the origin it is derived from,
the replayed anchors (`seq`, `head`, `device`, `recovery`, `browsers`, `links`,
`broken`), whether the stored device matches the log, and every statement with
its stored verification flags.

### Key-log statements

| Type             | Keys          | Authority                                    | Effect                                                                             |
|------------------|---------------|----------------------------------------------|------------------------------------------------------------------------------------|
| `device.bind`    | `sig`, `enc`  | `self` (first), `device`, `recovery`, `host` | binds the device; a new device under `recovery` or `host` drops browsers and links |
| `device.revoke`  | `sig` or none | `device`, `recovery`, `host`                 | removes the device and every link                                                  |
| `recovery.set`   | `recovery`    | `self` (first), `device`, `recovery`         | anchors the recovery authority                                                     |
| `browser.bind`   | `enc`         | `self` (first), `recovery`                   | binds a browser vault (accounts without a device)                                  |
| `browser.revoke` | `enc`         | `device`, `recovery`                         | removes a browser vault                                                            |
| `browser.link`   | `enc`         | `device`, `recovery`                         | links a browser to the account's device                                            |
| `browser.unlink` | `enc`         | `device`, `recovery`, `host`                 | releases a linked browser                                                          |

A host statement is recorded with a flag: `HOST_ASSERTED_BINDING` (normal) on an
unanchored account, `HOST_ASSERTED_KEY_CHANGE` (critical) or, with `reset: true`,
`HOST_ASSERTED_RESET` (high) on an anchored one, `HOST_ASSERTED_UNLINK` (normal)
for a released link and `HOST_ASSERTED_LINK` (critical) for a link nobody signed.
`auth` itself writes host statements only for device bindings without a proof
and for releasing links; it never accepts a host link through its API.

### GET /api/v1/mobile/actions

Gated at `require_2fa`. Answers `{ account, devices, recent }`: the head of every
device's action chain and the last 100 signed actions with their results.

### POST /api/v1/mobile

Registers the account's first device (`MobileKeys`: `enc_pubkey`, `sig_pubkey`,
`challenge`, `signature`; rate-limited 10/hour). Gated at `require_2fa` — a
session, a verified email, and a passed second factor when the account has one;
bearer tokens are not accepted. The device proves possession of its new signing
key by signing

```text
auth_mobile:register
<user_id>
<enc_pubkey>
<sig_pubkey>
<challenge>
```

`409 MOBILE_ALREADY_ENROLLED` when the account already has a device;
`400 INVALID_KEY`, `401 INVALID_CHALLENGE` and `401 INVALID_SIGNATURE` otherwise.

`MobileKeys` also takes `keylog`: the `device.bind` statement for the new keys,
signed by the keys themselves and by the authority `self` (first binding) or
`recovery` (the account's recovery key). Without it the server writes a
host-asserted statement. `400 KEYLOG_MISMATCH` when it binds other keys,
`400 AUTHORITY_NOT_ALLOWED`, `409 KEYLOG_CONFLICT` when the log moved on, and the
verification codes of the key log. Answers
`{ "status": "ok", "keylog": { "seq", "hash", "flags" } }`.

### PUT /api/v1/mobile

Registers or **replaces** the device (`MobileKeys`, same message, rate-limited
5/hour). Same gate as `POST`, and additionally refused with
`403 REAUTHENTICATION_REQUIRED` for a session that was itself opened by a device
login: only a traditional sign-in (password or provider, plus the second factor)
may move an account to other keys. This is how a client restores its own keys
after the server lost or mixed them up, and how a new device takes over after a
recovery. Answers `{ "status": "ok", "replaced": bool }`; when the keys actually
changed it triggers `auth_mobile:replaced`. Its `keylog` may be signed by the
authority `device` (the current phone) or `recovery`; without one the replacement
is recorded as host-asserted (`NO_PROOF_OF_POSSESSION`). Presenting the keys that
are already bound answers `replaced: false` and `restored: true` when the stored
device had drifted from the log and was restored from it.

### POST /api/v1/mobile/login

Signs in with the device (`MobileLogin`: `user_id`, `challenge`, `signature`;
rate-limited 20/minute). No auth. The device signs

```text
auth_mobile:login
<user_id>
<challenge>
```

On success the session is replaced exactly like a password login, marked as
having passed the second factor — the device was enrolled from a session that
had — and the CSRF cookie is set. `401 INVALID_CHALLENGE` for an unknown or spent
challenge; `401 MOBILE_AUTH_FAILED` for everything else. An unknown account, an
account without a device and a signature that does not match are deliberately
indistinguishable, so the route cannot be used to probe which accounts have a
device.

## Administration

Endpoints for managing users, roles, and permissions. Every route requires
`is_admin` plus the listed grant. With `peering` every successful write is also
recorded in the host ledger as `auth:admin` (see *peering_record*).

### Users — grant `users:read` / `users:write`

- **POST /api/v1/admin/users** (`users:write`) — create a user (`CreateUser`).
- **GET /api/v1/admin/users** (`users:read`) — list users (`AdminUserResponse[]`:
  `id`, `username`, `email`, `email_verified`, `is_admin`, `has_2fa`, `providers` — the sorted names
  of the OAuth providers linked to the account — and `roles`).
- **GET /api/v1/admin/users/{user_id}** (`users:read`) — one user
  (`AdminUserResponse`).
- **PATCH /api/v1/admin/users/{user_id}** (`users:write`) — update
  (`AdminUpdateUser`).
- **GET /api/v1/admin/users/{user_id}/deletion** (`users:read`) — the account's
  *Deletion requirements*, in the administrator's locale.
- **DELETE /api/v1/admin/users/{user_id}** (`users:write`) — delete; `409 DELETION_REQUIREMENTS_UNMET`
  while a requirement is unmet. An administrator cannot override a requirement.

### Roles — grant `roles:read` / `roles:write`

- **GET /api/v1/admin/config** (`roles:read`) — admin config
  (`AdminConfigResponse`).
- **GET /api/v1/admin/roles** (`roles:read`) — list roles (`AdminRoleResponse[]`).
- **POST /api/v1/admin/roles** (`roles:write`) — create (`AdminCreateRole`).
- **PATCH /api/v1/admin/roles/{role_id}** (`roles:write`) — update
  (`AdminUpdateRole`).
- **DELETE /api/v1/admin/roles/{role_id}** (`roles:write`) — delete.
- **POST /api/v1/admin/roles/{role_id}/permissions** (`roles:write`) — grant a
  permission (`AdminRolePermission`).
- **DELETE /api/v1/admin/roles/{role_id}/permissions/{permission_id}**
  (`roles:write`) — revoke.
- **POST /api/v1/admin/roles/{role_id}/users** (`roles:write`) — add a member
  (`AdminRoleMember`).
- **DELETE /api/v1/admin/roles/{role_id}/users/{user_id}** (`roles:write`) —
  remove a member.

### Permissions — grant `permissions:read` / `permissions:write`

- **GET /api/v1/admin/permissions** (`permissions:read`) — list
  (`AdminPermissionResponse[]`).
- **POST /api/v1/admin/permissions** (`permissions:write`) — create
  (`AdminCreatePermission`).
- **DELETE /api/v1/admin/permissions/{permission_id}** (`permissions:write`) —
  delete.

---

## Username gate and setup defaults

- **`auth_username:admit`** *(query, fan-out, asked by `auth`)* — payload `{ username, user_id }`
  (`user_id` is `null` for a new account). Asked on registration, on the administrator's account
  creation and on a username change. Answers: `true` or `null` admit; an uppercase code refuses with
  that code (`403`); any other answer refuses with `403 USERNAME_NOT_ADMITTED`; a raising handler
  refuses with `503 USERNAME_GATE_FAILED`. OAuth sign-ups try the next name candidate instead.
- **`auth_setup:defaults`** *(query, fan-out, asked by `auth`)* — no payload; each answer may give
  `{ admin_user: { username: { value, locked }, email: { value, locked } }, admin_role: { name: { value,
  locked } } }`. The first locked value of a field wins. `GET /api/v1/dev/setup` returns the merged
  result as `defaults` while the setup is available; `POST /api/v1/dev/setup` answers
  `422 SETUP_FIELD_LOCKED` when a locked field differs.

## Token revocations at start

`auth` loads the revoked, unexpired tokens into the cache when the framework emits `server:running`,
once per process. Until then a request with `Authorization: Bearer …` waits up to five seconds for the
load and otherwise answers `503 REVOCATIONS_UNAVAILABLE` (`Retry-After: 30`); cookie sessions are not
gated. A failed load is logged and retried every 30 seconds.

## Browser helpers

`static/js/utils.js` is added to every page and answers on `window.wf.adt.auth`:

- `getCookie(name)` — the decoded cookie value or `null`.
- On `DOMContentLoaded` it reads `GET /api/v1/users/me/available` (always `200`, `{available,
  mobile_2fa}`). `available: true` stores `localStorage["auth.logged_in"] = "1"`. An anonymous visitor —
  also on a browser's first visit — only gets `"0"` stored: no logout, no reload, no failing request. Only
  when the marker was `"1"` (this browser had a session that is gone now) does it call
  `GET /api/v1/users/logout`, store `"0"` and reload the page once after a second. A pending phone
  handshake (`mobile_2fa: true`) and an unreachable probe change nothing.
- `csrfFetch(input, init)` — `fetch` with `credentials: "include"` and the `X-CSRF-Token` header from the
  `csrf_token` cookie. `init.interaction = { purpose, fields, values?, path? }` (removed before the
  request) runs a same-origin request through the tracked interaction of `window.wf.interactions.track`
  when the page offers it, with `init.method`; `path` is recorded only when given and must be the route
  template (`/shop/api/v1/orders/{order}`), never the concrete URL; the given headers, including
  `X-WF-Interaction`, are merged into the request and the `Response` is returned unchanged. Without
  `wf.interactions`, without `fields` or for another origin the request is sent as is. Use it only for
  personal data the server must read in plaintext — never for passwords, codes or tokens.

## Errors

Every error answers `{ "detail": "<CODE>" }` with the status below. Request bodies that fail
validation answer FastAPI's `422` instead: `{ "detail": [ { "type", "loc": ["body", <field>], "msg",
"input", "ctx" } ] }` — a validator's code is in `msg` (`"Value error, INVALID_USERNAME"`), the
password policy's codes are the list `ctx.error.errors`.

| Code                          | Status  | When                                                                                 |
|-------------------------------|---------|--------------------------------------------------------------------------------------|
| `ACTION_SIGNATURE_REQUIRED`   | 401     | An app account's change without the device's signed action.                          |
| `ALREADY_CONFIRMED`           | 400     | The email address is confirmed already.                                              |
| `ALREADY_CONNECTED`           | 400     | The provider is connected to the account already.                                    |
| `ALREADY_LOGGED_IN`           | 400     | Signing in with a session that is signed in.                                         |
| `AUTHORITY_NOT_ALLOWED`       | 400     | A key-log statement whose authority the route does not accept.                       |
| `CANNOT_DELETE_SELF`          | 400     | An administrator deleting their own account through the admin API.                   |
| `CANNOT_REVOKE_OWN_ADMIN`     | 400     | An administrator taking the admin role from themselves.                              |
| `CONFIRMATION_PENDING`        | 400     | A new confirmation mail while the pending one is still valid.                        |
| `CREDENTIALS_TAKEN`           | 409     | Registering with a username or email address that is in use.                         |
| `DELETION_GATE_FAILED`        | 503     | A handler of `auth_user:delete:requirements` raised or answered malformed.           |
| `DELETION_INCOMPLETE`         | 500     | An answer to `auth_user:delete` failed; the account is kept.                         |
| `DELETION_REQUIREMENTS_UNMET` | 409     | Deleting an account while a deletion requirement is unmet.                           |
| `EMAIL_NOT_VERIFIED`          | 401     | The route needs a verified email address.                                            |
| `EMAIL_TAKEN`                 | 400/409 | The email address belongs to another account.                                        |
| `INVALID_BACKUP_CODE`         | 401     | A wrong or used backup code.                                                         |
| `INVALID_CHALLENGE`           | 401     | The device challenge is unknown, used or expired.                                    |
| `INVALID_CODE`                | 400     | The provider-app ticket code is wrong or expired.                                    |
| `INVALID_CREDENTIALS`         | 401     | A wrong username or password, or an unknown account.                                 |
| `INVALID_EXPIRY`              | 400     | A token lifetime outside 1 to `AUTH_JWT_MAX_DAYS` days.                              |
| `INVALID_KEY`                 | 400     | A device key that is not a valid public key.                                         |
| `INVALID_OTP`                 | 401     | A wrong TOTP code.                                                                   |
| `INVALID_SESSION`             | 400     | Setting a new password without an open reset session.                                |
| `INVALID_SIGNATURE`           | 401     | A device signature that does not verify.                                             |
| `INVALID_TOKEN`               | 400/401 | An invalid or expired confirmation, reset or bearer token.                           |
| `INVALID_TOKEN_NAME`          | 400     | A token name outside 1–64 characters or used by a live token.                        |
| `INVALID_TOKEN_PAYLOAD`       | 400     | A token payload with anything but `permissions`.                                     |
| `KEYLOG_CONFLICT`             | 409     | The key-log statement collides with a concurrent change.                             |
| `KEYLOG_MISMATCH`             | 400     | The statement does not continue the account's key log.                               |
| `MISSING_CURRENT_PASSWORD`    | 400     | Changing the password or email address without the current password.                 |
| `MISSING_TOKEN`               | 400     | A confirmation or reset link without `token`.                                        |
| `MOBILE_ALREADY_ENROLLED`     | 409     | The account has a device already.                                                    |
| `MOBILE_APPROVAL_DENIED`      | 401/409 | The device denied the sign-in.                                                       |
| `MOBILE_APPROVAL_EXPIRED`     | 401     | The approval expired before the device answered.                                     |
| `MOBILE_APPROVAL_PENDING`     | 409     | The approval is still open.                                                          |
| `MOBILE_APPROVAL_UNAVAILABLE` | 409     | No approval can be started for this sign-in.                                         |
| `MOBILE_AUTH_FAILED`          | 401     | The device sign-in failed.                                                           |
| `NOT_LOGGED_IN`               | 400     | Signing out without a session.                                                       |
| `NO_CHALLENGE`                | 400     | A WebAuthn verification without an open challenge.                                   |
| `NO_EMAIL`                    | 400     | Verifying an account that has no email address.                                      |
| `NO_HANDLER`                  | 400     | No Additive answers `auth_send:confirm` or `auth_send:reset`, so no mail can go out. |
| `PERMISSION_ALREADY_ON_ROLE`  | 409     | The role holds the permission already.                                               |
| `PERMISSION_EXISTS`           | 409     | A permission of that name exists.                                                    |
| `PERMISSION_NOT_ON_ROLE`      | 404     | The role does not hold the permission.                                               |
| `PRODUCTION_MODE`             | 403     | The initial setup outside debug mode.                                                |
| `PROVIDER_APP_EXPIRED`        | 400     | The provider-app sign-in ticket expired.                                             |
| `PROVIDER_ONLY`               | 400     | The account signs in through a provider only.                                        |
| `REAUTHENTICATION_REQUIRED`   | 403     | The device action needs a fresh sign-in.                                             |
| `REVOCATIONS_UNAVAILABLE`     | 503     | A bearer token arrived before the revoked tokens were cached after the start.        |
| `ROLES_NOT_ALLOWED`           | 400     | A registration that asks for roles.                                                  |
| `ROLE_EXISTS`                 | 409     | A role of that name exists.                                                          |
| `SETUP_ALREADY_PERFORMED`     | 403     | The initial setup ran already.                                                       |
| `SETUP_FIELD_LOCKED`          | 422     | The initial setup changed a field that `auth_setup:defaults` locked.                 |
| `TOKEN_EXISTS`                | 400     | A live token of that name exists.                                                    |
| `TOO_MANY_ATTEMPTS`           | 429     | Ten failed second-factor checks of the account within 15 minutes.                    |
| `TWO_FA_ALREADY_SETUP`        | 400     | TOTP is set up already.                                                              |
| `TWO_FA_NOT_SETUP`            | 400     | The second factor is not set up.                                                     |
| `TWO_FA_REQUIRED`             | 401     | The route needs a completed second factor.                                           |
| `UNKNOWN_CREDENTIAL`          | 400     | No such WebAuthn credential.                                                         |
| `UNKNOWN_PERMISSION`          | 404     | No such permission.                                                                  |
| `UNKNOWN_ROLE`                | 404     | No such role.                                                                        |
| `UNKNOWN_TOKEN`               | 400     | No live token of the caller with that `iat`.                                         |
| `UNKNOWN_USER`                | 400/404 | No such account.                                                                     |
| `USERNAME_GATE_FAILED`        | 503     | An `auth_username:admit` handler raised.                                             |
| `USERNAME_NOT_ADMITTED`       | 403     | An `auth_username:admit` handler refused the username without a code.                |
| `USERNAME_TAKEN`              | 400/409 | The username belongs to another account.                                             |
| `USER_ALREADY_IN_ROLE`        | 409     | The account holds the role already.                                                  |
| `USER_NOT_IN_ROLE`            | 404     | The account does not hold the role.                                                  |
| `WEBAUTHN_FAILED`             | 400/401 | The WebAuthn registration or assertion does not verify.                              |
| `WRONG_NUMBER`                | 400     | The device picked the wrong number of the approval.                                  |

---

# Events / Queries

Event names are namespaced `auth_<name>`. This section splits into **Triggers**
(signals `auth` emits), **Provides** (queries `auth` answers), and **Consumes**
(signals it subscribes to and queries it requests).

## Triggers

### auth_user:created

Emitted right after a user registers through `POST /users/create`.
Payload: `{ type: "REGISTRATION", username, email, link, locale }` (a confirmation link and the
request's locale). A subscribing handler is expected to send the confirmation email. Optional — if no
handler is registered the trigger is skipped with a warning **and the address is marked verified at
once**, so an application without a confirmation channel never locks its accounts. A handler that is
registered but cannot deliver (no working mail transport) leaves new accounts at
`401 EMAIL_NOT_VERIFIED` on `GET /users/me` and every route past `require_user`: for local work switch
the confirmation off in the package that subscribes (its configuration names the switch), or configure
mail.

### auth_user:registered

Internal signal, declared with `create_signal`. Emitted next to `auth_user:created` whenever this
Additive creates an account: `POST /users/create` (`source` `"registration"`), the first-run setup
(`"setup"`), an admin creating a user and the first sign-in through an identity provider (both
`"registration"`). Payload: `{ user_id, username, source }`. It fires inside the creating request,
before its transaction is committed, so a handler that reads the account waits for the row or
retries. An account another package inserts itself does not fire it. Unlike `auth_user:created` it
has no part in the confirmation mail, so subscribing to it never changes whether a new account is
verified automatically.

### auth_user:confirmed

Public signal, declared with `create_signal`. Emitted when a user verifies their
email. Payload: `user_id` (int). Available to other additives and to browser
clients that want to react to a completed confirmation.

### user:role-update

Public signal, declared with `create_signal` under the shared ecosystem name (not
namespaced). Payload: `user_id` (int). Emitted after the change is committed,
once per affected user, whenever an *Administration* route changes what a user is
granted:

- `PATCH /admin/users/{user_id}` when the set of roles actually changes;
- `POST /admin/roles/{role_id}/users` and `DELETE …/users/{user_id}` — the member;
- `PATCH /admin/roles/{role_id}` when its name, `is_admin`, `requires_2fa` or
  permission set actually changes, `POST`/`DELETE …/permissions`, and
  `DELETE /admin/roles/{role_id}` — every member of the role;
- `DELETE /admin/permissions/{permission_id}` — every member of a role that held it.

Subscribers re-evaluate cached access decisions for that user.

### auth_send:confirm

Emitted to (re)send a confirmation email — on resend, on an email change, and on
admin-driven email changes. Payload:
`{ type: "REGISTRATION" | "CHANGE", username, email, link, locale }`.
`locale` is the request locale (the configured default for an admin-driven
change) and is `null` when Babel is not enabled; a mail provider should render in
it. Handled by a subscribing mail provider. If **no** handler is registered, the
address is accepted and marked verified instead — see *Verification*.

### auth_send:reset

Emitted to send a password-reset email. Payload: `{ username, email, link }`.
Handled by a subscribing mail provider.

### auth_oauth:first-callback

Internal signal. Emitted immediately after a provider sign-in has **created** a
new account — never on a repeat sign-in and never on
`/{provider}/connect/callback`, which links a provider to an account that
already exists. Payload:

```json
{
  "user_id": 42,
  "provider": "sso",
  "sub": "e2f1…",
  "claims": { "full_name": "…", "first_name": "…", "last_name": "…", "roles": ["…"] }
}
```

`claims` is the provider's userinfo response reduced to a stable shape: `auth`
reads the usual spellings of each claim (`name` / `full_name` / `display_name` /
`cn`, `given_name` / `firstName`, `family_name` / `surname` / `sn`, and so on)
and answers with the normalised field names

`full_name`, `first_name`, `last_name`, `middle_name`, `nickname`, `email`,
`picture`, `locale`, `timezone`, `phone`, `roles`

`roles` merges every role- and group-shaped claim — `roles`, `groups`,
`memberOf`, `authorities`, Keycloak's `realm_access.roles` and
`resource_access.*.roles` — into one de-duplicated list of strings. **Only keys
the provider actually supplied are present**; a consumer must treat every field
as optional. `full_name` is derived from first and last name only when both are
present and the provider sent no name of its own; `auth` never guesses the other
way round. The helper is `auth.utils.claims.normalized_claims`.

The signal exists so that other additives can pick up the profile data an OAuth
provider hands out once, at the only moment it is available. It is optional in
both directions: if nobody subscribes, `auth` skips the trigger silently, and a
subscriber must cope with an empty `claims` object.

### auth_token:expires

Emitted by the scheduled token watcher for each token nearing expiry, before
expired tokens are purged. Payload:
`{ username, email, token, exp, iat }`. Offered for a notifier to subscribe to;
no additive consumes it today.

### auth_mobile:approval

Public signal, the push of a mobile approval. Emitted when a sign-in opens an
approval and whenever its state changes. Payload:
`{ "device": <fingerprint>, "approval": <id>, "state": <state>, "expires": <s> }`.
`device` is base64url of the first 16 bytes of SHA-256 over the device's raw
`sig_pubkey`; a device recognises its own pushes by it, and nobody else can map it
to an account. The payload never contains the number — the user has to read it
off the sign-in. Event delivery is best-effort and only reaches a running app; a
device that comes back asks `GET /api/v1/users/2fa/mobile/pending`.

Like every public signal it can also be *triggered* by any socket client, so a
device treats it as a doorbell only: on a push for its fingerprint it asks
`GET /api/v1/users/2fa/mobile/pending` and shows what the server confirms.

### auth_mobile:replaced

Internal signal. Emitted by `PUT /api/v1/mobile` when an account's device keys
were actually replaced — not on a first registration and not when the same keys
are presented again. Payload: `{ "user_id": <int> }`. Optional in both
directions: `auth` skips the trigger silently when nobody subscribes. A mail
provider can use it to tell the account owner that the account moved to other
keys.

## Provides

`auth`'s identity data is reached through the REST API. The queries below exist
so that other additives can work with an account's mobile device without ever
holding its keys. All of them are **internal** — server-side only, never reachable
over the events websocket.

### auth_user-encrypt *(query)*

Encrypts data so that only the account's mobile device can read it. Payload:
`{ "user_id": <int>, "data": <base64url> }`. Answers the envelope as a string, or
`null` when the account has no device. A malformed payload raises `TypeError`.

The envelope is `x1.` followed by base64url of `epk ‖ nonce ‖ ciphertext ‖ tag`.
A fresh X25519 key pair is generated per call; its public half `epk` (32 bytes)
agrees a secret with the device's `enc_pubkey`, HKDF-SHA256 with salt
`epk ‖ enc_pubkey` and info `webfluid-mobile-x1` derives a 32-byte key, and the
data is sealed with AES-256-GCM under a random 12-byte `nonce` (16-byte tag, no
associated data). A device produces the same format when it encrypts to itself or
to another device, so every party can open what the others seal.

### auth_verify-signature *(query)*

Checks a signature made by the account's mobile device. Payload:
`{ "user_id": <int>, "message": <str>, "signature": <base64url> }`. Answers `true`
only when the account has a device and the Ed25519 signature over the UTF-8
message verifies against its `sig_pubkey`; `false` otherwise. A malformed payload
raises `TypeError`.

Prefix every message with a contract name of your own, one per purpose — as
`auth` does with `auth_mobile:login` and `auth_mobile:register` — so that a
signature made for one purpose can never be replayed into another.

### auth_keylog:state *(query)*

`{ "user_id": <int> }` → `{ account, seq, head, device, recovery, browsers, links,
broken }` — the replayed key-log anchors of the account.

### auth_keylog:append *(query)*

`{ "user_id": <int>, "envelope": { statement, subject, authority }, "dry_run": bool }`
→ `{ "ok": true, seq, hash, flags }` or `{ "ok": false, "code" }`. A dry run
checks the statement against the current head without storing it (used by
prepared recovery rotations). Statements whose timestamp is more than 30 minutes
off are rejected.

### auth_keylog:unlink *(query)*

`{ "user_id": <int>, "key": <x25519> }` → `{ "ok": true, seq, hash, flags }`,
`{ "ok": true, "seq": null }` when the key is not linked, or
`{ "ok": false, "code" }`. Appends the host statement `browser.unlink` for a
linked browser key — the one host statement a consumer can cause, because
releasing a link never grants anything. A link the account's device revokes
itself goes through `auth_keylog:append` with its own signature.

### auth_action:accept *(query)*

`{ "user_id", "envelope": { action, signature }, "action", "target", "params" }`
→ `{ "ok": true, "id", … }` or `{ "ok": false, "code" }`. Verifies a
`wf-action-v1` action against the account's current device: signature, account,
action and target, the committed `params`, sequence and chain, replay, validity
window.

### auth_action:result *(query)*

`{ "id": <int>, "result": { target, state, … } }` → `true`. Records the outcome of
an accepted action, so peers can check that the host applied what was signed.

### auth_ledger:flush *(query)*

Hands pending key statements and actions to `peering_record`; answers the number
flushed. Runs every `AUTH_LEDGER_FLUSH_INTERVAL` seconds (60) on its own.

### auth_mobile:verify-client *(query)*

Checks whether the **current request** comes from a mobile client as defined under
*Mobile clients*. The payload is ignored (send `null`); the request is taken from
the request context, so the query only means something inside a request. Answers
`null` for a mobile client, or the refusal code — `INVALID_CLIENT` or
`INVALID_USER_AGENT` — otherwise; outside a request it answers `INVALID_CLIENT`.
A consumer refuses with `401` and the code, which keeps every app-only route of
the application answering the same way.

### auth_mobile:fingerprint *(query)*

The fingerprint of the account's device, as carried by `auth_mobile:approval`.
Payload: `{ "user_id": <int> }`. Answers the fingerprint, or `null` when the
account has no device. Lets a delegate address pushes to the device the same way
`auth` does.

### auth_mobile:approval-state *(query)*

The state of an open approval. Payload: `{ "approval": <id> }`. Answers
`{ "user_id", "device", "state", "delegated", "expires" }` — `device` being the
fingerprint — or `null` for an unknown or expired approval.

### auth_mobile:resolve *(query)*

Settles a **delegated** approval. Payload:
`{ "approval": <id>, "user_id": <int>, "approved": bool }`. Moves the approval to
`approved` or `denied` and answers `true`; answers `false` when the approval is
unknown, expired, not delegated, not pending or belongs to another account. The
delegate must have verified the device's consent itself — `auth` trusts the call.

## Consumes

### auth_user:delete *(query, fan-out)*

Requested immediately **before** an account row is deleted — by
`DELETE /api/v1/users/me`, by `DELETE /api/v1/admin/users/{user_id}`, and by the
unconfirmed-account sweep. Payload: `{ "user_id": <int> }`. Nothing else crosses
the boundary; a handler that needs more looks it up itself.

`auth` never registers a handler for it — the query exists so that every additive
storing data against an account can remove it. Register with
`events.query("auth_user:delete", False)`; a missing producer is not an error,
`auth` skips the request when nobody answers.

Rules a handler must follow:

- **Open its own executor** (`db.async_executor(...)`, not the `ensured_` twin).
  Handlers are gathered concurrently and a shared `AsyncSession` breaks under
  concurrent use.
- **Delete only what the additive owns**, and remove the artefacts that no
  database cascade reaches — files on disk, remote objects, association rows
  behind a core statement.
- **Raise to abort.** During a request an exception propagates out of the
  request, so the account row survives and the deletion can be retried; handlers
  that already committed are not rolled back, which is why a handler should be
  idempotent.
- **Answer with a JSON-shaped dict.** Off-request — in the unconfirmed-account
  sweep — the framework swallows a handler's exception and answers `None` for
  it instead. `auth` reads that as a failed purge and **keeps the account**,
  logging the failure, so a broken handler delays a deletion rather than
  orphaning its data. A handler that answers `None` on purpose is therefore
  read as a failure.

### auth_user:delete:requirements *(query, fan-out)*

Requested by the *Deletion requirements* check. Payload: `{ "user_id": <int>, "locale": <str> }`.
Register with `events.query("auth_user:delete:requirements", False)` and answer a list of entries
(or `None` / an empty list when the additive has nothing to say):

| Field             | Type             | Meaning                                                                       |
|-------------------|------------------|-------------------------------------------------------------------------------|
| `id`              | string           | Stable identifier, prefixed with the additive (`shop:export`).                |
| `description`     | string (≤ 500)   | One short sentence, already translated into `locale`.                         |
| `requirement_met` | boolean          | `true` only when nothing is left to do. Anything but `true` blocks.           |
| `link`            | string, optional | Where the user settles it: `/path` on this host or an absolute `http(s)` URL. |

Handlers are gathered concurrently, so each opens its own executor (`db.async_executor(...)`). An
entry without `id` or `description` is dropped; a link of another shape is removed. A handler that
raises fails the check closed. Report a requirement only while it applies: an account an additive
knows nothing about answers no entry. `auth_user:delete` handlers should still verify their own
requirement, because the fan-out can be requested by other code.

### auth_delete:unconfirmed *(signal)*

Subscribed handler that deletes accounts left unconfirmed past a deadline.
The signal is triggered on a daily schedule when email confirmation is in use; the
payload is the retention period in days (int). `auth` owns the deletion logic and
exposes this as an inbound extension point — it does not schedule the signal
itself. Accounts are selected by `created_at` older than the deadline and each
one fans out `auth_user:delete` before it is removed.

### peering_integrity *(provider, only with `peering`)*

`auth` answers the collector of the `peering` Additive with two self-reported
records. `auth_utils_js`: the SHA-256 and size of `static/js/utils.js` — the
request and CSRF helpers every page loads as `window.wf.adt.auth` — its URL and
the Additive's version, provenance `unsigned`. Peers fetch the served file
themselves and compare it with the record; there is no reference repository for
it. `auth_config` (`type: "config"`, `served: false`): the SHA-256 of the
canonical `extra`, which holds `admin_role_requires_2fa`, `jwt_max_days`,
`jwt_expiry_days`, `provider_app_redirects`, `webauthn` (`rp_id`, `origin`) and
`origin`; a changed value changes the record at the next integrity run and so
reaches the signed ledger. No secret is part of it. Registered only when
`peering` is enabled.

### peering_record *(only with `peering`)*

Besides key statements (`auth:keylog`) and signed actions (`auth:action`), `auth`
records what an operator or an account does with access rights. The record is
written in the same transaction as the change into the outbox `auth_ledger_outbox`
(`kind`, `ref`, `action`, `actor`, `subject`, `facts`, `created_at`, `attempts`,
`last_error`, `ledger_seq`) and sent right after the commit and every
`AUTH_LEDGER_FLUSH_INTERVAL` seconds, oldest first, stopping at the first failure;
after a restart the flush resumes at the first row without `ledger_seq`, and a `ref`
the ledger already holds answers as a duplicate, never as a second entry. Without
`peering` nothing is queued; a failing record never fails the request.

| Kind         | When                                                                                                                                                                                                                                                          | Body                                                                                                                                                              |
|--------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `auth:admin` | every write of *Administration*: `user.create`, `user.update`, `user.delete`, `role.create`, `role.update`, `role.delete`, `role.permission.add`, `role.permission.remove`, `role.member.add`, `role.member.remove`, `permission.create`, `permission.delete` | `{ protocol: "wf-admin-v1", action, actor, subject?, role?, is_admin?, requires_2fa?, permissions?, permission_count?, permission?, roles?, changed?, members? }` |
| `auth:token` | a personal token is issued or revoked                                                                                                                                                                                                                         | `{ protocol: "wf-token-v1", action: "issue" \| "revoke", subject, expires, grants?, scope? }`                                                                     |

The bodies are public and name nobody: `actor` and `subject` are commitments
`SHA-256("wf-ledger-subject-v1\n" + handle + "\n" + nonce)` over the account
handle of *Key-log statements*, with a nonce only the host can derive: the
`peering_commitment` of context `auth:ledger-opening` and value `ref + "\n" + role`
under the key the body names in `kid` (`ref` the entry's public `ref`, `role`
`actor` or `subject`). Entries without `kid` were recorded before the commitment
keys and use `HMAC-SHA256(key, ref + "\n" + role)` with the key derived from
`SECRET_KEY` (`legacy`); they stay openable only while `SECRET_KEY` does not change.
The host proves to an account or a verifier that an entry concerns it by disclosing
that nonce; without it, entries cannot be linked to an account or to each other. Role, permission and
grant names appear only as `SHA-256("wf-ledger-name-v1\n" + kind + "\n" + names)`
digests (`kind` `role`, `permission` or `grant`; several names sorted and joined by
`\n`). `changed` lists what an update changed (`username`, `email`, `password`,
`roles` for an account; `role`, `is_admin`, `requires_2fa`, `permissions` for a
role), `members` how many accounts a deletion touched, `grants` the number of
distinct grants a token carries and `expires` its expiry (Unix seconds). The entry
has no `subject` field of its own; the ledger's `ts` is the time.

### auth_login:admit *(query, fan-out)*

Requested by every route of the *Login gate* before it establishes a session.
Payload: `{ "method", "provider"? }`; the request is available to the handler
through the request context. Register with `events.query("auth_login:admit", False)`
and answer `None` to admit or a refusal code to refuse. A missing handler admits
everything.

### auth_credentials:admit *(query, fan-out)*

Requested by every route of the *Credential gate* before it changes a credential.
Payload: `{ "credential", "user_id" }`; the request is available to the handler
through the request context. Register with
`events.query("auth_credentials:admit", False)` and answer `None` to admit or a
refusal code to refuse. A missing handler admits everything.

### auth_mobile:delegate *(query)*

Requested when a password or provider sign-in of an account with a mobile device
opens its approval. Payload: `{ "user_id": <int> }`. A singleton extension point:
an additive that answers it with a dict takes the approval over (see *Delegated
approvals*); `{ "skippable": true }` additionally allows the fallback for accounts
without TOTP, WebAuthn or backup codes. A missing handler is not an error: `auth`
then uses its own number matching, and does the same when the handler raises or
answers anything but a dict.

### auth_page:confirmation · auth_page:reset · auth_page:invalid *(queries)*

Requested while handling the confirmation and reset routes to obtain the HTML
page bodies. These are extension points `auth` defines but does not implement: a
page-provider additive answers them. Each returns rendered HTML; a missing
provider raises `ValueError`, which `auth` treats as "no page available".
