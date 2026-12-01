# Changelog

What changed in the Authentication API, newest first.

### Durable access-rights records — 1 December 2026

- **Quiet session probe.** `static/js/utils.js` reads `GET /api/v1/users/me/available` instead of posting
  to `/users/login/available`: an anonymous visitor — also on the first visit — is no longer logged out and
  reloaded and sees no failing request; only a browser whose session is gone (marker `"1"`) logs out and
  reloads once. **Upgrade:** `static/js/utils.js` changed, so the `auth_utils_js` hash peers compare changes.
- **Nothing is lost when the ledger is down.** `auth:admin` and `auth:token` records are written into the
  outbox `auth_ledger_outbox` in the transaction of the change and sent right after it and every
  `AUTH_LEDGER_FLUSH_INTERVAL` seconds, oldest first; after a restart the flush resumes where it stopped and
  a repeat is a duplicate of the same `ref`.
- **Openings survive key changes.** The nonces that open `actor` and `subject` come from the peering
  Additive's `peering_commitment` under the key named in the body's `kid`; entries without `kid` keep the
  earlier `SECRET_KEY` scheme and still verify.
- **Upgrade:** a new table `auth_ledger_outbox` (with `peering`); create it with your migrations.

### Tracked interactions in csrfFetch — 30 November 2026

- Agent docs: SKILL reorganised around task routes; eval cases in `.agents/evals/` for `claude plugin eval`;
  the contract documents registration errors and `roles`, the second-factor sign-in, the `422` shape and the
  `utils.js` session probe.
- `window.wf.adt.auth.csrfFetch(input, init)` accepts `init.interaction = { purpose, fields, values?, path? }`:
  a same-origin request then runs through `window.wf.interactions.track` when the page offers it (the
  method is filled in, the `X-WF-Interaction` header is merged) and the `Response` comes back unchanged.
  `path` is recorded only when given, as the route template — the concrete URL never is. Without it,
  nothing changes.
- **Upgrade:** `static/js/utils.js` changed, so the `auth_utils_js` hash peers compare changes with it.
  New contract: the `interaction` option.

### Access rights in the peering ledger — 29 November 2026

- **Administrative actions are recorded.** With `peering` installed, every successful write of the
  administration API — accounts, roles, role permissions and members, permissions — appends an
  `auth:admin` entry to the host ledger right after it is committed: the action, what changed, whether a
  role is an administrator role and whether it requires 2FA, and digests of role and permission names.
  The acting and the affected account appear only as commitments the host can open with a nonce derived
  from `SECRET_KEY`; names, e-mail addresses, ids and handles never appear.
- **Personal tokens are recorded.** Issuing and revoking a personal token appends `auth:token` with the
  account commitment, the number and digest of its grants and its expiry.
- **Configuration record.** The `peering_integrity` answer gains `auth_config`: whether administrator roles
  require 2FA, token lifetimes, the native-app redirect allow-list, the WebAuthn relying party and the
  origin. A change shows up in the signed ledger at the next integrity run.
- New service `LedgerService` (`services/ledger.py`) holds the recording; the key-log outbox uses it.
  Without `peering` nothing is recorded and nothing changes; a failing record never fails a request.

### Username gate, setup defaults and revocations after start — 17 November 2026

Requires WebFluid with the `server:running` signal.

- **Revoked tokens are cached once the server runs.** The re-cache of revoked personal tokens moved
  from the startup job to a `server:running` listener, so it no longer delays or breaks the start and
  runs once per process. Until it has finished, a request carrying a bearer token waits up to five
  seconds for it and otherwise answers `503 REVOCATIONS_UNAVAILABLE` with `Retry-After: 30`; session
  requests are unaffected. A failed load is retried every 30 seconds and logged.
- **Username gate.** Registration, the administrator's account creation and a username change ask the
  fan-out query `auth_username:admit` with `{ username, user_id }`. A handler answers `true`/`null` to
  admit, an uppercase error code such as `USERNAME_RESERVED` to refuse with that code, or anything else
  to refuse with `403 USERNAME_NOT_ADMITTED`; a failing handler refuses with `503 USERNAME_GATE_FAILED`.
  Sign-ups through an OAuth provider skip refused name candidates.
- **Defaults for the initial setup.** `GET /api/v1/dev/setup` also returns `defaults`, merged from the
  fan-out query `auth_setup:defaults` (`{ admin_user: { username, email }, admin_role: { name } }`, each
  `{ value, locked }`). `POST /api/v1/dev/setup` refuses a changed locked field with
  `422 SETUP_FIELD_LOCKED`.
- **`auth_user:registered` names its source.** The signal carries `source`: `setup` for the initial
  setup, `registration` otherwise.

## 1.1a1

Requires WebFluid `1.0.0rc1`.

### Deletion requirements

Additives can now say what has to happen before an account may be deleted. They answer the fan-out
query `auth_user:delete:requirements` with entries made of a translated description, a
`requirement_met` flag and an optional link. `GET /users/me/deletion` (and
`GET /admin/users/{id}/deletion`) return the list; both delete routes answer
`409 DELETION_REQUIREMENTS_UNMET` and the unconfirmed-account sweep skips the account while an entry
is unmet. A handler that fails blocks the deletion with `503 DELETION_GATE_FAILED`.

### Username changes pass the credential gate

`PATCH /users/me` asks `auth_credentials:admit` with `credential: "username"` before it renames an
account, so an additive can protect a username.

**Upgrade:** a handler of `auth_credentials:admit` that refuses every credential it does not know now
also refuses username changes. Answer `None` for `username` unless you mean to block it.

### `auth_user:registered`

A new internal signal carries `{ user_id, username }` after a registration. Subscribe to it instead of
`auth_user:created` when you only need to know that an account exists: a handler on
`auth_user:created` counts as the confirmation mailer.

### Code structure

The Python code follows the ecosystem's code style (WebFluid `references/style.md`). Every service is a class exported from
`services` (`ActionService`, `ApprovalService`, `ClientService`, `CredentialService`,
`KeylogService`, `MobileService`, `OutboxService`, `ProviderAppService`, `RetirementService`), the
exceptions live in `exceptions.py`, and the two-factor routes are a package with one module per
method (`status`, `totp`, `webauthn`, `backup`, `mobile`). Routes, signals, queries and
configuration are unchanged.

### Agent documentation in `.agents/`

`CONTRACT.md` moves to `.agents/CONTRACT.md`, next to the skill, so everything addressed to agents
lives in one folder.

### Provider sign-in instead of "SSO"

Single sign-on is a feature of the account layer built on top of `auth`; `auth` itself only knows
OAuth providers. Everything that carried the SSO name now speaks of providers:

- `AUTH_SSO_APP_REDIRECTS` and `AUTH_SSO_APP_TTL` are now `AUTH_PROVIDER_APP_REDIRECTS` and
  `AUTH_PROVIDER_APP_TTL`.
- The errors `SSO_APP_DISABLED` and `SSO_APP_EXPIRED` are now `PROVIDER_APP_DISABLED` and
  `PROVIDER_APP_EXPIRED`.
- The login gate reports native-app sign-ins as `app-provider` instead of `app-sso`.
- The admin user list carries `providers` (the names of the linked providers) instead of the
  boolean `sso`.

**Upgrade:** rename the two settings in your configuration, check gate handlers that compare the
method with `app-sso`, and read `providers` instead of `sso` in admin clients.

### Routes only your phone app can call

`auth` now tells a request from your mobile app apart from everything else, and the routes that only
the app calls accept nothing else.

- Device routes (`/mobile`, `/mobile/challenge`, `/mobile/login`, `/mobile/keylog`,
  `/mobile/actions`, and the device side of the 2FA approval: `/users/2fa/mobile/pending`,
  `/approve`, `/deny`) require the `X-Client-Ident` header with the deployment's mobile secret and a
  platform user agent such as `myapp/1.0.0 (android; com.example.app)`. Anything else gets
  `401 INVALID_CLIENT` or `401 INVALID_USER_AGENT`.
- The user-agent check accepts a known shape instead of chasing a list of browsers and bots, so a
  new crawler or browser engine cannot slip through by an unknown name.
- The secret is compared in constant time, and a missing secret refuses every request instead of
  matching a missing header.
- The new query `auth_mobile:verify-client` applies the same check to any route outside `auth`; it
  answers `null` or the refusal code.

**Upgrade:** set `MOBILE_SECRET` in the `[auth]` section of the app config — `wf create app`
generates one — and have your app send it as `X-Client-Ident`. `auth` refuses to start without it
under `wf run`.

### The phone as an account's device

An account can bind one phone. The phone holds an X25519 and an Ed25519 key pair; `auth` only ever
sees the public halves.

- `POST /api/v1/mobile` binds the first device, `PUT /api/v1/mobile` replaces it — only from a
  session that signed in with a password or a provider, never from a device login — and
  `POST /api/v1/mobile/login` signs in with a challenge (`POST /api/v1/mobile/challenge`) signed
  by the device. Unknown accounts, accounts without a device and wrong signatures are
  indistinguishable.
- Every binding, replacement, recovery authority and browser key is a statement in the account's
  **key log** (`GET /api/v1/mobile/keylog`), signed by the device, the recovery key or — flagged —
  the host. `auth_keylog:state`, `:append` and `:unlink` let other Additives read and extend it.
- **Signed actions:** `auth_action:accept` verifies a `wf-action-v1` action signed by the device
  (account, target, committed parameters, sequence, chain, replay, validity window) and
  `auth_action:result` records what the host did with it (`GET /api/v1/mobile/actions`). With the
  `peering` Additive, key statements and actions are handed to `peering_record` every
  `AUTH_LEDGER_FLUSH_INTERVAL` seconds (`auth_ledger:flush`).
- `auth_user-encrypt` seals data so only the account's device can open it; `auth_verify-signature`
  checks a device signature; `auth_mobile:fingerprint` names the device in pushes.
- `auth_mobile:replaced` is emitted when an account moved to other device keys.

### The phone counts as second factor

Once an account has a device, every password or provider sign-in — in a browser or in an app on
another phone — has to be approved on it by number matching. The session carries no user until the
approval is complete, so every gate of every Additive answers `401 NOT_AUTHENTICATED` in the
meantime. The signing-in client follows the approval through `GET /api/v1/users/2fa/mobile` and
finishes with `/complete`, `/fallback` (TOTP, WebAuthn or a backup code instead) or `/cancel`; the
device is notified by the `auth_mobile:approval` push.

An Additive that runs its own second factor on the device takes the approval over with the
`auth_mobile:delegate` query and settles it through `auth_mobile:approval-state` and
`auth_mobile:resolve`.

`GET /users/me` answers `has_mobile`. A role that requires two-factor authentication is satisfied
by a phone, so clients no longer have to force TOTP or a security key on an account that already
has its phone as second factor — they recommend one as a fallback instead.

### Provider sign-in from native apps

A native app signs in with a provider in the system browser instead of an embedded web view
(RFC 8252): `POST /api/v1/{provider}/app` starts the flow with a PKCE challenge and a redirect from
`AUTH_PROVIDER_APP_REDIRECTS`, the callback hands the app a single-use code instead of signing the
browser in, and `POST /api/v1/{provider}/app/exchange` turns code and verifier into the app's
session. The flow is off while `AUTH_PROVIDER_APP_REDIRECTS` is empty.

### Gates for other Additives

- **Login gate:** every route that would establish a session from credentials first asks the
  fan-out query `auth_login:admit` with the method (`password`, `register`, `setup`, `provider`,
  `app-provider`, `device`). A refusal code is answered as `403 <code>`.
- **Credential gate:** every route that changes the password or a second factor first asks
  `auth_credentials:admit`.
- Without a handler nothing changes.

### Account deletion

`auth_user:delete` is fanned out before an account row is deleted — by `DELETE /users/me`, by the
admin route and by the sweep of unconfirmed accounts — so every Additive can remove what it stores
against the account. `DELETE /users/me` answers `500 DELETION_INCOMPLETE` and keeps the account
when a handler fails.

A deleted account is retired first: its personal tokens are revoked, and a key log that anchors
anything is closed with a host statement carrying `reset: true`. A new account that SQLite later
gives the same id therefore starts without the device, keys or links of its predecessor.

### Email verification

- The email address left `PATCH /users/me`. `GET /api/v1/verification/email` reports its state,
  `POST /api/v1/verification/email` sets or changes it and `POST /api/v1/verification/email/resend`
  resends the confirmation. These routes are gated at the lowest rung (a session), so an account
  can finish its activation — for example after a provider sign-in that carried no address — and
  escalate internally where a change is as sensitive as a fully authenticated one.
- Without an `auth_send:confirm` handler an address is accepted as verified instead of locking the
  account behind a gate nothing can open.
- `auth_send:confirm` always carries the request's `locale`.
- A confirmation link issued for an address change only confirms that address, and only while it is
  still the pending one.

**Upgrade:** `POST /api/v1/users/confirm/resend` is replaced by
`POST /api/v1/verification/email/resend`; clients change the address through
`POST /api/v1/verification/email`.

### Hardening

- A password reset no longer tells who has an account. `POST /api/v1/users/reset/request` answers
  `{ "status": "ok" }` for every address and sends the link only to an existing account;
  `400 UNKNOWN_EMAIL` is gone. Without an Additive that delivers the mail, every address alike
  answers `400 NO_HANDLER`.
- Reset and confirmation links in mails start with `BASE_URL`, never with the `Host` header of the
  request, so a forged host cannot divert a mailed token.
- Rate limits on every route that takes a secret: registration, login, setup, password reset,
  `PATCH /users/me`, TOTP, WebAuthn and backup-code verification, and the mobile routes.
- Ten failed TOTP or backup-code verifications of an account within 15 minutes answer
  `429 TOO_MANY_ATTEMPTS`, whatever address they come from.
- A TOTP code is accepted once; a code of the same or an earlier time step is refused.
- An unknown account and a wrong password take the same time and answer the same
  `401 INVALID_CREDENTIALS`; a provider-only account answers `400 PROVIDER_ONLY`.
- A session that has not passed its second factor can no longer enrol another one once the account
  holds a factor.
- Personal tokens: names are 1–64 characters and unique among the live tokens, the payload may only
  carry `permissions`, the lifetime is bounded by `AUTH_JWT_MAX_DAYS` (365). Renaming or revoking a
  token another account owns answers `400 UNKNOWN_TOKEN`.

### Fixes

- The German text of `PROVIDER_ONLY` says *Anmeldung* like the rest of the sign-in texts.
- Token revocation warming runs after registration setup and propagates database failures.
  Missing tables or unavailable storage must not silently leave revoked tokens usable. Apply
  migrations before enabling authentication. Tests import the token models before creating their
  disposable database schema.

### Signals

- `user:role-update` is emitted by the server, after the change is committed, for every admin
  route that changes what a user is granted — once per affected user.
- `auth_oauth:first-callback` is emitted when a provider sign-in created an account, with the
  provider's claims normalised to stable field names (`first_name`, `last_name`, `roles`, …).

### Integrity

With the `peering` Additive, `auth` reports the hash of the `static/js/utils.js` it serves through
`peering_integrity`.

## 1.0b1

Requires WebFluid `1.0.0b1` or later.

- Every route opens its own database session and loads the relations it reads up front, as
  WebFluid `1.0.0b1` requires.
- Role member counts and permission role counts are counted in the database instead of loading
  every member.
- The guards against removing your own admin role await the admin check.
- Renaming and revoking a personal token compare the owner by account id.

## 1.0a1

The first version. Requires WebFluid `1.0.0a2`.

- Registration, email confirmation with removal of accounts that stay unconfirmed, password reset,
  sessions, and OAuth sign-in and linking.
- Two-factor authentication with TOTP, WebAuthn/passkeys and backup codes.
- Personal JWTs with a nightly watcher that keeps revoked tokens out of circulation.
- Admin endpoints for users, roles and permissions.
