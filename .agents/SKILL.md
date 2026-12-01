---
name: additive-auth
description: Use the `auth` Additive of a WebFluid project for sign-in, sessions, email verification, password reset, TOTP/WebAuthn/backup codes, OAuth providers and native-app provider sign-in, personal JWTs, mobile devices and their key log, signed actions (`wf-action-v1`), account deletion hooks, sign-in/credential/username gates, CSRF-aware `csrfFetch` with tracked interactions, user/role/permission administration and its ledger records. Load it before writing any login, session, 2FA, token or account-admin code, before gating a route on a signed-in user or a phone app, before storing rows per account (they must go when the account goes), and before adding a handler for an `auth_*` query or the `user:role-update` signal.
---

# auth — agent guide

<!-- index -->
This file is short enough to read whole; the ranges are for coming back to one section. Every file
it points to opens with an index of the same shape — read those first 30 lines, then only the ranges
the task needs.

- `26-51` **Task router**
- `52-61` **Do not build what it already does**
- `62-92` **Rules**
- `93-143` **Recipes**
- `144-152` **Common mistakes**
- `153-162` **Verify**
- `163-252` **Contract map**
<!-- /index -->

`auth` is a headless identity core: JSON only, and the one place where accounts, sessions and
second factors live. Other code reaches it through its routes and its id-scoped queries. If a task
needs any of the things below, the answer is to call or extend `auth`, not to write it again.

## Task router

Read this file whole, then only the sections named here — headings of [CONTRACT.md](CONTRACT.md), with
line ranges in the *Contract map* below.

- **Rows per account that must go with it** (a roster, settings, uploads of your own) → *Rule 5*, *Recipes:
  Remove your rows*; CONTRACT `auth_user:delete` — the one deletion hook, asked *before* the row goes
  (there is no signal afterwards).
- **Register, sign in, second factor, error shapes** → CONTRACT *Accounts & Sessions* (`POST
  /api/v1/users/create`, `POST /api/v1/users/login`), *Verification*, *Errors*; a new account stuck at
  `EMAIL_NOT_VERIFIED`: `auth_user:created`.
- **Keep an account until something is settled** → *Rule 7*, *Recipes: Keep an account*; CONTRACT
  `auth_user:delete:requirements`, *Deletion requirements*.
- **Gate a route on a signed-in user, roles or 2FA; react to role changes** → *Rules 1, 3*; CONTRACT
  *Accounts & Sessions* (*Login gate*, *Session flags*), `user:role-update`; the framework SKILL's
  Security guards.
- **App-only routes** → *Rule 2*, *Recipes: Refuse non-app requests*; CONTRACT *Mobile clients*,
  `auth_mobile:verify-client`.
- **Device-signed messages and actions** → *Rule 4*; CONTRACT *Mobile devices* (*Key-log statements*),
  `auth_verify-signature`, `auth_action:accept`, `auth_action:result`.
- **Refuse sign-ins, credential or username changes; prefill setup** → *Rules 6, 9*; CONTRACT *Login gate*,
  *Credential gate*, *Username gate and setup defaults*, `auth_login:admit`, `auth_credentials:admit`.
- **Send plaintext personal data from a page** → *Rule 10*; CONTRACT *Browser helpers*.
- **Tokens, OAuth, 2FA, administration** → CONTRACT *Personal JWT Tokens*, *OAuth providers*, *Two-Factor
  Authentication*, *Administration*; with `peering`: `peering_integrity`, `peering_record`.

## Do not build what it already does

- Registration, login, logout, email confirmation, password reset, unconfirmed-account cleanup.
- TOTP with QR provisioning, WebAuthn/passkeys, backup codes, attempt limits, replay protection.
- OAuth sign-in and linking; native-app provider sign-in through the system browser with PKCE.
- Personal JWTs with bounded lifetime and grant-only payloads, revocation, expiry watcher.
- A mobile device per account, device login, number-matching approval, key log and signed actions.
- Admin CRUD for users, roles, permissions, with `user:role-update` fired on every change and, with
  `peering`, an `auth:admin` ledger entry (`auth:token` for personal tokens) — never re-record these.

## Rules

1. **Gate routes with the framework guards, in this order of strength:** `require_user`
   (session), then verified email, then `require_2fa`. Activation routes stay low and escalate
   inside — never move a route that changes an established credential below `require_2fa`.
2. **App-only routes require a mobile client.** In your own Additive, ask
   `auth_mobile:verify-client` with `null` inside the request and answer `401` with the code it
   returns. Never invent a second secret or header.
3. **A role's `requires_2fa` is met by `has_2fa` or `has_mobile`.** Do not force TOTP on an
   account that has a phone; recommend it as a fallback.
4. **Sign every device message with its own purpose prefix** (`<your_id>_<purpose>`), the way
   `auth_mobile:login` does, and verify it through `auth_verify-signature`.
5. **Store data against an account only if you also answer `auth_user:delete`.** Open your own
   executor in the handler, delete only what you own, raise to abort, answer a dict.
6. **Gate sign-ins and credential changes through the fan-out queries** `auth_login:admit` and
   `auth_credentials:admit` instead of wrapping `auth`'s routes. `auth_credentials:admit` also
   covers `username`; answer `None` for every credential you do not mean to protect.
7. **Name what must happen before an account is deleted through `auth_user:delete:requirements`**
   instead of raising in `auth_user:delete`. Translate the description for the given `locale`,
   answer no entry for accounts you know nothing about, and still verify the requirement in your
   `auth_user:delete` handler.
8. **Never import from `additives.auth`.** Use its REST API from clients and its queries from
   server code.
9. **Gate usernames and the debug setup through the fan-out queries.** Answer `auth_username:admit`
   with an uppercase code to refuse a name and `auth_setup:defaults` to prefill or lock setup fields;
   never patch `auth` routes. Bearer tokens answer `503 REVOCATIONS_UNAVAILABLE` until the revocations
   are cached after `server:running` — retry, do not bypass.

10. **Send plaintext personal data with `csrfFetch(path, { …, interaction: { purpose, fields, values } })`**
    so it becomes a tracked interaction where the page offers one; passwords, codes and tokens never.

## Recipes

**Refuse non-app requests on a route of your own**

```python
from fastapi import Depends, HTTPException
from webfluid.core.ext import events


async def _mobile_client():
    try: code = await events.request("auth_mobile:verify-client", None)
    except ValueError: code = "INVALID_CLIENT"
    if code: raise HTTPException(status_code=401, detail=code)


MOBILE_CLIENT = [Depends(_mobile_client)]
```

Register with `router.post("/path", dependencies=MOBILE_CLIENT)(handler)`.

**Remove your rows when an account goes**

```python
events.query("auth_user:delete", False)(purge)

async def purge(data: dict) -> dict:
    async with db.async_executor(model=MyRow) as e:
        ...
    return {"status": "ok", "rows": count}
```

**Keep an account until something is settled**

```python
events.query("auth_user:delete:requirements", False)(requirements)

async def requirements(data: dict) -> list[dict]:
    async with db.async_executor(model=MyRow) as e:
        pending = await open_exports(e, data["user_id"])
    if not pending: return []
    async with babel.aforce(data["locale"]):
        text = babel.gettext("MY_EXPORT_REQUIRED")
    return [{"id": "my-id:export", "description": text, "requirement_met": False, "link": "/my-id/export"}]
```

**React to a new account without touching the confirmation mail:** subscribe to the internal
signal `auth_user:registered` (`{ user_id, username }`), not to `auth_user:created`.

**Encrypt something only the user's phone can read:** `auth_user-encrypt` with
`{ user_id, data: <base64url> }` answers an `x1.` envelope, or `null` without a device.

## Common mistakes

- Storing rows against an account without an `auth_user:delete` handler, or sharing the request's
  executor in it (open your own).
- Raising in `auth_user:delete` to say "not yet" — that is `auth_user:delete:requirements`.
- Wrapping or copying `auth` routes to add a check — use the fan-out gates.
- Inventing a second app secret or header instead of `auth_mobile:verify-client`.
- Importing from `additives.auth` instead of using its routes and queries.

## Verify

- `GET /auth/api/v1/users/me/available` tells signed in from signed out; `/users/me`'s `401`
  detail names the missing rung (`EMAIL_NOT_VERIFIED`, `TWO_FA_REQUIRED`).
- A mobile route called without the headers answers `401 INVALID_CLIENT`.
- `GET /auth/api/v1/users/me/deletion` lists your requirement; `DELETE /users/me` answers
  `409 DELETION_REQUIREMENTS_UNMET` while it is unmet.
- The Additive's tests live in `tests/` (gitignored); run them with
  `python -m pytest -q -p no:cacheprovider` from that directory.

## Contract map

<!-- index CONTRACT.md -->
Sections of `CONTRACT.md`, as that file stands now:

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
