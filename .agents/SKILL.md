---
name: additive-auth
description: Use the `auth` Additive of a WebFluid project for sign-in, sessions, email verification, password reset, TOTP/WebAuthn/backup codes, OAuth providers and native-app provider sign-in, personal JWTs, mobile devices and their key log, and user/role/permission administration. Load it before writing any login, session, 2FA, token or account-admin code, before gating a route on a signed-in user or a phone app, and before adding a handler for an `auth_*` query or signal.
---

# auth — agent guide

<!-- index -->
This file is short enough to read whole; the ranges are for coming back to one section. Every file
it points to opens with an index of the same shape — read those first 30 lines, then only the ranges
the task needs.

- `24-32` **Do not build what it already does**
- `33-60` **Rules**
- `61-111` **Recipes**
- `112-121` **Verify**
- `122-209` **Contract map**
<!-- /index -->

`auth` is a headless identity core: JSON only, and the one place where accounts, sessions and
second factors live. Other code reaches it through its routes and its id-scoped queries. If a task
needs any of the things below, the answer is to call or extend `auth`, not to write it again.

## Do not build what it already does

- Registration, login, logout, email confirmation, password reset, unconfirmed-account cleanup.
- TOTP with QR provisioning, WebAuthn/passkeys, backup codes, attempt limits, replay protection.
- OAuth sign-in and linking; native-app provider sign-in through the system browser with PKCE.
- Personal JWTs with bounded lifetime and grant-only payloads, revocation, expiry watcher.
- A mobile device per account, device login, number-matching approval, key log and signed actions.
- Admin CRUD for users, roles, permissions, with `user:role-update` fired on every change.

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

- `106-120` **At a glance**
- `121-841` **API**
  - `128-133` Health
    - `130-133` GET /api/health
  - `134-147` Bootstrap
    - `139-142` GET /api/v1/dev/setup
    - `143-147` POST /api/v1/dev/setup
  - `148-386` Accounts & Sessions
    - `150-155` POST /api/v1/users/create
    - `156-159` POST /api/v1/users/login/available
    - `160-175` POST /api/v1/users/login
    - `176-179` GET /api/v1/users/logout
    - `180-200` Login gate
    - `201-222` Credential gate
    - `223-254` Mobile clients
    - `255-263` Session flags
    - `264-273` GET /api/v1/users/me/available
    - `274-308` GET /api/v1/users/me · PATCH /api/v1/users/me · DELETE /api/v1/users/me
    - `309-331` Deletion requirements
    - `332-366` Verification
    - `367-375` Email confirmation
    - `376-386` Password reset
  - `387-425` OAuth providers
    - `399-425` Sign-in from a native app
  - `426-447` Personal JWT Tokens
  - `448-575` Two-Factor Authentication
    - `459-462` GET /api/v1/users/2fa
    - `463-475` TOTP
    - `476-483` WebAuthn / Passkeys
    - `484-493` Backup codes
    - `494-559` Mobile approval
    - `560-575` Delegated approvals
  - `576-694` Mobile devices
    - `588-593` POST /api/v1/mobile/challenge
    - `594-601` GET /api/v1/mobile
    - `602-609` GET /api/v1/mobile/keylog
    - `610-628` Key-log statements
    - `629-633` GET /api/v1/mobile/actions
    - `634-660` POST /api/v1/mobile
    - `661-675` PUT /api/v1/mobile
    - `676-694` POST /api/v1/mobile/login
  - `695-743` Administration
    - `700-714` Users — grant `users:read` / `users:write`
    - `715-732` Roles — grant `roles:read` / `roles:write`
    - `733-743` Permissions — grant `permissions:read` / `permissions:write`
  - `744-756` Username gate and setup defaults
  - `757-763` Token revocations at start
  - `764-841` Errors
- `842-1178` **Events / Queries**
  - `848-972` Triggers
    - `850-856` auth_user:created
    - `857-867` auth_user:registered
    - `868-873` auth_user:confirmed
    - `874-889` user:role-update
    - `890-899` auth_send:confirm
    - `900-904` auth_send:reset
    - `905-941` auth_oauth:first-callback
    - `942-948` auth_token:expires
    - `949-963` auth_mobile:approval
    - `964-972` auth_mobile:replaced
  - `973-1076` Provides
    - `980-993` auth_user-encrypt *(query)*
    - `994-1005` auth_verify-signature *(query)*
    - `1006-1010` auth_keylog:state *(query)*
    - `1011-1018` auth_keylog:append *(query)*
    - `1019-1027` auth_keylog:unlink *(query)*
    - `1028-1035` auth_action:accept *(query)*
    - `1036-1040` auth_action:result *(query)*
    - `1041-1045` auth_ledger:flush *(query)*
    - `1046-1055` auth_mobile:verify-client *(query)*
    - `1056-1062` auth_mobile:fingerprint *(query)*
    - `1063-1068` auth_mobile:approval-state *(query)*
    - `1069-1076` auth_mobile:resolve *(query)*
  - `1077-1178` Consumes
    - `1079-1109` auth_user:delete *(query, fan-out)*
    - `1110-1128` auth_user:delete:requirements *(query, fan-out)*
    - `1129-1137` auth_delete:unconfirmed *(signal)*
    - `1138-1146` peering_integrity *(provider, only with `peering`)*
    - `1147-1154` auth_login:admit *(query, fan-out)*
    - `1155-1162` auth_credentials:admit *(query, fan-out)*
    - `1163-1172` auth_mobile:delegate *(query)*
    - `1173-1178` auth_page:confirmation · auth_page:reset · auth_page:invalid *(queries)*
<!-- /index -->
