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
- `33-51` **Rules**
- `52-85` **Recipes**
- `86-93` **Verify**
- `94-176` **Contract map**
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
   `auth_credentials:admit` instead of wrapping `auth`'s routes.
7. **Never import from `additives.auth`.** Use its REST API from clients and its queries from
   server code.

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

**Encrypt something only the user's phone can read:** `auth_user-encrypt` with
`{ user_id, data: <base64url> }` answers an `x1.` envelope, or `null` without a device.

## Verify

- `GET /auth/api/v1/users/me/available` tells signed in from signed out; `/users/me`'s `401`
  detail names the missing rung (`EMAIL_NOT_VERIFIED`, `TWO_FA_REQUIRED`).
- A mobile route called without the headers answers `401 INVALID_CLIENT`.
- The Additive's tests live in `tests/` (gitignored); run them with
  `python -m pytest -q -p no:cacheprovider` from that directory.

## Contract map

<!-- index CONTRACT.md -->
Sections of `CONTRACT.md`, as that file stands now:

- `101-115` **At a glance**
- `116-782` **API**
  - `123-128` Health
    - `125-128` GET /api/health
  - `129-142` Bootstrap
    - `134-137` GET /api/v1/dev/setup
    - `138-142` POST /api/v1/dev/setup
  - `143-356` Accounts & Sessions
    - `145-150` POST /api/v1/users/create
    - `151-154` POST /api/v1/users/login/available
    - `155-170` POST /api/v1/users/login
    - `171-174` GET /api/v1/users/logout
    - `175-195` Login gate
    - `196-216` Credential gate
    - `217-248` Mobile clients
    - `249-257` Session flags
    - `258-267` GET /api/v1/users/me/available
    - `268-301` GET /api/v1/users/me · PATCH /api/v1/users/me · DELETE /api/v1/users/me
    - `302-336` Verification
    - `337-345` Email confirmation
    - `346-356` Password reset
  - `357-395` OAuth providers
    - `369-395` Sign-in from a native app
  - `396-417` Personal JWT Tokens
  - `418-545` Two-Factor Authentication
    - `429-432` GET /api/v1/users/2fa
    - `433-445` TOTP
    - `446-453` WebAuthn / Passkeys
    - `454-463` Backup codes
    - `464-529` Mobile approval
    - `530-545` Delegated approvals
  - `546-664` Mobile devices
    - `558-563` POST /api/v1/mobile/challenge
    - `564-571` GET /api/v1/mobile
    - `572-579` GET /api/v1/mobile/keylog
    - `580-598` Key-log statements
    - `599-603` GET /api/v1/mobile/actions
    - `604-630` POST /api/v1/mobile
    - `631-645` PUT /api/v1/mobile
    - `646-664` POST /api/v1/mobile/login
  - `665-710` Administration
    - `670-681` Users — grant `users:read` / `users:write`
    - `682-699` Roles — grant `roles:read` / `roles:write`
    - `700-710` Permissions — grant `permissions:read` / `permissions:write`
  - `711-782` Errors
- `783-1089` **Events / Queries**
  - `789-902` Triggers
    - `791-797` auth_user:created
    - `798-803` auth_user:confirmed
    - `804-819` user:role-update
    - `820-829` auth_send:confirm
    - `830-834` auth_send:reset
    - `835-871` auth_oauth:first-callback
    - `872-878` auth_token:expires
    - `879-893` auth_mobile:approval
    - `894-902` auth_mobile:replaced
  - `903-1006` Provides
    - `910-923` auth_user-encrypt *(query)*
    - `924-935` auth_verify-signature *(query)*
    - `936-940` auth_keylog:state *(query)*
    - `941-948` auth_keylog:append *(query)*
    - `949-957` auth_keylog:unlink *(query)*
    - `958-965` auth_action:accept *(query)*
    - `966-970` auth_action:result *(query)*
    - `971-975` auth_ledger:flush *(query)*
    - `976-985` auth_mobile:verify-client *(query)*
    - `986-992` auth_mobile:fingerprint *(query)*
    - `993-998` auth_mobile:approval-state *(query)*
    - `999-1006` auth_mobile:resolve *(query)*
  - `1007-1089` Consumes
    - `1009-1039` auth_user:delete *(query, fan-out)*
    - `1040-1048` auth_delete:unconfirmed *(signal)*
    - `1049-1057` peering_integrity *(provider, only with `peering`)*
    - `1058-1065` auth_login:admit *(query, fan-out)*
    - `1066-1073` auth_credentials:admit *(query, fan-out)*
    - `1074-1083` auth_mobile:delegate *(query)*
    - `1084-1089` auth_page:confirmation · auth_page:reset · auth_page:invalid *(queries)*
<!-- /index -->
