from sqlalchemy import select
from sqlalchemy.orm import selectinload
import asyncio

from test_keylog import register

API = "/auth/api/v1/admin"
SEEN = { "ids": [] }


def _install():
    from webfluid.core.ext import events

    async def on_update(user_id):
        SEEN["ids"].append(user_id)

    if not SEEN.get("installed"):
        events.event("user:role-update", internal=False)(on_update)
        SEEN["installed"] = True


async def _promote(uid: int, name: str):
    from webfluid.core.ext import db
    from webfluid.extensions.security.models import User, Role

    async with db.ensured_async_executor(model=User) as e:
        result = await e.exec(select(User).options(selectinload(User.roles)).where(User.id == uid))
        user = result.first()
        role = await e.insert(Role(name))
        role.is_admin = True
        role.requires_2fa = False
        user.roles.append(role)


async def _admin(client_factory, name: str):
    _install()
    session, uid = await register(client_factory, name)
    await _promote(uid, f"{name}-admin")
    return session


async def _call(session, method, path, body=None):
    response = await session.client.request(method, API + path, json=body, headers=session.headers())
    assert response.status_code == 200, response.text
    return response.json()


async def _fired(action):
    await asyncio.sleep(0.2)
    SEEN["ids"].clear()
    result = await action
    await asyncio.sleep(0.2)
    return result, sorted(SEEN["ids"])


async def _role(session, name, permissions=()):
    role = await _call(session, "POST", "/roles", { "name": name, "permissions": list(permissions) })
    return role["id"]


async def _permission(session, name):
    return (await _call(session, "POST", "/permissions", { "name": name }))["id"]


async def test_changing_a_users_roles_signals_that_user(client_factory):
    admin = await _admin(client_factory, "ru-admin")
    _, uid = await register(client_factory, "ru-member")
    await _role(admin, "ru-editor")
    await _role(admin, "ru-viewer")

    _, ids = await _fired(_call(admin, "PATCH", f"/users/{uid}", { "roles": ["ru-editor"] }))
    assert ids == [uid]

    _, ids = await _fired(_call(admin, "PATCH", f"/users/{uid}", { "roles": ["ru-viewer"] }))
    assert ids == [uid]

    _, ids = await _fired(_call(admin, "PATCH", f"/users/{uid}", { "roles": ["ru-viewer"] }))
    assert ids == []

    _, ids = await _fired(_call(admin, "PATCH", f"/users/{uid}", { "username": "ru-member-renamed" }))
    assert ids == []

    _, ids = await _fired(_call(admin, "PATCH", f"/users/{uid}", { "roles": [] }))
    assert ids == [uid]


async def test_role_membership_changes_signal_the_member(client_factory):
    admin = await _admin(client_factory, "rm-admin")
    _, uid = await register(client_factory, "rm-member")
    role_id = await _role(admin, "rm-editor")

    _, ids = await _fired(_call(admin, "POST", f"/roles/{role_id}/users", { "user_id": uid }))
    assert ids == [uid]

    _, ids = await _fired(_call(admin, "DELETE", f"/roles/{role_id}/users/{uid}"))
    assert ids == [uid]


async def test_role_wide_changes_signal_every_member_once(client_factory):
    admin = await _admin(client_factory, "rw-admin")
    _, first = await register(client_factory, "rw-first")
    _, second = await register(client_factory, "rw-second")
    _, outsider = await register(client_factory, "rw-outsider")
    read = await _permission(admin, "rw-read")
    write = await _permission(admin, "rw-write")
    role_id = await _role(admin, "rw-editor", ["rw-read"])
    other_id = await _role(admin, "rw-other", ["rw-read"])
    members = sorted([first, second])

    for uid in members: await _call(admin, "POST", f"/roles/{role_id}/users", { "user_id": uid })
    await _call(admin, "POST", f"/roles/{other_id}/users", { "user_id": first })
    await _call(admin, "POST", f"/roles/{other_id}/users", { "user_id": outsider })

    role, ids = await _fired(_call(admin, "PATCH", f"/roles/{role_id}", { "permissions": ["rw-read", "rw-write"] }))
    assert ids == members and role["user_count"] == 2

    _, ids = await _fired(_call(admin, "PATCH", f"/roles/{role_id}", { "permissions": ["rw-write", "rw-read"] }))
    assert ids == []

    _, ids = await _fired(_call(admin, "PATCH", f"/roles/{role_id}", { "is_admin": True }))
    assert ids == members

    _, ids = await _fired(_call(admin, "PATCH", f"/roles/{role_id}", { "is_admin": False, "requires_2fa": False }))
    assert ids == members

    _, ids = await _fired(_call(admin, "PATCH", f"/roles/{role_id}", { "name": "rw-writer" }))
    assert ids == members

    _, ids = await _fired(_call(admin, "DELETE", f"/roles/{role_id}/permissions/{write}"))
    assert ids == members

    _, ids = await _fired(_call(admin, "POST", f"/roles/{role_id}/permissions", { "permission": "rw-write" }))
    assert ids == members

    _, ids = await _fired(_call(admin, "DELETE", f"/permissions/{read}"))
    assert ids == sorted([first, second, outsider])

    _, ids = await _fired(_call(admin, "DELETE", f"/roles/{role_id}"))
    assert ids == members


async def test_role_changes_without_members_stay_silent(client_factory):
    admin = await _admin(client_factory, "rs-admin")
    await _permission(admin, "rs-read")
    role_id = await _role(admin, "rs-empty")

    _, ids = await _fired(_call(admin, "PATCH", f"/roles/{role_id}", { "permissions": ["rs-read"] }))
    assert ids == []

    _, ids = await _fired(_call(admin, "DELETE", f"/roles/{role_id}"))
    assert ids == []
