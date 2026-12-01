from webfluid.core.context import FluidContext
from webfluid.core.ext import db, security as s
from webfluid.extensions.security.models import User, Role, Permission
from webfluid.extensions.security.models.user import user_roles
from fastapi import HTTPException
from sqlalchemy import select, func
from sqlalchemy.orm import selectinload

from ...schemas.v1 import AdminCreateRole, AdminUpdateRole, AdminRolePermission, AdminRoleMember
from ...services import LedgerService, OutboxService
from ..utils import resolver, role_update


def _serialize(role: Role, user_count: int = 0) -> dict:
    return {
        "id": role.id,
        "name": role.name,
        "is_admin": role.is_admin,
        "requires_2fa": role.requires_2fa,
        "permissions": [perm.name for perm in role.permissions],
        "user_count": user_count
    }


async def _user_counts(role_ids: list[int], e) -> dict[int, int]:
    if not role_ids: return {}
    result = await e.exec(
        select(user_roles.c.role_id, func.count())
        .where(user_roles.c.role_id.in_(role_ids))
        .group_by(user_roles.c.role_id),
        scalars=False
    )
    return {row[0]: row[1] for row in result.all()}


async def _user_count(role_id: int, e) -> int:
    return (await _user_counts([role_id], e)).get(role_id, 0)


async def _member_ids(role_id: int, e) -> list[int]:
    result = await e.exec(
        select(user_roles.c.user_id).where(user_roles.c.role_id == role_id)
    )
    return list(result.all())


def _effect(role: Role) -> tuple:
    return (
        role.name, role.is_admin, role.requires_2fa,
        frozenset(permission.id for permission in role.permissions)
    )


def _resolve_requires_2fa(is_admin: bool, requires_2fa: bool) -> bool:
    if is_admin and FluidContext.current().fluid.config.get(
            "AUTH_ADMIN_ROLE_REQUIRES_2FA", True
    ):
        return True
    return requires_2fa


async def _get_role(role_id: int, e) -> Role:
    result = await e.exec(select(Role).options(
        selectinload(Role.permissions)
    ).where(Role.id == role_id))
    role = result.first()
    if not role:
        raise HTTPException(status_code=404, detail="UNKNOWN_ROLE")
    return role


async def _get_permission(name: str, e) -> Permission:
    result = await e.exec(select(Permission).where(Permission.name == name))
    permission = result.first()
    if not permission:
        raise HTTPException(status_code=404, detail="UNKNOWN_PERMISSION")
    return permission


async def config_request(_ = resolver("roles:read")):
    cfg = FluidContext.current().fluid.config
    return {
        "admin_role_requires_2fa": cfg.get("AUTH_ADMIN_ROLE_REQUIRES_2FA", True)
    }


async def list_request(_ = resolver("roles:read")):
    async with db.ensured_async_executor(model=Role) as e:
        result = await e.exec(select(Role).options(
            selectinload(Role.permissions)
        ).order_by(Role.name))

        roles = list(result.all())
        counts = await _user_counts([role.id for role in roles], e)
        return [_serialize(role, counts.get(role.id, 0)) for role in roles]


async def create_request(create: AdminCreateRole, admin: User = resolver("roles:write")):
    async with db.ensured_async_executor(model=Role) as e:
        result = await e.exec(select(Role).where(Role.name == create.name).limit(1))
        if result.first():
            raise HTTPException(status_code=409, detail="ROLE_EXISTS")

        role = await e.insert(Role(create.name))
        role.is_admin = create.is_admin
        role.requires_2fa = _resolve_requires_2fa(create.is_admin, create.requires_2fa)

        for name in create.permissions:
            role.permissions.append(await _get_permission(name, e))

        await e.flush()
        response = _serialize(role)
        await LedgerService.admin(e, "role.create", LedgerService.actor(admin), **LedgerService.role(role))

    await OutboxService.flush()
    return response


async def update_request(
        role_id: int, update: AdminUpdateRole, admin: User = resolver("roles:write")
):
    async with db.ensured_async_executor(model=Role) as e:
        role = await _get_role(role_id, e)
        before = _effect(role)
        previous = LedgerService.role(role)

        if update.name is not None and update.name != role.name:
            result = await e.exec(select(Role).where(Role.name == update.name).limit(1))
            if result.first():
                raise HTTPException(status_code=409, detail="ROLE_EXISTS")
            role.name = update.name

        is_admin = role.is_admin if update.is_admin is None else update.is_admin
        requires_2fa = (
            role.requires_2fa if update.requires_2fa is None else update.requires_2fa
        )
        role.is_admin = is_admin
        role.requires_2fa = _resolve_requires_2fa(is_admin, requires_2fa)

        if update.permissions is not None:
            resolved = []
            for name in update.permissions:
                resolved.append(await _get_permission(name, e))
            role.permissions = resolved

        await e.flush()
        members = await _member_ids(role.id, e) if _effect(role) != before else []
        response = _serialize(role, await _user_count(role.id, e))
        facts = LedgerService.role(role)
        changed = [name for name in ("role", "is_admin", "requires_2fa", "permissions")
                   if facts[name] != previous[name]]
        if changed: await LedgerService.admin(e, "role.update", LedgerService.actor(admin), changed=changed, **facts)

    if changed: await OutboxService.flush()
    role_update(members)
    return response


async def delete_request(role_id: int, admin: User = resolver("roles:write")):
    async with db.ensured_async_executor(model=Role) as e:
        role = await _get_role(role_id, e)
        members = await _member_ids(role.id, e)
        facts = LedgerService.role(role)
        await e.delete(role)
        await LedgerService.admin(e, "role.delete", LedgerService.actor(admin), members=len(members), **facts)

    await OutboxService.flush()
    role_update(members)
    return {"status": "ok"}


async def add_permission_request(
        role_id: int, body: AdminRolePermission, admin: User = resolver("roles:write")
):
    async with db.ensured_async_executor(model=Role) as e:
        role = await _get_role(role_id, e)
        permission = await _get_permission(body.permission, e)

        if permission in role.permissions:
            raise HTTPException(status_code=409, detail="PERMISSION_ALREADY_ON_ROLE")

        role.permissions.append(permission)
        members = await _member_ids(role.id, e)
        await LedgerService.admin(e, "role.permission.add", LedgerService.actor(admin),
                                  permission=LedgerService.name("permission", permission.name),
                                  **LedgerService.role(role))

    await OutboxService.flush()
    role_update(members)
    return {"status": "ok"}


async def remove_permission_request(
        role_id: int, permission_id: int, admin: User = resolver("roles:write")
):
    async with db.ensured_async_executor(model=Role) as e:
        role = await _get_role(role_id, e)

        permission = next((p for p in role.permissions if p.id == permission_id), None)
        if not permission:
            raise HTTPException(status_code=404, detail="PERMISSION_NOT_ON_ROLE")

        role.permissions.remove(permission)
        members = await _member_ids(role.id, e)
        await LedgerService.admin(e, "role.permission.remove", LedgerService.actor(admin),
                                  permission=LedgerService.name("permission", permission.name),
                                  **LedgerService.role(role))

    await OutboxService.flush()
    role_update(members)
    return {"status": "ok"}


async def add_member_request(
        role_id: int, body: AdminRoleMember, admin: User = resolver("roles:write")
):
    async with db.ensured_async_executor(model=Role) as e:
        role = await _get_role(role_id, e)

        result = await e.exec(select(User).options(
            selectinload(User.roles)
        ).where(User.id == body.user_id))
        user = result.first()
        if not user:
            raise HTTPException(status_code=404, detail="UNKNOWN_USER")

        if role in user.roles:
            raise HTTPException(status_code=409, detail="USER_ALREADY_IN_ROLE")

        user.roles.append(role)
        await LedgerService.admin(e, "role.member.add", LedgerService.actor(admin), body.user_id,
                                  **LedgerService.role(role))

    await OutboxService.flush()
    role_update([body.user_id])
    return {"status": "ok"}


async def remove_member_request(
        role_id: int, user_id: int, admin: User = resolver("roles:write")
):
    async with db.ensured_async_executor(model=Role) as e:
        role = await _get_role(role_id, e)

        result = await e.exec(select(User).options(
            selectinload(User.roles)
        ).where(User.id == user_id))
        user = result.first()
        if not user:
            raise HTTPException(status_code=404, detail="UNKNOWN_USER")

        if admin and user.id == admin.id and role.is_admin \
                and await s.user_service.is_admin(user):
            remaining_admin = any(
                r.is_admin for r in user.roles if r.id != role.id
            )
            if not remaining_admin:
                raise HTTPException(status_code=400, detail="CANNOT_REVOKE_OWN_ADMIN")

        if role not in user.roles:
            raise HTTPException(status_code=404, detail="USER_NOT_IN_ROLE")

        user.roles.remove(role)
        await LedgerService.admin(e, "role.member.remove", LedgerService.actor(admin), user_id,
                                  **LedgerService.role(role))

    await OutboxService.flush()
    role_update([user_id])
    return {"status": "ok"}
