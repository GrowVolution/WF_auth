from webfluid.core.context import FluidContext
from webfluid.core.ext import db, security as s, babel
from webfluid.extensions.security.models import User, Role, Permission
from fastapi import Request, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import selectinload
from typing import Optional

from ...schemas.v1 import CreateUser, AdminUpdateUser
from ...services import DeletionService, LedgerService, OutboxService
from ..utils import admit_username, resolver, role_update
from .create import create_user, trigger_created
from .user import purge
from .verification import confirmation_link, locale, send_confirmation


def _with_relations(stmt):
    return stmt.options(
        selectinload(User.identities),
        selectinload(User.roles)
    )


async def _serialize(user: User) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "email_verified": user.email_verified,
        "is_admin": await s.user_service.is_admin(user),
        "has_2fa": s.user_service.has_2fa(user),
        "providers": sorted({ i.provider for i in user.identities }),
        "roles": [role.name for role in user.roles]
    }


async def _get_user(user_id: int, e) -> User:
    result = await e.exec(_with_relations(
        select(User).where(User.id == user_id)
    ))
    user = result.first()
    if not user:
        raise HTTPException(status_code=404, detail="UNKNOWN_USER")
    return user


def _roles(roles: list[Role]) -> dict:
    return { "roles": LedgerService.names("role", [role.name for role in roles]),
             "is_admin": any(role.is_admin for role in roles) }


async def _resolve_roles(names: list[str], e) -> list[Role]:
    roles = []
    for name in names:
        result = await e.exec(select(Role).where(Role.name == name))
        role = result.first()
        if not role:
            raise HTTPException(status_code=404, detail="UNKNOWN_ROLE")
        roles.append(role)
    return roles


async def create_request(
        request: Request, create: CreateUser,
        admin: User = resolver("users:write")
):
    await admit_username(create.username)
    async with db.ensured_async_executor(model=User) as e:
        user = await create_user(create, e)

        for r in create.roles:
            roles = await e.exec(select(Role).options(
                selectinload(Role.permissions)
            ).where(Role.name == r.name))
            role = roles.first()

            if not role:
                ctx = FluidContext.current()
                role = await e.insert(Role(r.name))
                role.is_admin = r.is_admin
                role.requires_2fa = r.requires_2fa or ctx.fluid.config.get(
                    "AUTH_ADMIN_ROLE_REQUIRES_2FA", True
                ) if r.is_admin else r.requires_2fa

                for p in r.permissions:
                    permissions = await e.exec(select(Permission).where(Permission.name == p))
                    permission = permissions.first()
                    if not permission:
                        permission = await e.insert(Permission(p))
                    role.permissions.append(permission)

            user.roles.append(role)

        trigger_created(request, user)
        await e.flush()
        await LedgerService.admin(e, "user.create", LedgerService.actor(admin), user.id, **_roles(user.roles))

    await OutboxService.flush()
    return { "status": "ok" }


async def list_request(
        role: Optional[str] = None,
        permission: Optional[str] = None,
        search: Optional[str] = None,
        _ = resolver("users:read")
):
    async with db.ensured_async_executor(model=User) as e:
        stmt = select(User)
        if role:
            stmt = stmt.where(User.roles.any(Role.name == role))
        if permission:
            stmt = stmt.where(
                User.roles.any(Role.permissions.any(Permission.name == permission))
            )
        if search:
            stmt = stmt.where(User.username.ilike(f"%{search}%"))

        stmt = _with_relations(stmt.order_by(User.username))

        result = await e.exec(stmt)
        return [await _serialize(user) for user in result.all()]


async def get_request(user_id: int, _ = resolver("users:read")):
    async with db.ensured_async_executor(model=User) as e:
        user = await _get_user(user_id, e)
        return await _serialize(user)


async def update_request(
        request: Request, user_id: int, update: AdminUpdateUser,
        admin: User = resolver("users:write")
):
    changed = []
    async with db.ensured_async_executor(model=User) as e:
        user = await _get_user(user_id, e)

        if update.username is not None and update.username != user.username:
            result = await e.exec(select(User).where(
                User.username == update.username
            ).limit(1))
            if result.first():
                raise HTTPException(status_code=409, detail="USERNAME_TAKEN")
            user.username = update.username
            changed.append("username")

        if update.email is not None and update.email != user.email:
            result = await e.exec(select(User).where(
                User.email == update.email
            ).limit(1))
            if result.first():
                raise HTTPException(status_code=409, detail="EMAIL_TAKEN")
            changed.append("email")

            token = s.token_service.generate_token({
                "user_id": user.id,
                "email": update.email
            }, "confirm")

            if send_confirmation(
                    "CHANGE", user.username, update.email,
                    confirmation_link(token), babel.default_locale
            ):
                user.pending_email = update.email

            else:
                user.email = update.email
                user.pending_email = None
                user.email_verified = True

        if update.new_password is not None:
            user.psw_hash = await s.hash_service.ahash(update.new_password)
            changed.append("password")

        roles_changed = False
        if update.roles is not None:
            before = {role.id for role in user.roles}
            if admin and user.id == admin.id and await s.user_service.is_admin(user):
                resolved = await _resolve_roles(update.roles, e)
                if not any(role.is_admin for role in resolved):
                    raise HTTPException(status_code=400, detail="CANNOT_REVOKE_OWN_ADMIN")
                user.roles = resolved
            else:
                user.roles = await _resolve_roles(update.roles, e)
            roles_changed = {role.id for role in user.roles} != before
            if roles_changed: changed.append("roles")
        if changed:
            await LedgerService.admin(e, "user.update", LedgerService.actor(admin), user_id, changed=changed,
                                      **(_roles(user.roles) if roles_changed else {}))

    if changed: await OutboxService.flush()
    if roles_changed: role_update([user_id])
    return {"status": "ok"}


async def deletion_request(user_id: int, _ = resolver("users:read")):
    async with db.ensured_async_executor(model=User) as e:
        await _get_user(user_id, e)
    return await DeletionService.state(user_id, locale())


async def delete_request(user_id: int, admin: User = resolver("users:write")):
    if admin and user_id == admin.id:
        raise HTTPException(status_code=400, detail="CANNOT_DELETE_SELF")
    await DeletionService.require(user_id)

    if not await purge(user_id):
        raise HTTPException(status_code=500, detail="DELETION_INCOMPLETE")

    async with db.ensured_async_executor(model=User) as e:
        user = await _get_user(user_id, e)
        await e.delete(user)
        await LedgerService.admin(e, "user.delete", LedgerService.actor(admin), user_id)

    await OutboxService.flush()
    return {"status": "ok"}
