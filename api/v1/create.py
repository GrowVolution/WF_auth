from webfluid.core.constants import DEBUG
from webfluid.core.context import FluidContext
from webfluid.core.ext import db, events, security as s
from webfluid.extensions.security.models import User, Role, Permission
from webfluid.utils.logging import factory as log_factory
from fastapi import Request, HTTPException
from fastapi.responses import JSONResponse
from sqlalchemy import select, or_
from typing import Optional

from ...schemas.v1 import CreateUser, InitialSetup
from ..utils import admit, admit_username

SETUP_FIELDS = { "admin_user": ("username", "email"), "admin_role": ("name",) }


async def _make_response_and_trigger(
        request: Request, user: User, source: str = "registration"
) -> JSONResponse:
    trigger_created(request, user, source)
    request.session.clear()
    request.session["user_id"] = user.id
    return s.token_service.csrf_response(request)


async def create_user(create: CreateUser, e) -> User:
    users = await e.exec(
        select(User).where(
            or_(
                User.username == create.username,
                User.email == create.email
            )
        )
    )
    if users.first():
        raise HTTPException(
            status_code=409,
            detail="CREDENTIALS_TAKEN"
        )

    return await e.insert(User(
        username=create.username,
        email=create.email,
        psw_hash=await s.hash_service.ahash(create.password)
    ), True)


def trigger_created(request: Request, user: User, source: str = "registration"):
    from ... import additive
    from .verification import confirmation_link, locale
    token = s.token_service.generate_token({ "user_id": user.id }, "confirm")
    try:
        events.trigger(additive.unique_name("user:created"), {
            "type": "REGISTRATION",
            "username": user.username,
            "email": user.email,
            "link": confirmation_link(token),
            "locale": locale()
        })
    except ValueError:
        log_factory.warning(f"[{additive.name}] No confirmation handler.")
        user.email_verified = True
    events.trigger(additive.unique_name("user:registered"),
                   {"user_id": user.id, "username": user.username, "source": source})


def _setup_value(value):
    return value.strip() if isinstance(value, str) and value.strip() else None


async def setup_defaults() -> dict:
    from ... import additive
    name = additive.unique_name("setup:defaults")
    if not events.has_query(name): return {}
    answers = await events.request(name, None, return_exceptions=True)
    merged = {}
    for answer in answers if isinstance(answers, list) else [answers]:
        if isinstance(answer, BaseException):
            log_factory.exception(answer, f"[{additive.name}] A setup:defaults handler failed.")
            continue
        if not isinstance(answer, dict): continue
        for group, fields in SETUP_FIELDS.items():
            for field in fields:
                spec = (answer.get(group) or {}).get(field)
                if not isinstance(spec, dict): continue
                known = merged.get(group, {}).get(field)
                if known is not None and known["locked"]: continue
                merged.setdefault(group, {})[field] = {"value": _setup_value(spec.get("value")),
                                                       "locked": spec.get("locked") is True}
    return merged


def _locked_mismatch(setup: InitialSetup, defaults: dict) -> bool:
    values = {"admin_user": {"username": setup.admin_user.username, "email": setup.admin_user.email},
              "admin_role": {"name": setup.admin_role.name}}
    for group, fields in defaults.items():
        for field, spec in fields.items():
            if spec["locked"] and spec["value"] is not None and values[group][field] != spec["value"]: return True
    return False


async def setup_available(user: Optional[User] = s.user_service.current_user):
    if not DEBUG or user: return { "available": False }

    async with db.async_executor(model=User) as e:
        users = await e.exec(select(User).limit(1))
        roles = await e.exec(select(Role).limit(1))
        available = not (users.first() or roles.first())
    return { "available": available, "defaults": await setup_defaults() if available else {} }


async def setup_request(
        request: Request, setup: InitialSetup,
        current_user: Optional[User] = s.user_service.current_user
):
    if not DEBUG:
        raise HTTPException(
            status_code=403,
            detail="PRODUCTION_MODE"
        )

    if current_user:
        raise HTTPException(
            status_code=403,
            detail="SETUP_ALREADY_PERFORMED"
        )
    await admit("setup")
    if _locked_mismatch(setup, await setup_defaults()):
        raise HTTPException(
            status_code=422,
            detail="SETUP_FIELD_LOCKED"
        )

    async with db.async_executor(model=User) as e:
        users = await e.exec(select(User).limit(1))
        if users.first():
            raise HTTPException(
                status_code=403,
                detail="SETUP_ALREADY_PERFORMED"
            )

        roles = await e.exec(select(Role).limit(1))
        if roles.first():
            raise HTTPException(
                status_code=403,
                detail="SETUP_ALREADY_PERFORMED"
            )

        ctx = FluidContext.current()
        admin_role = setup.admin_role.name
        role = await e.insert(Role(
            admin_role,
            ctx.fluid.config.get(
                "AUTH_ADMIN_ROLE_REQUIRES_2FA", True
            )
        ))
        role.is_admin = True

        for permission_name in setup.admin_role.permissions:
            permissions = await e.exec(
                select(Permission).where(
                    Permission.name == permission_name
                )
            )
            permission = permissions.first()
            if not permission:
                permission = await e.insert(Permission(permission_name))
            elif permission in role.permissions: continue
            role.permissions.append(permission)

        userdata = setup.admin_user
        user = await e.insert(User(
            userdata.username,
            userdata.email,
            await s.hash_service.ahash(userdata.password)
        ), True)
        user.roles.append(role)

        response = await _make_response_and_trigger(request, user, "setup")
        return response


async def default_request(request: Request, create: CreateUser):
    if create.roles:
        raise HTTPException(
            status_code=400,
            detail="ROLES_NOT_ALLOWED"
        )
    await admit("register")
    await admit_username(create.username)

    async with db.async_executor(model=User) as e:
        user = await create_user(create, e)
        response = await _make_response_and_trigger(request, user)

    return response
