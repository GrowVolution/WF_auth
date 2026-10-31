from webfluid.core.context import FluidContext
from webfluid.core.ext import db, security as s
from webfluid.extensions.security.models import User, BackupCode
from fastapi import Request, HTTPException
from sqlalchemy import select
import secrets

from ....schemas.v1 import BackupCodeVerify
from ....services import CredentialService
from ...utils import require_verified_session, admit_credential
from .common import has_confirmed_totp, webauthn_credentials, mark_verified, throttled


async def request_backup(request: Request, user: User = s.user_service.require_user):
    require_verified_session(request, user)
    await admit_credential("backup_codes", user.id)
    cfg = FluidContext.current().fluid.config
    count = cfg.get("AUTH_2FA_BACKUP_CODE_COUNT", 10)
    digits = cfg.get("AUTH_2FA_BACKUP_CODE_DIGITS", 8)

    async with db.ensured_async_executor(model=BackupCode) as e:
        if not (await has_confirmed_totp(e, user) or await webauthn_credentials(e, user)):
            raise HTTPException(status_code=400, detail="TWO_FA_NOT_SETUP")

        existing = await e.exec(select(BackupCode).where(
            BackupCode.user_id == user.id
        ))
        for code in existing.all():
            await e.delete(code)

        codes = []
        for _ in range(count):
            code = "".join(secrets.choice("0123456789") for _ in range(digits))
            codes.append(code)
            await e.insert(BackupCode(user.id, await s.hash_service.ahash(code)))

    return { "codes": codes }


async def verify_backup(request: Request, verify: BackupCodeVerify,
                        user: User = s.user_service.require_user):
    await throttled("backup", user.id)
    async with db.ensured_async_executor(model=BackupCode) as e:
        result = await e.exec(select(BackupCode).where(
            BackupCode.user_id == user.id,
            BackupCode.used == False
        ))

        matching = None
        for code in result.all():
            if await s.hash_service.averify(code.code_hash, verify.code):
                matching = code
                break

        if not matching:
            await CredentialService.failed("backup", user.id)
            raise HTTPException(status_code=401, detail="INVALID_BACKUP_CODE")

        matching.used = True
    await CredentialService.cleared("backup", user.id)

    mark_verified(request)
    return { "status": "ok" }


async def delete_backup(request: Request, user: User = s.user_service.require_user):
    require_verified_session(request, user)
    await admit_credential("backup_codes", user.id)
    async with db.ensured_async_executor(model=BackupCode) as e:
        result = await e.exec(select(BackupCode).where(
            BackupCode.user_id == user.id
        ))
        for code in result.all():
            await e.delete(code)

    return { "status": "ok" }
