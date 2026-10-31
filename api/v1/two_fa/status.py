from webfluid.core.ext import db, security as s
from webfluid.extensions.security.models import User, TOTPSecret, BackupCode
from fastapi import Request
from sqlalchemy import select

from ....services import MobileService
from .common import webauthn_credentials


async def status(request: Request, user: User = s.user_service.require_user):
    async with db.ensured_async_executor(model=TOTPSecret) as e:
        result = await e.exec(select(TOTPSecret).where(
            TOTPSecret.user_id == user.id,
            TOTPSecret.confirmed == True
        ))
        totp = result.first()

        credentials = await webauthn_credentials(e, user)

        result = await e.exec(select(BackupCode).where(
            BackupCode.user_id == user.id,
            BackupCode.used == False
        ))
        backup_codes = len(list(result.all()))

        return {
            "totp": totp is not None,
            "webauthn": [
                { "id": c.credential_id, "name": c.name }
                for c in credentials
            ],
            "backup_codes": backup_codes,
            "mobile": await MobileService.device(user.id) is not None,
            "verified": bool(request.session.get("2fa_verified")),
        }
