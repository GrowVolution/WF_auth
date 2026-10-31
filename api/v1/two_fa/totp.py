from webfluid.core.ext import db, security as s
from webfluid.extensions.security.models import User, TOTPSecret
from fastapi import Request, HTTPException
from sqlalchemy import select
import io, pyotp, secrets, segno, time

from ....schemas.v1 import TOTPVerify
from ....services import CredentialService
from ...utils import require_verified_session, admit_credential
from .common import settings, mark_verified, throttled


def _timecode(totp: pyotp.TOTP, code: str):
    for offset in (-1, 0, 1):
        moment = time.time() + offset * totp.interval
        if secrets.compare_digest(totp.at(moment), str(code)): return int(moment // totp.interval)
    return None


async def request_totp(request: Request, user: User = s.user_service.require_user):
    require_verified_session(request, user)
    await admit_credential("totp", user.id)
    issuer, *_ = settings()

    async with db.ensured_async_executor(model=TOTPSecret) as e:
        result = await e.exec(select(TOTPSecret).where(
            TOTPSecret.user_id == user.id
        ))
        existing = result.first()
        if existing and existing.confirmed:
            raise HTTPException(status_code=400, detail="TWO_FA_ALREADY_SETUP")

        secret = pyotp.random_base32()
        if existing:
            existing.secret = secret
        else:
            await e.insert(TOTPSecret(user.id, secret))

    uri = pyotp.TOTP(secret).provisioning_uri(
        name=user.email or user.username,
        issuer_name=issuer
    )

    buf = io.BytesIO()
    segno.make(uri, error="m").save(
        buf, kind="svg", scale=3, border=2,
        dark="#e2e8f0", light=None, svgclass=None
    )

    return { "secret": secret, "uri": uri, "qr": buf.getvalue() }


async def verify_totp(request: Request, verify: TOTPVerify,
                      user: User = s.user_service.require_user):
    async with db.ensured_async_executor(model=TOTPSecret) as e:
        result = await e.exec(select(TOTPSecret).where(
            TOTPSecret.user_id == user.id
        ))
        totp = result.first()
        if not totp:
            raise HTTPException(status_code=400, detail="TWO_FA_NOT_SETUP")

        if not totp.confirmed:
            require_verified_session(request, user)
            await admit_credential("totp", user.id)

        await throttled("totp", user.id)
        step = _timecode(pyotp.TOTP(totp.secret), verify.code)
        if step is None or not await CredentialService.fresh_step(user.id, step):
            await CredentialService.failed("totp", user.id)
            raise HTTPException(status_code=401, detail="INVALID_OTP")

        await CredentialService.cleared("totp", user.id)
        totp.confirmed = True

    mark_verified(request)
    return { "status": "ok" }


async def delete_totp(request: Request, user: User = s.user_service.require_user):
    require_verified_session(request, user)
    await admit_credential("totp", user.id)
    async with db.ensured_async_executor(model=TOTPSecret) as e:
        result = await e.exec(select(TOTPSecret).where(
            TOTPSecret.user_id == user.id
        ))
        totp = result.first()
        if not totp:
            raise HTTPException(status_code=400, detail="TWO_FA_NOT_SETUP")

        await e.delete(totp)

    return { "status": "ok" }
