from webfluid.core.context import FluidContext
from webfluid.extensions.security.models import User, TOTPSecret, WebAuthnCredential
from fastapi import Request, HTTPException
from sqlalchemy import select

from ....services import CredentialService

REG_CHALLENGE = "webauthn_reg_challenge"
AUTH_CHALLENGE = "webauthn_auth_challenge"


def settings():
    cfg = FluidContext.current().fluid.config
    return (
        cfg.get("AUTH_2FA_ISSUER", "WebFluid"),
        cfg.get("AUTH_2FA_WEBAUTHN_RP_ID", "localhost"),
        cfg.get("AUTH_2FA_WEBAUTHN_RP_NAME", "WebFluid"),
        cfg.get("AUTH_2FA_WEBAUTHN_ORIGIN", "http://localhost:8000"),
    )


def mark_verified(request: Request):
    request.session["2fa_verified"] = True


async def throttled(scope: str, user_id: int):
    if await CredentialService.exhausted(scope, user_id):
        raise HTTPException(status_code=429, detail="TOO_MANY_ATTEMPTS")


async def webauthn_credentials(e, user: User) -> list[WebAuthnCredential]:
    result = await e.exec(select(WebAuthnCredential).where(
        WebAuthnCredential.user_id == user.id
    ))
    return list(result.all())


async def has_confirmed_totp(e, user: User) -> bool:
    result = await e.exec(select(TOTPSecret).where(
        TOTPSecret.user_id == user.id,
        TOTPSecret.confirmed == True
    ))
    return result.first() is not None
