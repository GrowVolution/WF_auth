from webfluid.core.ext import db, security as s
from webfluid.extensions.security.models import User, WebAuthnCredential
from webfluid.utils.logging import factory as log_factory
from fastapi import Request, HTTPException
from sqlalchemy import select
from webauthn import (
    generate_registration_options, verify_registration_response, generate_authentication_options,
    verify_authentication_response, options_to_json
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, UserVerificationRequirement, PublicKeyCredentialDescriptor
)
import json

from ....schemas.v1 import WebAuthnRegister, WebAuthnVerify, WebAuthnDelete
from ...utils import require_verified_session, admit_credential
from .common import AUTH_CHALLENGE, REG_CHALLENGE, settings, webauthn_credentials, mark_verified


async def register_webauthn(request: Request, user: User = s.user_service.require_user):
    require_verified_session(request, user)
    await admit_credential("webauthn", user.id)
    _, rp_id, rp_name, _ = settings()

    async with db.ensured_async_executor(model=WebAuthnCredential) as e:
        credentials = await webauthn_credentials(e, user)

    options = generate_registration_options(
        rp_id=rp_id,
        rp_name=rp_name,
        user_id=str(user.id).encode(),
        user_name=user.username,
        user_display_name=user.username,
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id))
            for c in credentials
        ],
        authenticator_selection=AuthenticatorSelectionCriteria(
            user_verification=UserVerificationRequirement.PREFERRED
        ),
    )

    request.session[REG_CHALLENGE] = bytes_to_base64url(options.challenge)
    return json.loads(options_to_json(options))


async def verify_webauthn_register(request: Request, register: WebAuthnRegister,
                                   user: User = s.user_service.require_user):
    require_verified_session(request, user)
    await admit_credential("webauthn", user.id)
    _, rp_id, _, origin = settings()
    challenge = request.session.pop(REG_CHALLENGE, None)
    if not challenge:
        raise HTTPException(status_code=400, detail="NO_CHALLENGE")

    try:
        verification = verify_registration_response(
            credential=json.dumps(register.credential),
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=rp_id,
            expected_origin=origin,
        )
    except Exception as exc:
        log_factory.debug(f"[auth] WebAuthn registration rejected: {exc}")
        raise HTTPException(status_code=400, detail="WEBAUTHN_FAILED")

    async with db.ensured_async_executor(model=WebAuthnCredential) as e:
        await e.insert(WebAuthnCredential(
            user_id=user.id,
            credential_id=bytes_to_base64url(verification.credential_id),
            public_key=bytes_to_base64url(verification.credential_public_key),
            sign_count=verification.sign_count,
            name=register.name,
        ))

    mark_verified(request)
    return { "status": "ok" }


async def authenticate_webauthn(request: Request, user: User = s.user_service.require_user):
    _, rp_id, _, _ = settings()

    async with db.ensured_async_executor(model=WebAuthnCredential) as e:
        credentials = await webauthn_credentials(e, user)

    if not credentials:
        raise HTTPException(status_code=400, detail="TWO_FA_NOT_SETUP")

    options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id))
            for c in credentials
        ],
        user_verification=UserVerificationRequirement.PREFERRED,
    )

    request.session[AUTH_CHALLENGE] = bytes_to_base64url(options.challenge)
    return json.loads(options_to_json(options))


async def verify_webauthn(request: Request, verify: WebAuthnVerify,
                          user: User = s.user_service.require_user):
    _, rp_id, _, origin = settings()
    challenge = request.session.pop(AUTH_CHALLENGE, None)
    if not challenge:
        raise HTTPException(status_code=400, detail="NO_CHALLENGE")

    async with db.ensured_async_executor(model=WebAuthnCredential) as e:
        credentials = await webauthn_credentials(e, user)
        raw_id = verify.credential.get("id")
        matching = next((c for c in credentials if c.credential_id == raw_id), None)
        if not matching:
            raise HTTPException(status_code=400, detail="UNKNOWN_CREDENTIAL")

        try:
            verification = verify_authentication_response(
                credential=json.dumps(verify.credential),
                expected_challenge=base64url_to_bytes(challenge),
                expected_rp_id=rp_id,
                expected_origin=origin,
                credential_public_key=base64url_to_bytes(matching.public_key),
                credential_current_sign_count=matching.sign_count,
            )
        except Exception as exc:
            log_factory.debug(f"[auth] WebAuthn authentication rejected: {exc}")
            raise HTTPException(status_code=401, detail="WEBAUTHN_FAILED")

        matching.sign_count = verification.new_sign_count

    mark_verified(request)
    return { "status": "ok" }


async def delete_webauthn(request: Request, delete: WebAuthnDelete,
                          user: User = s.user_service.require_user):
    require_verified_session(request, user)
    await admit_credential("webauthn", user.id)
    async with db.ensured_async_executor(model=WebAuthnCredential) as e:
        result = await e.exec(select(WebAuthnCredential).where(
            WebAuthnCredential.user_id == user.id,
            WebAuthnCredential.credential_id == delete.credential_id
        ))
        credential = result.first()
        if not credential:
            raise HTTPException(status_code=400, detail="UNKNOWN_CREDENTIAL")

        await e.delete(credential)

    return { "status": "ok" }
