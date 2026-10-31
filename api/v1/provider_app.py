from webfluid.core.ext import db, security as s
from webfluid.extensions.security.models import User
from fastapi import Request, HTTPException
from sqlalchemy import select
from urllib.parse import urlencode

from ...exceptions import ProviderAppError
from ...schemas.v1 import ProviderAppStart, ProviderAppExchange
from ...services import ProviderAppService, MobileService, ApprovalService
from ..utils import admit


async def start_request(
        request: Request, provider: str, body: ProviderAppStart,
        _ = s.oauth_service.client
):
    await admit("app-provider", provider)
    try: ticket, lifetime = await ProviderAppService.open_ticket(provider, body.redirect, body.challenge)
    except ProviderAppError as exc:
        raise HTTPException(status_code=400, detail=exc.code)

    from ... import additive
    url = request.url_for(additive.unique_name("oauth_login"), provider=provider)
    return {
        "ticket": ticket,
        "url": f"{url}?{urlencode({ 'device': 'mobile', 'app': ticket })}",
        "expires": lifetime
    }


async def exchange_request(request: Request, provider: str, body: ProviderAppExchange):
    await admit("app-provider", provider)
    try: state = await ProviderAppService.redeem(provider, body.code, body.verifier)
    except ProviderAppError as exc:
        raise HTTPException(status_code=400, detail=exc.code)

    async with db.async_executor(model=User) as e:
        result = await e.exec(select(User).where(User.id == state["user_id"]))
        user = result.first()
    if not user:
        raise HTTPException(status_code=400, detail="INVALID_CODE")

    phone = await MobileService.device(user.id) if state.get("existing") else None
    if phone: return await ApprovalService.begin(request, user, phone)

    request.session.clear()
    request.session["user_id"] = user.id
    return s.token_service.csrf_response(request)
