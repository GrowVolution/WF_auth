from urllib.parse import urlsplit, parse_qs
import base64, hashlib, secrets

from test_keylog import Session, register

REDIRECT = "dev.example.app:/sso"


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


async def start(session: Session, challenge: str, redirect: str = REDIRECT):
    return await session.post("/auth/api/v1/sso/app", { "redirect": redirect, "challenge": challenge })


async def code_for(ticket: str, uid: int, existing: bool = True) -> str:
    from additives.auth.services import ProviderAppService
    target = await ProviderAppService.issue("sso", ticket, uid, existing)
    assert target.startswith(REDIRECT + "?")
    query = parse_qs(urlsplit(target).query)
    assert query["ticket"] == [ticket]
    return query["code"][0]


async def test_start_rejects_unlisted_redirects_and_bad_challenges(client_factory):
    app = Session(client_factory())
    _, challenge = pkce()
    response = await start(app, challenge, "evil.example:/sso")
    assert response.status_code == 400 and response.json()["detail"] == "INVALID_REDIRECT"
    response = await start(app, "short")
    assert response.status_code == 400 and response.json()["detail"] == "INVALID_CODE_CHALLENGE"
    response = await app.post("/auth/api/v1/unknown/app", { "redirect": REDIRECT, "challenge": challenge })
    assert response.status_code == 400 and response.json()["detail"] == "UNKNOWN_PROVIDER"


async def test_browser_leg_requires_a_live_ticket(client_factory):
    app = Session(client_factory())
    _, challenge = pkce()
    data = (await start(app, challenge)).json()
    assert data["url"].startswith("https://host.example/auth/api/v1/sso/login?")
    assert parse_qs(urlsplit(data["url"]).query) == { "device": ["mobile"], "app": [data["ticket"]] }

    browser = client_factory()
    response = await browser.get("/auth/api/v1/sso/login", params={ "device": "mobile", "app": "x" * 32 })
    assert response.status_code == 400 and response.json()["detail"] == "PROVIDER_APP_EXPIRED"
    response = await browser.get("/auth/api/v1/sso/login", params={ "device": "mobile", "app": data["ticket"] })
    assert response.status_code in (302, 303, 307)
    assert response.headers["location"].startswith("https://idp.example/authorize")


async def test_exchange_signs_the_app_in_with_the_matching_verifier(client_factory):
    _, uid = await register(client_factory, "ssoapp")
    app = Session(client_factory())
    verifier, challenge = pkce()
    ticket = (await start(app, challenge)).json()["ticket"]
    code = await code_for(ticket, uid, existing=False)

    from additives.auth.services import ProviderAppService
    assert await ProviderAppService.ticket("sso", ticket) is None

    response = await app.post("/auth/api/v1/sso/app/exchange", { "code": code, "verifier": verifier })
    assert response.status_code == 200, response.text
    me = await app.get("/auth/api/v1/users/me")
    assert me.status_code == 200 and me.json()["id"] == uid

    replay = await Session(client_factory()).post("/auth/api/v1/sso/app/exchange", { "code": code,
                                                                                    "verifier": verifier })
    assert replay.status_code == 400 and replay.json()["detail"] == "INVALID_CODE"


async def test_wrong_verifier_burns_the_code(client_factory):
    _, uid = await register(client_factory, "ssoburn")
    app = Session(client_factory())
    verifier, challenge = pkce()
    ticket = (await start(app, challenge)).json()["ticket"]
    code = await code_for(ticket, uid)

    other, _ = pkce()
    response = await app.post("/auth/api/v1/sso/app/exchange", { "code": code, "verifier": other })
    assert response.status_code == 400 and response.json()["detail"] == "INVALID_CODE"
    response = await app.post("/auth/api/v1/sso/app/exchange", { "code": code, "verifier": verifier })
    assert response.status_code == 400 and response.json()["detail"] == "INVALID_CODE"
    assert (await app.get("/auth/api/v1/users/me")).status_code == 401
