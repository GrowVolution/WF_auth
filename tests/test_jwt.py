from test_keylog import Session, register


async def create(session: Session, name: str, payload=None, expires=None):
    body = { "name": name, "payload": { "permissions": ["profile:read"] } if payload is None else payload }
    if expires is not None: body["expires"] = expires
    return await session.post("/auth/api/v1/users/jwt", body)


async def test_create_validates_name_payload_and_lifetime(client_factory):
    session, _ = await register(client_factory, "jwtcreate")
    assert (await create(session, "  ")).json()["detail"] == "INVALID_TOKEN_NAME"
    assert (await create(session, "x" * 65)).json()["detail"] == "INVALID_TOKEN_NAME"
    assert (await create(session, "claims", { "permissions": [],
                                             "aud": "other" })).json()["detail"] == "INVALID_TOKEN_PAYLOAD"
    assert (await create(session, "grants",
                         { "permissions": "profile:read" })).json()["detail"] == "INVALID_TOKEN_PAYLOAD"
    assert (await create(session, "long", expires=91)).json()["detail"] == "INVALID_EXPIRY"
    assert (await create(session, "zero", expires=0)).json()["detail"] == "INVALID_EXPIRY"

    response = await create(session, " ci ", expires=90)
    assert response.status_code == 200, response.text
    from webfluid.core.ext import jwt
    payload = await jwt.adecode(response.json()["token"])
    assert payload["permissions"] == ["profile:read"]
    assert payload.get("aud") != "other"
    tokens = (await session.get("/auth/api/v1/users/jwts")).json()
    assert [token["name"] for token in tokens] == ["ci"]


async def test_rename_and_revoke_only_touch_own_live_tokens(client_factory):
    owner, _ = await register(client_factory, "jwtowner")
    other, _ = await register(client_factory, "jwtother")
    assert (await create(owner, "first")).status_code == 200
    assert (await create(owner, "second")).status_code == 200
    first, second = sorted((await owner.get("/auth/api/v1/users/jwts")).json(), key=lambda token: token["name"])

    response = await other.client.request("PATCH", "/auth/api/v1/users/jwt", json={ "name": "stolen",
                                                                                   "iat": first["iat"] },
                                          headers=other.headers())
    assert response.status_code == 400 and response.json()["detail"] == "UNKNOWN_TOKEN"
    response = await owner.client.request("PATCH", "/auth/api/v1/users/jwt", json={ "name": "second",
                                                                                   "iat": first["iat"] },
                                          headers=owner.headers())
    assert response.status_code == 400 and response.json()["detail"] == "TOKEN_EXISTS"

    response = await owner.client.request("DELETE", "/auth/api/v1/users/jwt", json={ "iat": second["iat"] },
                                          headers=owner.headers())
    assert response.status_code == 200
    response = await owner.client.request("PATCH", "/auth/api/v1/users/jwt", json={ "name": "second",
                                                                                   "iat": first["iat"] },
                                          headers=owner.headers())
    assert response.status_code == 200, response.text
    response = await owner.client.request("DELETE", "/auth/api/v1/users/jwt", json={ "iat": "not-a-date" },
                                          headers=owner.headers())
    assert response.status_code == 400 and response.json()["detail"] == "UNKNOWN_TOKEN"
