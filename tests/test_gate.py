from test_keylog import PASSWORD, Session

REFUSING = { "active": False, "methods": [] }
CREDENTIALS = { "mode": None, "asked": [], "username": None }


def _install():
    from webfluid.core.ext import events

    async def gate(data):
        REFUSING["methods"].append(data["method"])
        return "WEBLOGIN_DISABLED" if REFUSING["active"] else None

    if not REFUSING.get("installed"):
        events.query("auth_login:admit", False)(gate)
        REFUSING["installed"] = True


def _install_credentials():
    from webfluid.core.ext import events

    async def gate(data):
        CREDENTIALS["asked"].append(data)
        if data["credential"] == "username": return CREDENTIALS["username"]
        if CREDENTIALS["mode"] == "raise": raise RuntimeError("gate down")
        return CREDENTIALS["mode"]

    if not CREDENTIALS.get("installed"):
        events.query("auth_credentials:admit", False)(gate)
        CREDENTIALS["installed"] = True


async def test_the_login_gate_refuses_sign_ins_its_handlers_veto(client_factory):
    _install()
    session = Session(client_factory())
    REFUSING["active"] = True
    try:
        response = await session.post("/auth/api/v1/users/create",
                                      { "username": "gated", "email": "gated@example.com", "password": PASSWORD })
        assert response.status_code == 403 and response.json()["detail"] == "WEBLOGIN_DISABLED"
        response = await session.post("/auth/api/v1/users/login", { "username": "gated", "password": PASSWORD })
        assert response.status_code == 403 and response.json()["detail"] == "WEBLOGIN_DISABLED"
        response = await session.post("/auth/api/v1/mobile/login", { "user_id": 1, "challenge": "x" * 43,
                                                                     "signature": "x" })
        assert response.status_code == 403
    finally:
        REFUSING["active"] = False

    response = await session.post("/auth/api/v1/users/create",
                                  { "username": "gated", "email": "gated@example.com", "password": PASSWORD })
    assert response.status_code == 200, response.text
    assert REFUSING["methods"][:3] == ["register", "password", "device"]


async def test_unknown_accounts_and_wrong_passwords_answer_alike(client_factory):
    session = Session(client_factory())
    unknown = await session.post("/auth/api/v1/users/login", { "username": "nobody-here", "password": PASSWORD })
    assert unknown.status_code == 401 and unknown.json()["detail"] == "INVALID_CREDENTIALS"


async def test_the_credential_gate_guards_password_changes(client_factory):
    from test_keylog import register
    _install_credentials()
    session, uid = await register(client_factory, "credentials")

    async def patch(body):
        return await session.client.patch("/auth/api/v1/users/me", json=body, headers=session.headers())

    try:
        CREDENTIALS["mode"] = "LINKED_BROWSER"
        changed = { "username": "credentials", "current_password": PASSWORD, "new_password": PASSWORD + "2" }
        response = await patch(changed)
        assert response.status_code == 403 and response.json()["detail"] == "LINKED_BROWSER"
        assert CREDENTIALS["asked"][-1] == { "credential": "password", "user_id": uid }

        response = await patch({ **changed, "current_password": "wrong" })
        assert response.status_code == 403 and response.json()["detail"] == "LINKED_BROWSER"

        asked = len(CREDENTIALS["asked"])
        response = await patch({ "username": "credentials" })
        assert response.status_code == 200, response.text
        assert len(CREDENTIALS["asked"]) == asked

        CREDENTIALS["username"] = "USERNAME_LOCKED"
        response = await patch({ "username": "credentials-renamed" })
        assert response.status_code == 403 and response.json()["detail"] == "USERNAME_LOCKED"
        assert CREDENTIALS["asked"][-1] == { "credential": "username", "user_id": uid }

        CREDENTIALS["username"] = None
        response = await patch({ "username": "credentials-renamed" })
        assert response.status_code == 200, response.text

        CREDENTIALS["mode"] = 42
        response = await patch({ **changed, "username": "credentials-renamed" })
        assert response.status_code == 403 and response.json()["detail"] == "CREDENTIAL_NOT_ADMITTED"

        CREDENTIALS["mode"] = "raise"
        response = await patch({ **changed, "username": "credentials-renamed" })
        assert response.status_code == 503 and response.json()["detail"] == "CREDENTIAL_GATE_FAILED"
    finally:
        CREDENTIALS["mode"] = None
        CREDENTIALS["username"] = None

    response = await patch({ **changed, "username": "credentials-renamed" })
    assert response.status_code == 200, response.text
    fresh = Session(client_factory())
    response = await fresh.post("/auth/api/v1/users/login",
                                { "username": "credentials-renamed", "password": PASSWORD + "2" })
    assert response.status_code == 200, response.text


async def test_the_credential_gate_guards_second_factor_changes(client_factory):
    from test_keylog import register
    _install_credentials()
    session, uid = await register(client_factory, "secondfactor")
    client, headers = session.client, session.headers()

    routes = [
        ("POST", "/auth/api/v1/users/2fa/totp", None, "totp"),
        ("DELETE", "/auth/api/v1/users/2fa/totp", None, "totp"),
        ("POST", "/auth/api/v1/users/2fa/webauthn/register", None, "webauthn"),
        ("POST", "/auth/api/v1/users/2fa/webauthn/register/verify", { "credential": {} }, "webauthn"),
        ("DELETE", "/auth/api/v1/users/2fa/webauthn", { "credential_id": "x" }, "webauthn"),
        ("POST", "/auth/api/v1/users/2fa/backup", None, "backup_codes"),
        ("DELETE", "/auth/api/v1/users/2fa/backup", None, "backup_codes")
    ]
    try:
        CREDENTIALS["mode"] = "LINKED_BROWSER"
        for method, path, body, credential in routes:
            response = await client.request(method, path, json=body, headers=headers)
            assert response.status_code == 403 and response.json()["detail"] == "LINKED_BROWSER", (path, response.text)
            assert CREDENTIALS["asked"][-1] == { "credential": credential, "user_id": uid }

        CREDENTIALS["mode"] = None
        assert (await client.post("/auth/api/v1/users/2fa/totp", headers=headers)).status_code == 200
        CREDENTIALS["mode"] = "LINKED_BROWSER"
        response = await client.post("/auth/api/v1/users/2fa/totp/verify", json={ "code": "000000" }, headers=headers)
        assert response.status_code == 403 and response.json()["detail"] == "LINKED_BROWSER"
    finally:
        CREDENTIALS["mode"] = None

    asked = len(CREDENTIALS["asked"])
    assert (await client.get("/auth/api/v1/users/2fa")).status_code == 200
    assert len(CREDENTIALS["asked"]) == asked
