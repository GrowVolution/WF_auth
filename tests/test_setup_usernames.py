import asyncio

from test_keylog import PASSWORD, register


def _gate(data):
    return "USERNAME_RESERVED" if isinstance(data, dict) and data.get("username") == "kept-name" else None


async def test_a_refused_username_blocks_registration_and_renaming(client_factory):
    from webfluid.core.ext import events
    events.query("auth_username:admit", False)(_gate)

    response = await client_factory().post("/auth/api/v1/users/create", json={
        "username": "kept-name", "email": "kept@example.com", "password": PASSWORD})
    assert response.status_code == 403 and response.json()["detail"] == "USERNAME_RESERVED"

    session, _ = await register(client_factory, "renamer")
    response = await session.client.patch("/auth/api/v1/users/me", json={"username": "kept-name"},
                                          headers=session.headers())
    assert response.status_code == 403 and response.json()["detail"] == "USERNAME_RESERVED"
    response = await session.client.patch("/auth/api/v1/users/me", json={"username": "renamed"},
                                          headers=session.headers())
    assert response.status_code == 200, response.text


async def test_registrations_carry_their_source(client_factory):
    from webfluid.core.ext import events
    seen = []
    events.event("auth_user:registered")(lambda data: seen.append(data))

    _, uid = await register(client_factory, "sourced")
    for _ in range(50):
        if seen: break
        await asyncio.sleep(0.02)
    assert {"user_id": uid, "username": "sourced", "source": "registration"} in seen


async def test_locked_setup_defaults_are_enforced(client_factory, monkeypatch):
    from webfluid.core.ext import events
    events.query("auth_setup:defaults", False)(lambda data: {
        "admin_user": {"username": {"value": "boss", "locked": True}, "email": {"value": None, "locked": False}},
        "admin_role": {"name": {"value": "ops", "locked": True}}})
    events.query("auth_setup:defaults", False)(lambda data: {
        "admin_user": {"username": {"value": "intruder", "locked": True}}})
    monkeypatch.setattr("additives.auth.api.v1.create.DEBUG", True)
    await register(client_factory, "existing")

    body = {"admin_user": {"username": "intruder", "email": "a@example.com", "password": PASSWORD},
            "admin_role": {"name": "ops"}}
    response = await client_factory().post("/auth/api/v1/dev/setup", json=body)
    assert response.status_code == 422 and response.json()["detail"] == "SETUP_FIELD_LOCKED"

    body["admin_user"]["username"] = "boss"
    response = await client_factory().post("/auth/api/v1/dev/setup", json=body)
    assert response.status_code == 403 and response.json()["detail"] == "SETUP_ALREADY_PERFORMED"

    response = await client_factory().get("/auth/api/v1/dev/setup")
    assert response.json() == {"available": False, "defaults": {}}
