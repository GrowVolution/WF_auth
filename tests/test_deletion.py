from test_keylog import Session, register

REQUIREMENTS = { "entries": None, "asked": [] }


def _install():
    from webfluid.core.ext import events

    async def requirements(data):
        REQUIREMENTS["asked"].append(data)
        if REQUIREMENTS["entries"] == "raise": raise RuntimeError("requirements down")
        return REQUIREMENTS["entries"]

    if not REQUIREMENTS.get("installed"):
        events.query("auth_user:delete:requirements", False)(requirements)
        REQUIREMENTS["installed"] = True


async def test_unmet_requirements_veto_the_deletion(client_factory):
    _install()
    session, uid = await register(client_factory, "deletion-veto")
    client, headers = session.client, session.headers()
    try:
        REQUIREMENTS["entries"] = [
            { "id": "shop:export", "description": "Download your records", "requirement_met": False,
              "link": "/shop/export" },
            { "id": "shop:closed", "description": "Close your shop", "requirement_met": True,
              "link": "javascript:alert(1)" },
            { "description": "   " }, "broken"
        ]
        state = await client.get("/auth/api/v1/users/me/deletion", headers=headers)
        assert state.status_code == 200, state.text
        body = state.json()
        assert body["deletable"] is False
        assert body["requirements"] == [
            { "id": "shop:export", "description": "Download your records", "requirement_met": False,
              "link": "/shop/export" },
            { "id": "shop:closed", "description": "Close your shop", "requirement_met": True, "link": None }
        ]
        assert REQUIREMENTS["asked"][-1]["user_id"] == uid

        refused = await client.delete("/auth/api/v1/users/me", headers=headers)
        assert refused.status_code == 409 and refused.json()["detail"] == "DELETION_REQUIREMENTS_UNMET"
        assert (await client.get("/auth/api/v1/users/me", headers=headers)).status_code == 200

        REQUIREMENTS["entries"] = "raise"
        failed = await client.delete("/auth/api/v1/users/me", headers=headers)
        assert failed.status_code == 503 and failed.json()["detail"] == "DELETION_GATE_FAILED"

        REQUIREMENTS["entries"] = [{ "description": "Download your records", "requirement_met": True }]
        state = await client.get("/auth/api/v1/users/me/deletion", headers=headers)
        assert state.json()["deletable"] is True
        deleted = await client.delete("/auth/api/v1/users/me", headers=headers)
        assert deleted.status_code == 200, deleted.text
    finally:
        REQUIREMENTS["entries"] = None


async def test_accounts_without_requirements_stay_deletable(client_factory):
    _install()
    session, _ = await register(client_factory, "deletion-free")
    state = await session.client.get("/auth/api/v1/users/me/deletion", headers=session.headers())
    assert state.status_code == 200 and state.json() == { "deletable": True, "requirements": [] }
    fresh = Session(client_factory())
    assert (await fresh.client.get("/auth/api/v1/users/me/deletion")).status_code in (401, 403)
