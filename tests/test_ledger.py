from sqlalchemy import func, select
import hashlib, hmac, json, pytest

from test_keylog import handle, register
from test_role_update import _admin, _call, _role

pytestmark = pytest.mark.needs("peering")

ADMIN = "/auth/api/v1/admin"
LEGACY_KEY = hashlib.sha256(b"auth-ledger-v1\nauth-test-secret").digest()


def _body(entry: dict) -> dict:
    content = entry.get("content") or entry
    return content["body"] if isinstance(content.get("body"), dict) else json.loads(content["body"])


def _ref(entry: dict) -> str:
    return (entry.get("content") or entry)["ref"]


async def _entries(client, kind: str) -> list[dict]:
    response = await client.get("/peering/api/v1/ledger", params={ "kind": kind, "limit": 500 })
    assert response.status_code == 200, response.text
    return response.json()["entries"]


async def _rows(*conditions) -> list:
    from webfluid.core.ext import db
    from additives.auth.models.ledger import LedgerRecord
    async with db.async_executor(model=LedgerRecord) as e:
        return list((await e.exec(select(LedgerRecord).where(*conditions).order_by(LedgerRecord.id))).all())


async def test_administrative_actions_are_recorded_without_names_or_ids(client_factory):
    from additives.auth.services import LedgerService
    session = await _admin(client_factory, "ledgeradmin")
    member, uid = await register(client_factory, "ledgermember")
    before = len(await _entries(session.client, "auth:admin"))

    await _call(session, "POST", "/permissions", { "name": "ledger:read" })
    role = await _role(session, "ledger-staff", ["ledger:read"])
    await _call(session, "PATCH", f"/roles/{role}", { "is_admin": True })
    await _call(session, "POST", f"/roles/{role}/users", { "user_id": uid })
    await _call(session, "PATCH", f"/users/{uid}", { "username": "ledgermember2" })
    await _call(session, "DELETE", f"/roles/{role}/users/{uid}")

    entries = (await _entries(session.client, "auth:admin"))[before:]
    bodies = [_body(entry) for entry in entries]
    assert [body["action"] for body in bodies] == [
        "permission.create", "role.create", "role.update", "role.member.add", "user.update", "role.member.remove"]
    assert all(body["protocol"] == "wf-admin-v1" and len(body["actor"]) == 64 and len(body["kid"]) == 16
               and body["at"].endswith("Z") for body in bodies)
    assert bodies[2]["changed"] == ["is_admin", "requires_2fa"] and bodies[2]["is_admin"] is True
    assert bodies[4]["changed"] == ["username"]
    named = hashlib.sha256(b"wf-ledger-name-v1\nrole\nledger-staff").hexdigest()
    assert bodies[1]["role"] == named and bodies[3]["role"] == named
    subjects = { bodies[index]["subject"] for index in (3, 4, 5) }
    assert len(subjects) == 3

    opened = await LedgerService.opening(_ref(entries[3]), "subject", bodies[3]["kid"])
    assert bodies[3]["subject"] == hashlib.sha256(
        f"wf-ledger-subject-v1\n{handle(uid)}\n{opened}".encode()).hexdigest()
    assert await LedgerService.commitment(_ref(entries[4]), "subject", uid, bodies[4]["kid"]) == bodies[4]["subject"]

    text = json.dumps(entries)
    for secret in ("ledgermember", "ledger-staff", "ledger:read", handle(uid), "@example.com"):
        assert secret not in text, secret
    assert all(uid not in body.values() and str(uid) not in body.values() for body in bodies)


async def test_personal_tokens_are_recorded_on_issue_and_revoke(client_factory):
    session, _ = await register(client_factory, "ledgertokens")
    before = len(await _entries(session.client, "auth:token"))
    created = await session.post("/auth/api/v1/users/jwt", { "name": "ci", "payload": { "permissions": [
        "profile:read", "profile:read", "uploads:read"] }, "expires": 3 })
    assert created.status_code == 200, created.text
    token = (await session.get("/auth/api/v1/users/jwts")).json()[0]
    revoked = await session.client.request("DELETE", "/auth/api/v1/users/jwt", json={ "iat": token["iat"] },
                                           headers=session.headers())
    assert revoked.status_code == 200, revoked.text

    bodies = [_body(entry) for entry in (await _entries(session.client, "auth:token"))[before:]]
    assert [body["action"] for body in bodies] == ["issue", "revoke"]
    assert bodies[0]["grants"] == 2 and len(bodies[0]["scope"]) == 64 and "grants" not in bodies[1]
    assert bodies[0]["subject"] != bodies[1]["subject"] and bodies[0]["expires"] == bodies[1]["expires"]
    assert all(len(body["kid"]) == 16 and "actor" not in body for body in bodies)


async def test_a_failing_ledger_loses_nothing_and_records_once(client_factory, monkeypatch):
    from webfluid.core.ext import events
    from additives.auth.models.ledger import LedgerRecord
    from additives.auth.services import OutboxService
    session = await _admin(client_factory, "ledgerretry")
    before = len(await _entries(session.client, "auth:admin"))
    original = events.request

    async def failing(name, data=None, *args, **kwargs):
        if name == "peering_record": raise RuntimeError("peering is down")
        return await original(name, data, *args, **kwargs)

    monkeypatch.setattr(events, "request", failing)
    await _call(session, "POST", "/permissions", { "name": "retry:read" })
    await _call(session, "POST", "/permissions", { "name": "retry:write" })
    assert await OutboxService.flush() == 0
    monkeypatch.setattr(events, "request", original)
    assert len(await _entries(session.client, "auth:admin")) == before
    pending = await _rows(LedgerRecord.ledger_seq.is_(None))
    assert [row.action for row in pending] == ["permission.create", "permission.create"]
    assert pending[0].attempts == 3 and pending[0].last_error == "RuntimeError" and pending[1].attempts == 0

    assert await OutboxService.flush() == 2
    entries = (await _entries(session.client, "auth:admin"))[before:]
    assert [_ref(entry) for entry in entries] == [row.ref for row in pending]
    stored = await _rows(LedgerRecord.id == pending[0].id)
    assert stored[0].ledger_seq == entries[0]["seq"] and stored[0].last_error is None

    from webfluid.core.ext import db
    async with db.async_executor(model=LedgerRecord) as e:
        row = (await e.exec(select(LedgerRecord).where(LedgerRecord.id == pending[0].id))).first()
        row.ledger_seq = None
    assert await OutboxService.flush() == 1
    assert (await _rows(LedgerRecord.id == pending[0].id))[0].ledger_seq == entries[0]["seq"]
    assert len(await _entries(session.client, "auth:admin")) == before + 2


async def test_openings_survive_a_key_rotation_and_legacy_records_still_verify(client_factory):
    from webfluid.core.ext import events
    from additives.auth.services import LedgerService
    session = await _admin(client_factory, "ledgerrotate")
    _, uid = await register(client_factory, "ledgerrotated")
    await _call(session, "PATCH", f"/users/{uid}", { "username": "ledgerrotated2" })
    old = (await _entries(session.client, "auth:admin"))[-1]
    rotated = await events.request("peering_commitment:rotate", None)
    await _call(session, "PATCH", f"/users/{uid}", { "username": "ledgerrotated3" })
    new = (await _entries(session.client, "auth:admin"))[-1]
    assert _body(old)["kid"] in rotated["retired"] and _body(new)["kid"] == rotated["kid"]
    for entry in (old, new):
        body = _body(entry)
        assert await LedgerService.commitment(_ref(entry), "subject", uid, body["kid"]) == body["subject"]
    assert await LedgerService.commitment(_ref(old), "subject", uid, _body(new)["kid"]) != _body(old)["subject"]

    ref = "auth:admin:" + "ab" * 16
    nonce = hmac.new(LEGACY_KEY, f"{ref}\nsubject".encode(), hashlib.sha256).hexdigest()
    legacy = hashlib.sha256(f"wf-ledger-subject-v1\n{handle(uid)}\n{nonce}".encode()).hexdigest()
    assert await LedgerService.opening(ref, "subject") == nonce == await LedgerService.opening(ref, "subject", None)
    assert await LedgerService.commitment(ref, "subject", uid, LedgerService.LEGACY) == legacy


async def test_nothing_is_queued_without_peering(client_factory, monkeypatch):
    from webfluid.core.ext import db
    from additives.auth.models.ledger import LedgerRecord
    from additives.auth.services import LedgerService
    session = await _admin(client_factory, "ledgerabsent")
    monkeypatch.setattr(LedgerService, "available", staticmethod(lambda: False))
    async with db.async_executor(model=LedgerRecord) as e:
        before = (await e.exec(select(func.count(LedgerRecord.id)), scalars=False)).scalar()
    await _call(session, "POST", "/permissions", { "name": "absent:read" })
    async with db.async_executor(model=LedgerRecord) as e:
        assert (await e.exec(select(func.count(LedgerRecord.id)), scalars=False)).scalar() == before


async def test_the_trust_relevant_configuration_is_an_integrity_record(fluid):
    from webfluid.core.ext import events
    groups = await events.request("peering_integrity", { "run": "auth-config", "node": "test", "role": "host",
                                                         "reason": "test" })
    auth = next(group for group in groups if group and group[0].get("additive") == "auth")
    record = next(item for item in auth if item["id"] == "auth_config")
    assert record["type"] == "config" and record["served"] is False and len(record["hash"]) == 64
    assert record["extra"]["admin_role_requires_2fa"] is True and record["extra"]["jwt_max_days"] == 90
    assert record["extra"]["provider_app_redirects"] == ["dev.example.app:/sso"]
