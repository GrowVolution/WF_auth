from sqlalchemy.exc import OperationalError
from contextlib import asynccontextmanager
import asyncio, pytest

from test_jwt import create
from test_keylog import register


@asynccontextmanager
async def _unavailable(**kwargs):
    raise OperationalError("select", {}, RuntimeError("unavailable"))
    yield


async def _revoked_token(client_factory, name: str) -> tuple[str, int]:
    from webfluid.core.ext import cache
    import jwt
    session, _ = await register(client_factory, name)
    response = await create(session, "ci")
    assert response.status_code == 200, response.text
    raw = response.json()["token"]
    token_id = jwt.decode(raw, options={"verify_signature": False})["jti"]
    tokens = (await session.get("/auth/api/v1/users/jwts")).json()
    response = await session.client.request("DELETE", "/auth/api/v1/users/jwt", json={"iat": tokens[0]["iat"]},
                                            headers=session.headers())
    assert response.status_code == 200, response.text
    assert await cache.aget(f"jwt:revoked:{token_id}")
    await cache.adelete(f"jwt:revoked:{token_id}")
    return raw, token_id


async def _until(predicate, timeout=3.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate() and asyncio.get_running_loop().time() < deadline: await asyncio.sleep(0.02)
    return predicate()


async def test_revocation_storage_failure_is_not_ignored(fluid, monkeypatch):
    from additives.auth.services import RevocationService
    from additives.auth.services import revocation

    monkeypatch.setattr(revocation.db, "async_executor", _unavailable)
    with pytest.raises(RuntimeError, match="Cannot load token revocations"):
        await RevocationService.cache_revoked()


async def test_server_running_caches_the_revocations_once(client_factory, monkeypatch):
    from additives.auth.services import RevocationService
    from webfluid.core.ext import cache, events

    _, token_id = await _revoked_token(client_factory, "warmonce")
    monkeypatch.setattr(RevocationService, "_ready", False)
    calls = []
    original = RevocationService.cache_revoked

    async def counted():
        calls.append(1)
        return await original()

    monkeypatch.setattr(RevocationService, "cache_revoked", staticmethod(counted))
    events.trigger("server:running", {"host": "127.0.0.1", "port": 8000, "pid": 1, "started_at": "now"})
    assert await _until(RevocationService.ready)
    assert await cache.aget(f"jwt:revoked:{token_id}")

    events.trigger("server:running", {"host": "127.0.0.1", "port": 8000, "pid": 1, "started_at": "again"})
    await asyncio.sleep(0.1)
    await RevocationService.warm()
    assert calls == [1]


async def test_a_bearer_request_before_the_event_warms_the_revocations_first(client_factory, monkeypatch):
    from additives.auth.services import RevocationService
    from webfluid.core.ext import cache

    raw, token_id = await _revoked_token(client_factory, "warmlazy")
    monkeypatch.setattr(RevocationService, "_ready", False)

    response = await client_factory().get("/auth/api/v1/users/jwt/metadata",
                                          headers={"Authorization": f"Bearer {raw}"})

    assert response.status_code == 401 and response.json()["detail"] == "INVALID_TOKEN"
    assert RevocationService.ready()
    assert await cache.aget(f"jwt:revoked:{token_id}")


async def test_bearer_requests_fail_closed_while_the_revocations_cannot_load(client_factory, monkeypatch):
    from additives.auth.services import RevocationService
    from additives.auth.services import revocation
    from webfluid.core.ext import scheduler

    raw, _ = await _revoked_token(client_factory, "warmfail")
    monkeypatch.setattr(RevocationService, "_ready", False)
    monkeypatch.setattr(revocation.db, "async_executor", _unavailable)

    client = client_factory()
    response = await client.get("/auth/api/v1/users/jwt/metadata", headers={"Authorization": f"Bearer {raw}"})
    assert response.status_code == 503 and response.json()["detail"] == "REVOCATIONS_UNAVAILABLE"
    assert response.headers["Retry-After"] == "30"

    response = await client.get("/auth/api/v1/users/jwt/metadata")
    assert response.status_code == 401 and response.json()["detail"] == "INVALID_TOKEN"

    await RevocationService.running({"started_at": "now"})
    job = scheduler.get_job(RevocationService.JOB)
    assert job is not None and job.misfire_grace_time is None
    job.remove()
    assert not RevocationService.ready()


async def test_requests_without_a_bearer_token_never_wait_for_the_revocations(client_factory, monkeypatch):
    from additives.auth.services import RevocationService

    async def never():
        raise AssertionError("must not warm")

    monkeypatch.setattr(RevocationService, "_ready", False)
    monkeypatch.setattr(RevocationService, "warm", classmethod(lambda cls: never()))

    response = await client_factory().get("/auth/api/health")
    assert response.status_code == 200
