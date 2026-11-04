from sqlalchemy.exc import OperationalError
from contextlib import asynccontextmanager
import pytest


async def test_revocation_storage_failure_is_not_ignored(fluid, monkeypatch):
    from additives.auth import jobs

    @asynccontextmanager
    async def unavailable(**kwargs):
        raise OperationalError("select", {}, RuntimeError("unavailable"))
        yield

    monkeypatch.setattr(jobs.db, "async_executor", unavailable)
    with pytest.raises(RuntimeError, match="Cannot load token revocations"):
        await jobs.cache_revoked()
