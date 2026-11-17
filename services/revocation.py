from webfluid.core.context import FluidContext
from webfluid.core.ext import cache, db, scheduler
from webfluid.utils.logging import factory as log_factory
from apscheduler.triggers.date import DateTrigger
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from datetime import datetime, timedelta, UTC
from typing import Optional
import asyncio

from ..models.token import Token

RETRY_SECONDS = 30
GATE_SECONDS = 5


def _bearer(request) -> bool:
    scheme, _, raw = request.headers.get("Authorization", "").partition(" ")
    return scheme.lower() == "bearer" and bool(raw.strip())


class RevocationService:
    JOB = "auth_revocations_warm"
    UNAVAILABLE = "REVOCATIONS_UNAVAILABLE"

    _ready: bool = False
    _lock: Optional[asyncio.Lock] = None

    @classmethod
    def _guard(cls) -> asyncio.Lock:
        if cls._lock is None: cls._lock = asyncio.Lock()
        return cls._lock

    @staticmethod
    async def cache_revoked() -> int:
        now = datetime.now(UTC)
        try:
            async with db.async_executor(model=Token) as e:
                result = await e.exec(select(Token).where(Token.revoked == True))
                revoked = result.all()
        except SQLAlchemyError as exc:
            raise RuntimeError(
                "Cannot load token revocations. Run migrations and restore database access."
            ) from exc

        cached = 0
        for token in revoked:
            seconds = int((token.exp.replace(tzinfo=UTC) - now).total_seconds())
            if seconds <= 0: continue
            await cache.aset(f"jwt:revoked:{token.id}", "1", seconds)
            cached += 1
        return cached

    @classmethod
    def ready(cls) -> bool:
        return cls._ready

    @classmethod
    async def warm(cls) -> bool:
        if cls._ready: return True
        async with cls._guard():
            if cls._ready: return True
            await cls.cache_revoked()
            cls._ready = True
        return True

    @classmethod
    async def running(cls, data):
        try:
            await cls.warm()
        except RuntimeError as exc:
            log_factory.error(f"[auth] {exc} Bearer tokens are refused until the revocations are cached; "
                              f"retrying in {RETRY_SECONDS} seconds.")
            scheduler.add_job(cls.running, DateTrigger(run_date=datetime.now(UTC) + timedelta(seconds=RETRY_SECONDS)),
                              args=[data], id=cls.JOB, replace_existing=True, misfire_grace_time=None)

    @classmethod
    async def guard(cls):
        if cls._ready: return None
        ctx = FluidContext.try_current()
        request = ctx.request if ctx is not None else None
        if request is None or not _bearer(request): return None
        try:
            await asyncio.wait_for(cls.warm(), GATE_SECONDS)
        except (RuntimeError, asyncio.TimeoutError):
            return JSONResponse({"detail": cls.UNAVAILABLE}, status_code=503,
                                headers={"Retry-After": str(RETRY_SECONDS)})
        return None
