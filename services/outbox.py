from webfluid.core.ext import db
from webfluid.utils.logging import factory as log_factory
from sqlalchemy import select
import asyncio, json

from ..models.keylog import KeyStatement, ActionLog
from ..models.mobile import MobileSecurity
from .actions import ActionService
from .keylog import KeylogService
from .ledger import LedgerService

_lock: asyncio.Lock | None = None
_again = [False]


def _guard() -> asyncio.Lock:
    global _lock
    if _lock is None: _lock = asyncio.Lock()
    return _lock


async def _statements_recorded(uid: int) -> bool:
    async with db.async_executor(model=KeyStatement) as e:
        result = await e.exec(select(KeyStatement.id).where(KeyStatement.uid == uid,
                                                            KeyStatement.ledger_seq.is_(None)).limit(1))
        return result.first() is None


async def _keylog(limit: int) -> int:
    recorded = 0
    async with db.async_executor(model=KeyStatement) as e:
        result = await e.exec(select(KeyStatement).where(KeyStatement.ledger_seq.is_(None))
                              .order_by(KeyStatement.id).limit(limit))
        statements = list(result.all())
    for row in statements:
        body = { "protocol": KeylogService.PROTOCOL, "statement": json.loads(row.statement),
                 "signatures": { "subject": row.subject_sig, "authority": row.authority_sig } }
        seq = await LedgerService.record("auth:keylog", body, row.account, f"auth:keylog:{row.account}:{row.seq}")
        if seq is None: break
        async with db.async_executor(model=KeyStatement) as e:
            found = await e.exec(select(KeyStatement).where(KeyStatement.id == row.id))
            target = found.first()
            if target: target.ledger_seq = seq
        recorded += 1

    async with db.async_executor(model=ActionLog) as e:
        result = await e.exec(select(ActionLog).where(ActionLog.ledger_seq.is_(None))
                              .order_by(ActionLog.id).limit(limit))
        rows = list(result.all())
    for row in rows:
        if not await _statements_recorded(row.uid): break
        seq = await LedgerService.record("auth:action", ActionService.envelope(row), row.account,
                                         f"auth:action:{row.account}:{row.action_id}")
        if seq is None: break
        async with db.async_executor(model=ActionLog) as e:
            found = await e.exec(select(ActionLog).where(ActionLog.id == row.id))
            target = found.first()
            if target: target.ledger_seq = seq
        recorded += 1
    return recorded


class OutboxService:
    @staticmethod
    async def flush(limit: int = 200) -> int:
        if not LedgerService.available(): return 0
        if _guard().locked():
            _again[0] = True
            return 0
        async with _guard():
            recorded, again = 0, True
            while again:
                _again[0] = False
                recorded += await _keylog(limit) + await LedgerService.flush(limit)
                again = _again[0]
            return recorded

    @staticmethod
    async def import_all() -> int:
        async with db.async_executor(model=MobileSecurity) as e:
            result = await e.exec(select(MobileSecurity.uid))
            uids = list(result.all())
        imported = 0
        for uid in uids:
            if await KeylogService.import_legacy(uid): imported += 1
        if imported:
            log_factory.log(f"[auth] Imported {imported} existing device binding(s) into the key log as legacy.")
        return imported
