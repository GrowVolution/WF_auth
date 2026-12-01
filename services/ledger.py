from webfluid.core.ext import db, events
from webfluid.utils import enabled
from webfluid.utils.logging import factory as log_factory
from sqlalchemy import select
from typing import Iterable, Optional
import hashlib, hmac, json, secrets

from ..models.ledger import LedgerRecord
from .keylog import KeylogService

BATCH = 200

_state = { "key": b"" }


def _code(exc: Exception) -> str:
    text = str(exc)
    if isinstance(exc, ValueError) and text.split("_", 1)[0] in ("LEDGER", "COMMITMENT"): return text[:64]
    return type(exc).__name__[:64]


class LedgerService:
    RECORD = "peering_record"
    COMMITMENT = "peering_commitment"
    ADMIN = "auth:admin"
    TOKEN = "auth:token"
    ADMIN_PROTOCOL = "wf-admin-v1"
    TOKEN_PROTOCOL = "wf-token-v1"
    SUBJECT_CONTEXT = "wf-ledger-subject-v1"
    NAME_CONTEXT = "wf-ledger-name-v1"
    OPENING_CONTEXT = "auth:ledger-opening"
    LEGACY = "legacy"

    @classmethod
    async def _send(cls, kind: str, body: dict, subject: Optional[str], ref: Optional[str]) -> tuple:
        try:
            answer = await events.request(cls.RECORD, { "kind": kind, "source": "auth", "body": body,
                                                        "subject": subject, "ref": ref })
        except Exception as exc:
            if str(exc) == f"Query '{cls.RECORD}' does not exist.": return None, "UNAVAILABLE"
            log_factory.warning(f"[auth] Recording {kind} in the peering ledger failed: {exc!r}")
            return None, _code(exc)
        if not isinstance(answer, dict) or not isinstance(answer.get("seq"), int): return None, "NO_ANSWER"
        return answer["seq"], None

    @classmethod
    async def _nonce(cls, ref: str, role: str, kid: Optional[str]) -> tuple[str, str]:
        answer = await events.request(cls.COMMITMENT, { "context": cls.OPENING_CONTEXT, "value": f"{ref}\n{role}",
                                                        "kid": kid })
        if not isinstance(answer, dict) or not isinstance(answer.get("value"), str):
            raise ValueError("COMMITMENT_UNAVAILABLE")
        return answer["kid"], answer["value"]

    @classmethod
    async def _body(cls, row: LedgerRecord) -> dict:
        protocol = cls.ADMIN_PROTOCOL if row.kind == cls.ADMIN else cls.TOKEN_PROTOCOL
        body, kid = { "protocol": protocol, "action": row.action, **json.loads(row.facts), "at": row.created_at }, None
        for role, uid in (("actor", row.actor), ("subject", row.subject)):
            if uid is None: continue
            kid, nonce = await cls._nonce(row.ref, role, kid)
            body[role] = cls.seal(uid, nonce)
        if kid is not None: body["kid"] = kid
        return body

    @classmethod
    async def _queue(cls, e, kind: str, action: str, actor: Optional[int], subject: Optional[int],
                     facts: dict) -> bool:
        if not cls.available(): return False
        await e.insert(LedgerRecord(kind, f"{kind}:{secrets.token_hex(16)}", action, actor, subject,
                                    json.dumps(facts, sort_keys=True), KeylogService.now_ts()))
        return True

    @staticmethod
    def configure(secret: str, settings: dict):
        _state["key"] = hashlib.sha256(f"auth-ledger-v1\n{secret or ''}".encode("utf-8")).digest()
        _state["settings"] = settings

    @staticmethod
    def settings() -> dict:
        return dict(_state.get("settings") or {})

    @staticmethod
    def available() -> bool:
        return enabled("peering")

    @classmethod
    async def record(cls, kind: str, body: dict, subject: Optional[str] = None,
                     ref: Optional[str] = None) -> int | None:
        return (await cls._send(kind, body, subject, ref))[0]

    @classmethod
    async def opening(cls, ref: str, role: str, kid: Optional[str] = LEGACY) -> str:
        if kid in (None, cls.LEGACY):
            return hmac.new(_state["key"], f"{ref}\n{role}".encode("utf-8"), hashlib.sha256).hexdigest()
        return (await cls._nonce(ref, role, kid))[1]

    @classmethod
    def seal(cls, uid: int, nonce: str) -> str:
        text = f"{cls.SUBJECT_CONTEXT}\n{KeylogService.handle(uid)}\n{nonce}"
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    @classmethod
    async def commitment(cls, ref: str, role: str, uid: int, kid: Optional[str] = LEGACY) -> str:
        return cls.seal(uid, await cls.opening(ref, role, kid))

    @classmethod
    def name(cls, kind: str, value: str) -> str:
        return hashlib.sha256(f"{cls.NAME_CONTEXT}\n{kind}\n{value}".encode("utf-8")).hexdigest()

    @classmethod
    def names(cls, kind: str, values: Iterable[str]) -> str:
        return cls.name(kind, "\n".join(sorted(set(values))))

    @staticmethod
    def actor(user) -> Optional[int]:
        value = getattr(user, "id", None)
        return value if isinstance(value, int) else None

    @classmethod
    def role(cls, role) -> dict:
        permissions = [permission.name for permission in role.permissions]
        return { "role": cls.name("role", role.name), "is_admin": bool(role.is_admin),
                 "requires_2fa": bool(role.requires_2fa), "permissions": cls.names("permission", permissions),
                 "permission_count": len(set(permissions)) }

    @classmethod
    async def admin(cls, e, action: str, actor: Optional[int], target: Optional[int] = None, **facts) -> bool:
        return await cls._queue(e, cls.ADMIN, action, actor, target, facts)

    @classmethod
    async def token(cls, e, action: str, uid: int, grants: Optional[Iterable[str]], expires: int) -> bool:
        facts = { "expires": int(expires) }
        if grants is not None:
            grants = list(grants)
            facts.update({ "grants": len(set(grants)), "scope": cls.names("grant", grants) })
        return await cls._queue(e, cls.TOKEN, action, None, uid, facts)

    @classmethod
    async def flush(cls, limit: int = BATCH) -> int:
        if not cls.available(): return 0
        async with db.async_executor(model=LedgerRecord) as e:
            rows = list((await e.exec(select(LedgerRecord).where(LedgerRecord.ledger_seq.is_(None))
                                      .order_by(LedgerRecord.id).limit(limit))).all())
        recorded = 0
        for row in rows:
            try: seq, error = await cls._send(row.kind, await cls._body(row), None, row.ref)
            except Exception as exc:
                log_factory.warning(f"[auth] Preparing {row.ref} for the peering ledger failed: {exc!r}")
                seq, error = None, _code(exc)
            async with db.async_executor(model=LedgerRecord) as e:
                target = (await e.exec(select(LedgerRecord).where(LedgerRecord.id == row.id))).first()
                if target is not None and seq is not None: target.ledger_seq, target.last_error = seq, None
                elif target is not None: target.attempts, target.last_error = target.attempts + 1, error
            if seq is None: break
            recorded += 1
        return recorded
