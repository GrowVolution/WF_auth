from webfluid.core.ext import db
from sqlalchemy import String, Text
from sqlalchemy.orm import Mapped, mapped_column
from typing import Optional


def _unique_name(name: str) -> str:
    from .. import additive
    return additive.unique_name(name)


class LedgerRecord(db.Model):
    __tablename__ = _unique_name("ledger_outbox")

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(32))
    ref: Mapped[str] = mapped_column(String(64), unique=True)
    action: Mapped[str] = mapped_column(String(64))
    actor: Mapped[Optional[int]]
    subject: Mapped[Optional[int]]
    facts: Mapped[str] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(String(20))
    attempts: Mapped[int]
    last_error: Mapped[Optional[str]] = mapped_column(String(64))
    ledger_seq: Mapped[Optional[int]] = mapped_column(index=True)

    def __init__(self, kind: str, ref: str, action: str, actor: Optional[int], subject: Optional[int], facts: str,
                 created_at: str):
        self.kind = kind
        self.ref = ref
        self.action = action
        self.actor = actor
        self.subject = subject
        self.facts = facts
        self.created_at = created_at
        self.attempts = 0
