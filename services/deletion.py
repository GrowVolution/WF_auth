from webfluid.core.ext import events
from webfluid.utils.logging import factory as log_factory
from fastapi.exceptions import HTTPException
from typing import Optional

DESCRIPTION_LIMIT = 500
LINK_LIMIT = 2000
ENTRY_LIMIT = 50

_LINK_PREFIXES = ("/", "https://", "http://")


def _link(value) -> Optional[str]:
    if not isinstance(value, str) or not value or len(value) > LINK_LIMIT: return None
    if value.startswith("//") or not value.startswith(_LINK_PREFIXES): return None
    return value


def _entry(answer) -> Optional[dict]:
    if not isinstance(answer, dict): return None
    description = answer.get("description")
    if not isinstance(description, str) or not description.strip(): return None
    identifier = answer.get("id")
    return {
        "id": identifier if isinstance(identifier, str) and identifier else None,
        "description": description.strip()[:DESCRIPTION_LIMIT],
        "requirement_met": answer.get("requirement_met") is True,
        "link": _link(answer.get("link"))
    }


class DeletionService:
    QUERY = "user:delete:requirements"

    @classmethod
    async def requirements(cls, user_id: int, locale: Optional[str] = None) -> list[dict]:
        from .. import additive
        name = additive.unique_name(cls.QUERY)
        if not events.has_query(name): return []

        try: answers = await events.request(name, {"user_id": user_id, "locale": locale})
        except Exception as exc:
            log_factory.exception(exc, f"[auth] A {name} handler failed, the deletion is refused.")
            raise HTTPException(status_code=503, detail="DELETION_GATE_FAILED")

        entries = []
        for answer in answers if isinstance(answers, list) else [answers]:
            for item in answer if isinstance(answer, (list, tuple)) else [answer]:
                entry = _entry(item)
                if entry is not None: entries.append(entry)
        return entries[:ENTRY_LIMIT]

    @classmethod
    async def state(cls, user_id: int, locale: Optional[str] = None) -> dict:
        entries = await cls.requirements(user_id, locale)
        return {"deletable": all(entry["requirement_met"] for entry in entries), "requirements": entries}

    @classmethod
    async def require(cls, user_id: int):
        if not (await cls.state(user_id))["deletable"]:
            raise HTTPException(status_code=409, detail="DELETION_REQUIREMENTS_UNMET")
