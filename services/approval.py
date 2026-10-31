from webfluid.core.ext import cache, events, security as s
from webfluid.extensions.security.models import User
from webfluid.utils.logging import factory as log_factory
from fastapi import Request
from typing import Optional
import hashlib, json, re, secrets, time

from ..models.mobile import MobileSecurity
from ..utils.crypto import b64decode, b64encode

APPROVAL_TTL = 120

_APPROVAL = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _name(name: str) -> str:
    from .. import additive
    return additive.unique_name(name)


def _key(approval: str) -> str:
    from .. import additive
    return f"{additive.id}:mobile:approval:{approval}"


def _user_key(user_id: int) -> str:
    from .. import additive
    return f"{additive.id}:mobile:approval:user:{user_id}"


class ApprovalService:
    APPROVAL_ATTEMPTS = 3

    @staticmethod
    def fingerprint(sig_pubkey: str) -> str:
        return b64encode(hashlib.sha256(b64decode(sig_pubkey)).digest()[:16])

    @staticmethod
    def approve_message(user_id: int, approval: str, number: int) -> str:
        return "\n".join((_name("mobile:approve"), str(user_id), approval, str(number)))

    @staticmethod
    def deny_message(user_id: int, approval: str) -> str:
        return "\n".join((_name("mobile:deny"), str(user_id), approval))

    @staticmethod
    def remaining(state: dict) -> int:
        return max(0, int(state.get("expires_at", 0) - time.time()))

    @classmethod
    async def load(cls, approval) -> Optional[dict]:
        if not isinstance(approval, str) or not _APPROVAL.match(approval):
            return None

        cached = await cache.aget(_key(approval))
        if cached is None: return None
        if isinstance(cached, (bytes, bytearray)):
            cached = cached.decode("utf-8", "replace")
        if isinstance(cached, str):
            try: cached = json.loads(cached)
            except ValueError: return None
        if not isinstance(cached, dict) or not cls.remaining(cached): return None
        return cached

    @classmethod
    async def store(cls, approval: str, state: dict):
        timeout = cls.remaining(state)
        if timeout: await cache.aset(_key(approval), json.dumps(state), timeout=timeout)

    @classmethod
    async def pending(cls, user_id: int) -> Optional[tuple[str, dict]]:
        approval = await cache.aget(_user_key(user_id))
        if isinstance(approval, (bytes, bytearray)):
            approval = approval.decode("utf-8", "replace")

        state = await cls.load(approval)
        if not state or state.get("state") != "pending" or state.get("user_id") != user_id \
                or state.get("delegated"):
            return None
        return approval, state

    @classmethod
    def push(cls, state: dict, approval: str):
        if state.get("delegated"): return
        try:
            events.trigger(_name("mobile:approval"), {
                "device": state["device"],
                "approval": approval,
                "state": state["state"],
                "expires": cls.remaining(state)
            })
        except ValueError: pass

    @staticmethod
    async def delegate(user_id: int) -> Optional[dict]:
        name = _name("mobile:delegate")
        try: answer = await events.request(name, { "user_id": user_id })
        except Exception as exc:
            if not (isinstance(exc, ValueError) and str(exc) == f"Query '{name}' does not exist."):
                log_factory.exception(exc, f"[auth] The {name} handler failed, using the push approval.")
            return None
        return answer if isinstance(answer, dict) else None

    @classmethod
    async def begin(cls, request: Request, user: User, device: MobileSecurity) -> dict:
        approval = secrets.token_urlsafe(16)
        delegated = await cls.delegate(user.id)
        state = {
            "user_id": user.id,
            "device": cls.fingerprint(device.sig_pubkey),
            "number": None if delegated else secrets.randbelow(90) + 10,
            "state": "pending",
            "attempts": 0,
            "fallback": s.user_service.has_2fa(user) or bool(delegated and delegated.get("skippable")),
            "delegated": delegated is not None,
            "expires_at": time.time() + APPROVAL_TTL
        }

        await cls.store(approval, state)
        if not delegated:
            await cache.aset(_user_key(user.id), approval, timeout=APPROVAL_TTL)

        request.session.clear()
        request.session["mobile_approval"] = approval
        cls.push(state, approval)

        response = {
            "status": "mobile_2fa",
            "expires": APPROVAL_TTL,
            "fallback": state["fallback"],
            "delegated": state["delegated"]
        }
        if delegated: response["approval"] = approval
        else: response["number"] = state["number"]
        return response

    @classmethod
    async def resolve(cls, approval: str, user_id: int, approved: bool) -> bool:
        state = await cls.load(approval)
        if not state or not state.get("delegated") or state.get("state") != "pending" \
                or state.get("user_id") != user_id:
            return False

        state["state"] = "approved" if approved else "denied"
        await cls.store(approval, state)
        return True
