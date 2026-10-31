from webfluid.core.ext import db, cache
from sqlalchemy import select
from typing import Optional
import re, secrets

from ..models.mobile import MobileSecurity

_CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def _purpose(name: str) -> str:
    from .. import additive
    return additive.unique_name(name)


def _challenge_key(challenge: str) -> str:
    from .. import additive
    return f"{additive.id}:mobile:challenge:{challenge}"


class MobileService:
    CHALLENGE_TTL = 120

    @staticmethod
    def login_message(user_id: int, challenge: str) -> str:
        return "\n".join((_purpose("mobile:login"), str(user_id), challenge))

    @staticmethod
    def register_message(user_id: int, enc_pubkey: str,
                         sig_pubkey: str, challenge: str) -> str:
        return "\n".join((
            _purpose("mobile:register"), str(user_id),
            enc_pubkey, sig_pubkey, challenge
        ))

    @classmethod
    async def issue_challenge(cls) -> str:
        challenge = secrets.token_urlsafe(32)
        await cache.aset(_challenge_key(challenge), "1", timeout=cls.CHALLENGE_TTL)
        return challenge

    @staticmethod
    async def consume_challenge(challenge) -> bool:
        if not isinstance(challenge, str) or not _CHALLENGE.match(challenge):
            return False

        key = _challenge_key(challenge)
        if await cache.aget(key) is None: return False
        await cache.adelete(key)
        return True

    @staticmethod
    async def device(user_id: int) -> Optional[MobileSecurity]:
        async with db.async_executor(model=MobileSecurity) as e:
            result = await e.exec(select(MobileSecurity).where(
                MobileSecurity.uid == user_id
            ))
            return result.first()
