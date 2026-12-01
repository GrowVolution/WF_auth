from datetime import datetime, UTC
from pathlib import Path
import hashlib

from ..services import LedgerService
from ..utils.canonical import digest

SCRIPT = Path(__file__).resolve().parent.parent / "static" / "js" / "utils.js"


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


async def provide(_) -> list[dict]:
    from .. import additive
    served = SCRIPT.read_bytes()
    version = str(additive.version)
    settings = LedgerService.settings()
    return [{
        "id": "auth_utils_js",
        "additive": additive.id,
        "type": "script",
        "algorithm": "sha256",
        "hash": hashlib.sha256(served).hexdigest(),
        "size": len(served),
        "version": version,
        "served_version": version,
        "url": f"{additive.prefix}/static/js/utils.js",
        "served": True,
        "computed_at": _now(),
        "label": "Request and CSRF helpers of the auth additive (self-reported)",
        "provenance": { "status": "unsigned" }
    }, {
        "id": "auth_config",
        "additive": additive.id,
        "type": "config",
        "algorithm": "sha256",
        "hash": digest(settings),
        "version": version,
        "served": False,
        "computed_at": _now(),
        "label": "Trust-relevant configuration of the auth additive (self-reported)",
        "provenance": { "status": "unsigned" },
        "extra": settings
    }]
