from webfluid.core.constants import EXECUTION
from webfluid.core.context import FluidContext

from .token import Token
from .mobile import MobileSecurity
from .keylog import KeyStatement, ActionLog
from .ledger import LedgerRecord

MODELS = (Token, MobileSecurity, KeyStatement, ActionLog, LedgerRecord)


def bind_models(config):
    security = config["SECURITY_MODELS_DB_BIND"]
    if security:
        for model in MODELS:
            if getattr(model, "__bind_key__", None) != security:
                model.set_bind(security)


if not EXECUTION:
    ctx = FluidContext.try_current()
    if ctx is not None and ctx.fluid is not None:
        bind_models(ctx.fluid.config)

__all__ = ["token", "mobile", "keylog", "ledger"]
