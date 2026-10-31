from webfluid.core.context import FluidContext
from typing import Optional

from ...services import ClientService


async def handle_query(_) -> Optional[str]:
    ctx = FluidContext.try_current()
    return ClientService.refusal(ctx.request if ctx is not None else None)
