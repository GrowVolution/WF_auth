from webfluid.core.ext import events
from webfluid.utils import enabled
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from webfluid import Additive


def setup(a: "Additive"):
    events.create_signal(a.unique_name("user:confirmed"))
    events.create_signal(a.unique_name("user:registered"), internal=True)
    events.create_signal("user:role-update")

    from .autodelete import handle_event as autodelete_event
    events.event(a.unique_name("delete:unconfirmed"))(autodelete_event)

    from .mobile import setup as setup_mobile
    setup_mobile(a)

    if enabled("peering"):
        from .integrity import provide
        events.query("peering_integrity", False)(provide)
