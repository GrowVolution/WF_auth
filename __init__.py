from webfluid import Additive, Fluid
from webfluid.core.constants import EXT_BABEL
from webfluid.core.ext import scheduler, babel, events as bus
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger
from apscheduler.triggers.interval import IntervalTrigger
from datetime import datetime, timedelta, UTC

additive = Additive(
    __name__,
    required_extensions=[
        "scheduling",
        "sqlalchemy",
        "security",
        "events",
        "cache",
        "jwt"
    ]
)


@additive.before_enable
async def before_enable(fluid: Fluid):
    fluid.add_source(
        f'<script src="{additive.prefix}/static/js/utils.js" type="module"></script>',
        priority=5
    )

    from .services import ClientService
    ClientService.configure(fluid.config.get("AUTH_MOBILE_SECRET"))

    from .services import KeylogService
    KeylogService.configure(fluid.config["BASE_URL"])

    from .api import health, setup_v1
    additive.api.get("/health")(health)
    setup_v1(additive, fluid)

    from .events import setup as setup_events
    setup_events(additive)

    bind = fluid.config.get("SECURITY_MODELS_DB_BIND")
    if bind:
        from .models.token import Token
        from .models.mobile import MobileSecurity
        from .models.keylog import KeyStatement, ActionLog
        Token.set_bind(bind)
        MobileSecurity.set_bind(bind)
        KeyStatement.set_bind(bind)
        ActionLog.set_bind(bind)

    from .jobs import get_watcher
    scheduler.add_job(get_watcher(fluid), CronTrigger(hour=0))

    from .services import OutboxService
    scheduler.add_job(OutboxService.import_all, DateTrigger(run_date=datetime.now(UTC) + timedelta(seconds=10)),
                      misfire_grace_time=None)
    scheduler.add_job(OutboxService.flush, IntervalTrigger(seconds=fluid.config["AUTH_LEDGER_FLUSH_INTERVAL"]))

    if EXT_BABEL:
        from .i18n import translations
        babel.update_translations("messages", translations)

    from .services import RevocationService
    bus.event("server:running")(RevocationService.running)
    fluid.before_request(RevocationService.guard)
