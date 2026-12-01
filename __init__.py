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
    from .models import bind_models
    bind_models(fluid.config)

    fluid.add_source(
        f'<script src="{additive.prefix}/static/js/utils.js" type="module"></script>',
        priority=5
    )

    from .services import ClientService
    ClientService.configure(fluid.config.get("AUTH_MOBILE_SECRET"))

    from .services import KeylogService
    KeylogService.configure(fluid.config["BASE_URL"])
    from .services import LedgerService
    LedgerService.configure(fluid.config["SECRET_KEY"], {
        "admin_role_requires_2fa": bool(fluid.config["AUTH_ADMIN_ROLE_REQUIRES_2FA"]),
        "jwt_max_days": int(fluid.config["AUTH_JWT_MAX_DAYS"]),
        "jwt_expiry_days": int(fluid.config["JWT_EXPIRY_DAYS"]),
        "provider_app_redirects": sorted(str(item) for item in fluid.config["AUTH_PROVIDER_APP_REDIRECTS"] or ()),
        "webauthn": { "rp_id": fluid.config["AUTH_2FA_WEBAUTHN_RP_ID"],
                      "origin": fluid.config["AUTH_2FA_WEBAUTHN_ORIGIN"] },
        "origin": KeylogService.origin()
    })

    from .api import health, setup_v1
    additive.api.get("/health")(health)
    setup_v1(additive, fluid)

    from .events import setup as setup_events
    setup_events(additive)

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
