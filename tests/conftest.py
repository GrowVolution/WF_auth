from packaging.requirements import Requirement
from importlib import import_module
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
import json, os, pytest, pytest_asyncio, shutil, sys, tempfile

SOURCE = Path(__file__).resolve().parents[1]

SIBLINGS = SOURCE.parent
ROOT = Path(tempfile.mkdtemp(prefix="auth-tests-"))
OPTIONAL = ("peering",)
ORIGIN = "https://host.example"
MOBILE_SECRET = "auth-test-mobile"
APP_HEADERS = {"X-Client-Ident": MOBILE_SECRET, "User-Agent": "users_sdk/1.0.0 (android; dev.example.app)"}

CONFIG = f'''from webfluid.core.config import register_config


@register_config(10)
class Config:
    APP_CONFIG = {{"title": "auth-tests", "version": "1.0.0"}}
    APP_FRONTEND = None
    BASE_URL = "{ORIGIN}"
    CACHE_TYPE = "legacy"
    SESSION_COOKIE_SECURE = False
    SECURITY_CSRF_COOKIE_SECURE = False
    RATELIMIT_ENABLED = False
    PEERING_SCHEDULE = False
    PEERING_KEY_FILE = r"{ROOT / 'keys' / 'node.key'}"
    AUTH_LEDGER_FLUSH_INTERVAL = 3600
    AUTH_PROVIDER_APP_REDIRECTS = ["dev.example.app:/sso"]
    AUTH_JWT_MAX_DAYS = 90
    SECURITY_OAUTH_CLIENTS = {{
        "sso": {{
            "client_id": "auth-tests",
            "client_secret": "auth-tests",
            "authorize_url": "https://idp.example/authorize",
            "access_token_url": "https://idp.example/token"
        }}
    }}
'''


def _requirements(name: str, found: list[str]) -> list[str]:
    manifest = json.loads((SIBLINGS / name / "manifest.json").read_text(encoding="utf-8"))
    for required in manifest.get("requires", {}).get("additives") or {}:
        if required not in found: _requirements(required, found)
    if name not in found: found.append(name)
    return found


def _available(name: str) -> bool:
    manifest = SIBLINGS / name / "manifest.json"
    if not manifest.exists(): return False
    for package in json.loads(manifest.read_text(encoding="utf-8")).get("requires", {}).get("packages") or []:
        try: distribution(Requirement(package).name)
        except PackageNotFoundError: return False
    return True


ADDITIVES = _requirements(SOURCE.name, []) + [name for name in OPTIONAL if _available(name)]


def _copy(name: str):
    shutil.copytree(SIBLINGS / name, ROOT / "additives" / name, ignore=shutil.ignore_patterns(
        "tests", "keys", "__pycache__", ".git", ".idea", ".pytest_cache", "node_modules", "frontend", "integrity",
        "uploads", "fcm-service.json", "_my_config.py"
    ))


def _build():
    (ROOT / "additives").mkdir()
    (ROOT / "additives" / "__init__.py").write_text("", encoding="utf-8")
    for name in ADDITIVES: _copy(name)
    (ROOT / "fluid").mkdir()
    (ROOT / "fluid" / "__init__.py").write_text("from webfluid import Fluid\n\n\ndef prepare_fluid():\n    return Fluid(__name__)\n", encoding="utf-8")
    (ROOT / "fluid" / "config.py").write_text(CONFIG, encoding="utf-8")
    (ROOT / "main.py").write_text("from fluid import prepare_fluid\n\nif __name__ == '__main__':\n    prepare_fluid().mix()\n",
                                  encoding="utf-8")


def _models():
    for name in ADDITIVES:
        root = ROOT / "additives" / name
        modules = ["models"] if (root / "models.py").exists() else [
            "models" if path.stem == "__init__" else f"models.{path.stem}"
            for path in sorted((root / "models").glob("*.py"))
        ]
        for module in modules: import_module(f"additives.{name}.{module}")


_build()
os.environ.update({
    "SECRET_KEY": "auth-test-secret", "MOBILE_SECRET": MOBILE_SECRET,
    "EXT_SQLALCHEMY": "1", "EXT_EVENTS": "1", "EXT_SCHEDULING": "1", "EXT_SECURITY": "1",
    "EXT_CACHE": "1", "EXT_JWT": "1", "EXT_BABEL": "1", "WF_ADDITIVES": "1", "WF_PROCESSING": "1",
    **{ name: "1" for name in ADDITIVES },
    "DATABASE_URI": f"sqlite:///{(ROOT / 'test.db').as_posix()}"
})
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)


def create_tables(db):
    for key in db.bind_keys:
        db.Model.metadata.create_all(db.get_bind(key).sync_engine)


def pytest_collection_modifyitems(config, items):
    for item in items:
        for marker in item.iter_markers("needs"):
            missing = [name for name in marker.args if name not in ADDITIVES]
            if missing:
                item.add_marker(pytest.mark.skip(reason=f"{', '.join(missing)} is not installed next to {SOURCE.name}"))


@pytest_asyncio.fixture(scope="session")
async def fluid():
    from fluid import prepare_fluid
    from webfluid.core.ext import db
    app = prepare_fluid()
    _models()
    create_tables(db)
    await app._lifecycle.run_startup()
    create_tables(db)
    yield app


@pytest_asyncio.fixture(scope="session")
async def client_factory(fluid):
    import httpx2
    clients = []

    def make():
        client = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=fluid), base_url="https://host.example",
                                   headers=APP_HEADERS)
        clients.append(client)
        return client
    yield make
    for client in clients: await client.aclose()
