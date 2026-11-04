from pathlib import Path
import hashlib, pytest

pytestmark = pytest.mark.needs("peering")

SCRIPT = Path(__file__).resolve().parents[1] / "static" / "js" / "utils.js"


async def test_auth_answers_the_peering_collector_with_its_page_script(fluid):
    from webfluid.core.ext import events
    groups = await events.request("peering_integrity", { "run": "auth-test", "node": "test", "role": "host",
                                                         "reason": "test" })
    auth = next(group for group in groups if group and group[0].get("additive") == "auth")
    record = auth[0]
    assert record["id"] == "auth_utils_js" and record["url"] == "/auth/static/js/utils.js"
    assert record["hash"] == hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
    assert record["provenance"]["status"] == "unsigned"


async def test_the_recorded_script_is_the_served_one(client_factory):
    client = client_factory()
    served = await client.get("/auth/static/js/utils.js")
    assert served.status_code == 200 and hashlib.sha256(served.content).hexdigest() == hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
