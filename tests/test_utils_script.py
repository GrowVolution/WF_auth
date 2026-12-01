from pathlib import Path
import json, os, pytest, shutil, subprocess

SCRIPT = Path(__file__).resolve().parents[1] / "static" / "js" / "utils.js"
HARNESS = Path(__file__).with_name("utils_harness.mjs")
NODE = os.environ.get("NODE") or shutil.which("node")


@pytest.mark.skipif(not NODE, reason="Set NODE to a Node.js >= 22 binary to run the utils.js checks.")
def test_csrf_fetch_runs_plaintext_through_a_tracked_interaction():
    completed = subprocess.run([NODE, "--disable-warning=MODULE_TYPELESS_PACKAGE_JSON", str(HARNESS), str(SCRIPT)],
                               capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert completed.returncode == 0, completed.stderr[-2000:]
    result = json.loads(completed.stdout.strip().splitlines()[-1])
    assert result["withoutTracker"]["headers"] == { "x-csrf-token": "t0k" }
    assert "interaction" not in result["withoutTracker"]
    spec, call = result["tracked"]["spec"], result["tracked"]["call"]
    assert spec == { "purpose": "users:email", "fields": ["email"], "values": { "email": "a@b.example" },
                     "method": "POST", "path": None, "session": None, "signal": None, "request": "function" }
    assert result["entry"] == { "session": "shop:place", "signal": True, "method": "GET" }
    assert result["templated"] == "/shop/api/v1/orders/{order}"
    assert call["headers"] == { "content-type": "application/json", "x-csrf-token": "t0k", "x-wf-interaction": "a" * 64 }
    assert call["credentials"] == "include" and result["tracked"]["response"] == { "ok": True, "status": 200 }
    assert result["plain"]["tracked"] == 3 and result["plain"]["call"]["headers"] == { "x-csrf-token": "t0k" }
    assert result["foreign"]["tracked"] == 3 and "x-wf-interaction" not in result["foreign"]["call"]["headers"]


@pytest.mark.skipif(not NODE, reason="Set NODE to a Node.js >= 22 binary to run the utils.js checks.")
def test_the_session_probe_only_reads_and_never_logs_an_anonymous_visitor_out():
    completed = subprocess.run([NODE, "--disable-warning=MODULE_TYPELESS_PACKAGE_JSON", str(HARNESS), str(SCRIPT)],
                               capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert completed.returncode == 0, completed.stderr[-2000:]
    visits = json.loads(completed.stdout.strip().splitlines()[-1])["visits"]
    probe = "GET /auth/api/v1/users/me/available"
    assert visits["anonymousFirst"] == { "requests": [probe], "marker": "0", "reloads": 0 }
    assert visits["anonymousAgain"] == { "requests": [probe], "marker": "0", "reloads": 0 }
    assert visits["signedIn"] == { "requests": [probe], "marker": "1", "reloads": 0 }
    assert visits["handshake"] == { "requests": [probe], "marker": "1", "reloads": 0 }
    assert visits["sessionLost"] == { "requests": [probe, "GET /auth/api/v1/users/logout"], "marker": "0",
                                      "reloads": 1 }
    assert visits["afterLoss"] == { "requests": [probe], "marker": "0", "reloads": 1 }
    assert visits["unreachable"] == { "requests": [probe], "marker": "0", "reloads": 1 }
    assert not any("POST" in request for visit in visits.values() for request in visit["requests"])
