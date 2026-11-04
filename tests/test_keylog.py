from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sqlalchemy import select
import base64, hashlib, json, os, pytest, time

pytestmark = pytest.mark.needs("peering")

ORIGIN = "https://host.example"
PASSWORD = "Sup3r-Secret!pass"


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def raw(key) -> bytes:
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def canonical(value) -> str:
    from additives.auth.utils.canonical import canonical_text
    return canonical_text(value)


def digest(value) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def handle(uid: int) -> str:
    return "a1." + b64e(hashlib.sha256(f"wf-account-v1\n{ORIGIN}\n{uid}".encode()).digest()[:16])


def statement(account, seq, prev, kind, authority, keys, reset=None):
    data = { "v": 1, "account": account, "seq": seq, "prev": prev, "type": kind, "authority": authority,
             "keys": keys, "ts": int(time.time()) }
    if reset is not None: data["reset"] = reset
    return data


def keylog_envelope(data, subject=None, authority=None):
    return { "protocol": "wf-keylog-v1", "statement": data, "signatures": {
        "subject": subject.sign("wf-keylog-v1:subject", data) if subject else None,
        "authority": authority.sign("wf-keylog-v1:authority", data) if authority else None
    } }


async def register(make, name: str) -> tuple[Session, int]:
    session = Session(make())
    response = await session.post("/auth/api/v1/users/create",
                                  { "username": name, "email": f"{name}@example.com", "password": PASSWORD })
    assert response.status_code == 200, response.text
    me = await session.get("/auth/api/v1/users/me")
    assert me.status_code == 200, me.text
    return session, me.json()["id"]


async def keys_body(session: Session, device: Device, uid: int, envelope=None, reset=False) -> dict:
    challenge = (await session.post("/auth/api/v1/mobile/challenge")).json()["challenge"]
    body = { "enc_pubkey": device.enc, "sig_pubkey": device.public, "challenge": challenge,
             "signature": device.sign_lines("auth_mobile:register", uid, device.enc, device.public, challenge),
             "reset": reset }
    if envelope is not None: body["keylog"] = envelope
    return body


async def state(session: Session) -> dict:
    return (await session.get("/auth/api/v1/mobile/keylog")).json()


async def ledger_view(session: "Session", account: str) -> dict | None:
    from additives.auth.services import OutboxService
    await OutboxService.flush()
    response = await session.get(f"/peering/api/v1/accounts/{account}")
    return response.json() if response.status_code == 200 else None


async def test_full_key_lifecycle_is_logged_and_independently_verified(client_factory):
    session, uid = await register(client_factory, "keyuser")
    current = await state(session)
    account = current["account"]
    assert account == handle(uid) and current["state"]["seq"] == 0

    first = Device()
    envelope = keylog_envelope(statement(account, 1, "0" * 64, "device.bind", "self",
                                         { "sig": first.public, "enc": first.enc }), subject=first)
    response = await session.post("/auth/api/v1/mobile", await keys_body(session, first, uid, envelope))
    assert response.status_code == 200, response.text
    again = await session.post("/auth/api/v1/mobile", await keys_body(session, Device(), uid))
    assert again.status_code == 409

    view = await ledger_view(session, account)
    assert view["keys"]["device"]["sig"] == first.public and not view["flags"]

    current = (await state(session))["state"]
    second = Device()
    envelope = keylog_envelope(statement(account, 2, current["head"], "device.bind", "device",
                                         { "sig": second.public, "enc": second.enc }), subject=second, authority=first)
    response = await session.put("/auth/api/v1/mobile", await keys_body(session, second, uid, envelope))
    assert response.status_code == 200 and response.json()["replaced"], response.text

    current = (await state(session))["state"]
    intruder = Device()
    forged = keylog_envelope(statement(account, 3, current["head"], "device.bind", "device",
                                       { "sig": intruder.public, "enc": intruder.enc }), subject=intruder,
                             authority=intruder)
    response = await session.put("/auth/api/v1/mobile", await keys_body(session, intruder, uid, forged))
    assert response.status_code == 400 and response.json()["detail"] == "INVALID_AUTHORITY"

    stale = keylog_envelope(statement(account, 2, current["head"], "device.bind", "device",
                                      { "sig": intruder.public, "enc": intruder.enc }), subject=intruder,
                            authority=second)
    response = await session.put("/auth/api/v1/mobile", await keys_body(session, intruder, uid, stale))
    assert response.status_code == 409 and response.json()["detail"] == "KEYLOG_CONFLICT"

    from webfluid.core.ext import events
    recovery = Key()
    answer = await events.request("auth_keylog:append", { "user_id": uid, "envelope": keylog_envelope(
        statement(account, 3, current["head"], "recovery.set", "device", { "recovery": recovery.public }),
        subject=recovery, authority=second) })
    assert answer["ok"], answer

    current = (await state(session))["state"]
    third = Device()
    envelope = keylog_envelope(statement(account, 4, current["head"], "device.bind", "recovery",
                                         { "sig": third.public, "enc": third.enc }), subject=third, authority=recovery)
    response = await session.put("/auth/api/v1/mobile", await keys_body(session, third, uid, envelope))
    assert response.status_code == 200, response.text
    assert (await state(session))["state"]["device"]["sig"] == third.public

    view = await ledger_view(session, account)
    assert view["keys"]["seq"] == 4 and not [f for f in view["flags"] if f["severity"] == "critical"]

    hostile = Device()
    response = await session.put("/auth/api/v1/mobile", await keys_body(session, hostile, uid))
    assert response.status_code == 200, response.text
    flags = response.json()["keylog"]["flags"]
    assert { "code": "HOST_ASSERTED_KEY_CHANGE", "severity": "critical" } in flags
    view = await ledger_view(session, account)
    assert any(f["code"] == "HOST_ASSERTED_KEY_CHANGE" for f in view["flags"])
    assert (await state(session))["consistent"]


async def test_signed_actions_reject_forgery_replay_and_reordering(client_factory):
    from webfluid.core.ext import events
    session, uid = await register(client_factory, "actionuser")
    account = handle(uid)
    device = Device()
    envelope = keylog_envelope(statement(account, 1, "0" * 64, "device.bind", "self",
                                         { "sig": device.public, "enc": device.enc }), subject=device)
    assert (await session.post("/auth/api/v1/mobile", await keys_body(session, device, uid,
                                                                      envelope))).status_code == 200

    async def accept(env, params):
        return await events.request("auth_action:accept", { "user_id": uid, "envelope": env,
                                                           "action": "users:profile.set",
                                                            "target": "users:profile", "params": params })

    params = { "set": { "first_name": "sha256:" + "a" * 64 } }
    action = device.action(account, "users:profile.set", "users:profile", params)
    first = await accept(device.envelope(action), params)
    assert first["ok"], first
    device.accepted(action)
    assert (await accept(device.envelope(action), params))["code"] == "ACTION_REPLAY"

    tampered = device.action(account, "users:profile.set", "users:profile", params)
    assert (await accept(device.envelope(tampered),
                         { "set": { "first_name": "sha256:" + "b" * 64 } }))["code"] == "ACTION_MISMATCH"

    foreign = Device()
    action = foreign.action(account, "users:profile.set", "users:profile", params)
    assert (await accept(foreign.envelope(action), params))["code"] == "FOREIGN_DEVICE_KEY"
    action = device.action(account, "users:profile.set", "users:profile", params)
    assert (await accept(device.envelope(action, signer=foreign), params))["code"] == "INVALID_ACTION_SIGNATURE"
    assert (await accept({ "protocol": "wf-action-v1", "action": action },
                         params))["code"] == "ACTION_SIGNATURE_REQUIRED"

    skipped = device.action(account, "users:profile.set", "users:profile", params, seq=device.seq + 2)
    assert (await accept(device.envelope(skipped), params))["code"] == "ACTION_OUT_OF_ORDER"
    old = device.action(account, "users:profile.set", "users:profile", params, iat=int(time.time()) - 3600)
    assert (await accept(device.envelope(old), params))["code"] == "ACTION_EXPIRED"
    other = device.action(handle(uid + 1000), "users:profile.set", "users:profile", params)
    assert (await accept(device.envelope(other), params))["code"] == "ACCOUNT_MISMATCH"

    view = await ledger_view(session, account)
    assert view["actions"] == 1 and view["devices"][device.fingerprint]["seq"] == 1


async def test_legacy_bindings_are_imported_as_flagged_genesis(client_factory):
    from webfluid.core.ext import db
    from additives.auth.models.mobile import MobileSecurity
    from additives.auth.services import KeylogService
    session, uid = await register(client_factory, "legacyuser")
    device = Device()
    async with db.async_executor(model=MobileSecurity) as e:
        await e.insert(MobileSecurity(uid, device.enc, device.public))
    anchors = await KeylogService.anchors(uid)
    assert anchors["seq"] == 1 and anchors["device"]["sig"] == device.public
    history = await KeylogService.history(uid)
    assert history[0]["statement"]["authority"] == "legacy" and history[0]["flags"][0]["code"] == "LEGACY_IMPORT"
    view = await ledger_view(session, handle(uid))
    assert "LEGACY_IMPORT" in [flag["code"] for flag in view["flags"]]


async def test_app_account_deletion_requires_a_signed_action(client_factory):
    session, uid = await register(client_factory, "deleteuser")
    account = handle(uid)
    device = Device()
    envelope = keylog_envelope(statement(account, 1, "0" * 64, "device.bind", "self",
                                         { "sig": device.public, "enc": device.enc }), subject=device)
    assert (await session.post("/auth/api/v1/mobile", await keys_body(session, device, uid,
                                                                      envelope))).status_code == 200

    phone = Session(client_factory())
    challenge = (await phone.post("/auth/api/v1/mobile/challenge")).json()["challenge"]
    login = await phone.post("/auth/api/v1/mobile/login", { "user_id": uid, "challenge": challenge,
                                                           "signature": device.sign_lines("auth_mobile:login", uid,
                                                                                          challenge) })
    assert login.status_code == 200, login.text
    assert (await phone.delete("/auth/api/v1/users/me")).json()["detail"] == "ACTION_SIGNATURE_REQUIRED"

    action = device.action(account, "auth:account.delete", "auth:account", {})
    header = b64e(json.dumps({ "action": action, "signature": device.sign("wf-action-v1", action) }).encode())
    response = await phone.delete("/auth/api/v1/users/me", headers={ "X-WF-Action": header })
    assert response.status_code == 200, response.text

    from additives.auth.services import OutboxService
    await OutboxService.flush()
    entries = (await phone.get(f"/peering/api/v1/ledger?kind=auth:action&subject={account}&limit=500")).json()["entries"]
    assert entries and entries[-1]["content"]["body"]["action"]["action"] == "auth:account.delete"
    assert entries[-1]["verification"]["verification"] in ("verified", "flagged")


async def test_browser_links_are_device_signed_and_released_by_the_host(client_factory):
    from webfluid.core.ext import events
    session, uid = await register(client_factory, "linkuser")
    account = handle(uid)
    device = Device()
    current = (await state(session))["state"]
    envelope = keylog_envelope(statement(account, current["seq"] + 1, current["head"], "device.bind", "self",
                                         { "sig": device.public, "enc": device.enc }), subject=device)
    assert (await session.post("/auth/api/v1/mobile", await keys_body(session, device, uid,
                                                                      envelope))).status_code == 200

    browser = b64e(raw(X25519PrivateKey.generate().public_key()))
    current = (await state(session))["state"]
    unsigned = keylog_envelope(statement(account, current["seq"] + 1, current["head"], "browser.link", "host",
                                         { "enc": browser }))
    answer = await events.request("auth_keylog:append", { "user_id": uid, "envelope": unsigned })
    assert answer == { "ok": False, "code": "AUTHORITY_REQUIRED" }

    forged = keylog_envelope(statement(account, current["seq"] + 1, current["head"], "browser.link", "device",
                                       { "enc": browser }),
                             authority=Device())
    assert (await events.request("auth_keylog:append", { "user_id": uid,
                                                        "envelope": forged }))["code"] == "INVALID_AUTHORITY"

    linked = keylog_envelope(statement(account, current["seq"] + 1, current["head"], "browser.link", "device",
                                       { "enc": browser }),
                             authority=device)
    answer = await events.request("auth_keylog:append", { "user_id": uid, "envelope": linked })
    assert answer["ok"] and not answer["flags"], answer
    assert (await events.request("auth_keylog:state", { "user_id": uid }))["links"] == [browser]

    view = await ledger_view(session, account)
    assert view["keys"]["links"] == [browser]
    assert not [f for f in view["flags"] if f["severity"] == "critical"]

    released = await events.request("auth_keylog:unlink", { "user_id": uid, "key": browser })
    assert released["ok"] and released["flags"] == [{ "code": "HOST_ASSERTED_UNLINK", "severity": "normal" }]
    assert (await events.request("auth_keylog:unlink", { "user_id": uid, "key": browser })) == { "ok": True,
                                                                                                "seq": None }
    view = await ledger_view(session, account)
    assert view["keys"]["links"] == [] and not [f for f in view["flags"] if f["severity"] == "critical"]
    assert "HOST_ASSERTED_UNLINK" in [flag["code"] for flag in view["flags"]]

    current = (await state(session))["state"]
    again = keylog_envelope(statement(account, current["seq"] + 1, current["head"], "browser.link", "device",
                                      { "enc": browser }), authority=device)
    assert (await events.request("auth_keylog:append", { "user_id": uid, "envelope": again }))["ok"]
    recovery = Key()
    current = (await state(session))["state"]
    answer = await events.request("auth_keylog:append", { "user_id": uid, "envelope": keylog_envelope(
        statement(account, current["seq"] + 1, current["head"], "recovery.set", "device",
                  { "recovery": recovery.public }),
        subject=recovery, authority=device) })
    assert answer["ok"], answer
    current = (await state(session))["state"]
    successor = Device()
    envelope = keylog_envelope(statement(account, current["seq"] + 1, current["head"], "device.bind", "recovery",
                                         { "sig": successor.public, "enc": successor.enc }), subject=successor,
                               authority=recovery)
    assert (await session.put("/auth/api/v1/mobile", await keys_body(session, successor, uid,
                                                                     envelope))).status_code == 200
    assert (await events.request("auth_keylog:state", { "user_id": uid }))["links"] == []


async def test_deleting_an_account_closes_its_key_log_and_revokes_its_tokens(client_factory):
    from webfluid.core.ext import cache, events
    session, uid = await register(client_factory, "retireuser")
    account = handle(uid)
    device = Device()
    envelope = keylog_envelope(statement(account, 1, "0" * 64, "device.bind", "self",
                                         { "sig": device.public, "enc": device.enc }), subject=device)
    assert (await session.post("/auth/api/v1/mobile", await keys_body(session, device, uid,
                                                                      envelope))).status_code == 200
    token = await session.post("/auth/api/v1/users/jwt", { "name": "ci", "payload": {} })
    assert token.status_code == 200, token.text

    from additives.auth.models.token import Token
    from webfluid.core.ext import db
    async with db.async_executor(model=Token) as e:
        token_id = (await e.exec(select(Token).where(Token.uid == uid))).first().id

    assert (await session.delete("/auth/api/v1/users/me")).status_code == 200
    assert await cache.aget(f"jwt:revoked:{token_id}")
    closed = await events.request("auth_keylog:state", { "user_id": uid })
    assert closed["device"] is None and closed["recovery"] is None and closed["seq"] == 2
    view = await ledger_view(Session(client_factory()), account)
    assert view["keys"]["device"] is None and not [f for f in view["flags"] if f["severity"] == "critical"]


class Key:
    def __init__(self):
        self.private = Ed25519PrivateKey.generate()
        self.public = b64e(raw(self.private.public_key()))

    def sign(self, context: str, value) -> str:
        return b64e(self.private.sign(f"{context}\n{canonical(value)}".encode()))

    def sign_lines(self, *lines) -> str:
        return b64e(self.private.sign("\n".join(str(line) for line in lines).encode()))

    @property
    def fingerprint(self) -> str:
        return b64e(hashlib.sha256(base64.urlsafe_b64decode(self.public + "==")).digest()[:16])


class Device(Key):
    def __init__(self):
        super().__init__()
        self.enc = b64e(raw(X25519PrivateKey.generate().public_key()))
        self.seq = 0
        self.head = "0" * 64

    def action(self, account: str, name: str, target: str, params: dict, seq=None, prev=None, iat=None):
        iat = iat or int(time.time())
        action = { "v": 1, "account": account, "device": self.fingerprint, "action": name, "target": target,
                   "params": params, "id": b64e(os.urandom(16)), "seq": seq or self.seq + 1,
                   "prev": prev or self.head, "iat": iat, "exp": iat + 300 }
        return action

    def accepted(self, action):
        self.seq = action["seq"]
        self.head = digest(action)

    def envelope(self, action, signer=None):
        return { "protocol": "wf-action-v1", "action": action, "signature": (signer or self).sign("wf-action-v1",
                                                                                                  action) }


class Session:
    def __init__(self, client):
        self.client = client

    def headers(self, extra=None):
        token = self.client.cookies.get("csrf_token")
        headers = { "X-CSRF-Token": token } if token else {}
        headers.update(extra or {})
        return headers

    async def get(self, path):
        return await self.client.get(path)

    async def post(self, path, body=None, headers=None):
        return await self.client.post(path, json=body, headers=self.headers(headers))

    async def put(self, path, body=None):
        return await self.client.put(path, json=body, headers=self.headers())

    async def delete(self, path, headers=None):
        return await self.client.request("DELETE", path, headers=self.headers(headers))
