from webfluid.core.ext import events
import asyncio

PASSWORD = "Sup3r-Secret!pass"


async def test_reset_requests_answer_alike_and_link_to_the_configured_origin(client_factory):
    sent = []

    @events.event("auth_send:reset")
    async def capture(data): sent.append(data)

    client = client_factory()
    created = await client.post("/auth/api/v1/users/create", json={
        "username": "resetter", "email": "resetter@example.com", "password": PASSWORD
    })
    assert created.status_code == 200, created.text

    known = await client.post("/auth/api/v1/users/reset/request", json={"email": "resetter@example.com"},
                              headers={"Host": "evil.example"})
    unknown = await client.post("/auth/api/v1/users/reset/request", json={"email": "nobody@example.com"})
    assert known.status_code == unknown.status_code == 200
    assert known.json() == unknown.json() == {"status": "ok"}

    for _ in range(100):
        if sent: break
        await asyncio.sleep(0.02)
    assert [item["email"] for item in sent] == ["resetter@example.com"]
    assert sent[0]["link"].startswith("https://host.example/auth/api/v1/users/reset?token=")
