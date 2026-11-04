from webfluid.core.ext import events
from starlette.requests import Request
import pytest

from conftest import APP_HEADERS

BROWSER = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0 Mobile Safari/537.36"


@pytest.mark.asyncio
async def test_device_route_requires_client_secret(client_factory):
    client = client_factory()
    response = await client.post("/auth/api/v1/mobile/challenge", headers={"X-Client-Ident": "wrong"})
    assert response.status_code == 401
    assert response.json()["detail"] == "INVALID_CLIENT"


@pytest.mark.asyncio
@pytest.mark.parametrize("agent", [BROWSER, "curl/8.4.0", "python-httpx/0.27", "Dart/3.13 (dart:io)", ""])
async def test_device_route_refuses_other_agents(client_factory, agent):
    client = client_factory()
    response = await client.post("/auth/api/v1/mobile/challenge", headers={"User-Agent": agent})
    assert response.status_code == 401
    assert response.json()["detail"] == "INVALID_USER_AGENT"


@pytest.mark.asyncio
async def test_device_route_admits_app(client_factory):
    client = client_factory()
    response = await client.post("/auth/api/v1/mobile/challenge")
    assert response.status_code == 200
    assert len(response.json()["challenge"]) == 43


@pytest.mark.asyncio
async def test_verify_client_query_answers_refusal_code(fluid):
    from webfluid.core.context import FluidContext

    def request(headers: dict) -> Request:
        raw = [(key.lower().encode(), value.encode()) for key, value in headers.items()]
        return Request({"type": "http", "method": "GET", "path": "/", "headers": raw, "query_string": b""})

    async def ask(headers: dict):
        with FluidContext(fluid, request(headers)):
            return await events.request("auth_mobile:verify-client", None)

    assert await ask(APP_HEADERS) is None
    assert await ask({**APP_HEADERS, "X-Client-Ident": "nope"}) == "INVALID_CLIENT"
    assert await ask({**APP_HEADERS, "User-Agent": BROWSER}) == "INVALID_USER_AGENT"
