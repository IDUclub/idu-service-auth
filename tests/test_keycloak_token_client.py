from __future__ import annotations

import asyncio
import base64
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any

import aiohttp
import pytest
from aiohttp import web

import idu_service_auth.client as client_module
from idu_service_auth import (
    KeycloakTokenClient,
    KeycloakTokenConfig,
    TokenClientClosedError,
    TokenRequestError,
    TokenResponseError,
)


class TokenEndpoint:
    def __init__(self, responses: list[Any], *, delay_seconds: float = 0.0) -> None:
        self.responses = deque(responses)
        self.delay_seconds = delay_seconds
        self.calls: list[dict[str, Any]] = []

    async def handle(self, request: web.Request) -> web.Response:
        if self.delay_seconds:
            await asyncio.sleep(self.delay_seconds)

        data = await request.post()
        self.calls.append(
            {
                "auth": request.headers.get("Authorization"),
                "data": dict(data),
                "path": request.path,
            },
        )

        response = self.responses.popleft()
        if callable(response):
            response = response()
            if isinstance(response, Awaitable):
                response = await response

        if isinstance(response, web.Response):
            return response
        return web.json_response(response)


async def start_token_server(
    endpoint: TokenEndpoint,
) -> tuple[str, Callable[[], Awaitable[None]]]:
    app = web.Application()
    app.router.add_post("/auth/realms/test/protocol/openid-connect/token", endpoint.handle)
    app.router.add_post("/realms/test/protocol/openid-connect/token", endpoint.handle)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()

    sockets = site._server.sockets  # type: ignore[union-attr]
    port = sockets[0].getsockname()[1]

    async def cleanup() -> None:
        await runner.cleanup()

    return f"http://127.0.0.1:{port}/auth", cleanup


def make_config(base_url: str, **overrides: Any) -> KeycloakTokenConfig:
    values = {
        "auth_server_url": base_url,
        "realm": "test",
        "client_id": "service-a",
        "client_secret": "secret",
    }
    values.update(overrides)
    return KeycloakTokenConfig(**values)


def decode_basic_auth(header: str | None) -> tuple[str, str]:
    assert header is not None
    scheme, encoded = header.split(" ", 1)
    assert scheme == "Basic"
    raw = base64.b64decode(encoded).decode()
    client_id, client_secret = raw.split(":", 1)
    return client_id, client_secret


@pytest.mark.asyncio
async def test_successful_client_credentials_request_uses_basic_auth_and_form_data() -> None:
    endpoint = TokenEndpoint(
        [
            {
                "access_token": "token-1",
                "expires_in": 60,
                "token_type": "Bearer",
                "scope": "read write",
            }
        ],
    )
    base_url, cleanup = await start_token_server(endpoint)

    try:
        config = make_config(
            base_url,
            scope="read write",
            extra_token_params={"audience": "api", "grant_type": "ignored"},
        )

        async with KeycloakTokenClient(config) as client:
            token = await client.get_access_token()
            headers = await client.get_authorization_headers()

        assert token == "token-1"
        assert headers == {"Authorization": "Bearer token-1"}
        assert len(endpoint.calls) == 1
        assert endpoint.calls[0]["path"] == "/auth/realms/test/protocol/openid-connect/token"
        assert decode_basic_auth(endpoint.calls[0]["auth"]) == ("service-a", "secret")
        assert endpoint.calls[0]["data"] == {
            "grant_type": "client_credentials",
            "scope": "read write",
            "audience": "api",
        }
    finally:
        await cleanup()


@pytest.mark.asyncio
async def test_access_token_is_cached_until_refresh_is_needed() -> None:
    endpoint = TokenEndpoint([{"access_token": "token-1", "expires_in": 60}])
    base_url, cleanup = await start_token_server(endpoint)

    try:
        async with KeycloakTokenClient(make_config(base_url)) as client:
            assert await client.get_access_token() == "token-1"
            assert await client.get_access_token() == "token-1"

        assert len(endpoint.calls) == 1
    finally:
        await cleanup()


@pytest.mark.asyncio
async def test_lazy_refresh_before_expiry_and_force_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 1000.0
    monkeypatch.setattr(client_module, "monotonic", lambda: now)

    endpoint = TokenEndpoint(
        [
            {"access_token": "token-1", "expires_in": 100},
            {"access_token": "token-2", "expires_in": 100},
            {"access_token": "token-3", "expires_in": 100},
        ],
    )
    base_url, cleanup = await start_token_server(endpoint)

    try:
        async with KeycloakTokenClient(
            make_config(base_url, refresh_before_expiry_seconds=30)
        ) as client:
            assert await client.get_access_token() == "token-1"

            now = 1079.0
            assert await client.get_access_token() == "token-1"

            now = 1081.0
            assert await client.get_access_token() == "token-2"

            assert await client.get_access_token(force_refresh=True) == "token-3"

        assert len(endpoint.calls) == 3
    finally:
        await cleanup()


@pytest.mark.asyncio
async def test_concurrent_refresh_uses_single_token_request() -> None:
    endpoint = TokenEndpoint([{"access_token": "token-1", "expires_in": 60}], delay_seconds=0.05)
    base_url, cleanup = await start_token_server(endpoint)

    try:
        async with KeycloakTokenClient(make_config(base_url)) as client:
            tokens = await asyncio.gather(*(client.get_access_token() for _ in range(20)))

        assert tokens == ["token-1"] * 20
        assert len(endpoint.calls) == 1
    finally:
        await cleanup()


@pytest.mark.asyncio
async def test_lazy_refresh_returns_existing_token_when_refresh_fails_but_token_is_valid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 1000.0
    monkeypatch.setattr(client_module, "monotonic", lambda: now)

    endpoint = TokenEndpoint(
        [
            {"access_token": "token-1", "expires_in": 100},
            web.json_response({"error": "temporarily_unavailable"}, status=503),
        ],
    )
    base_url, cleanup = await start_token_server(endpoint)

    try:
        async with KeycloakTokenClient(
            make_config(base_url, refresh_before_expiry_seconds=30)
        ) as client:
            assert await client.get_access_token() == "token-1"

            now = 1081.0
            assert await client.get_access_token() == "token-1"

        assert len(endpoint.calls) == 2
    finally:
        await cleanup()


@pytest.mark.asyncio
async def test_lazy_refresh_raises_when_token_is_expired_and_refresh_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 1000.0
    monkeypatch.setattr(client_module, "monotonic", lambda: now)

    endpoint = TokenEndpoint(
        [
            {"access_token": "token-1", "expires_in": 100},
            web.json_response({"error": "temporarily_unavailable"}, status=503),
        ],
    )
    base_url, cleanup = await start_token_server(endpoint)

    try:
        async with KeycloakTokenClient(
            make_config(base_url, refresh_before_expiry_seconds=30)
        ) as client:
            assert await client.get_access_token() == "token-1"

            now = 1101.0
            with pytest.raises(TokenResponseError):
                await client.get_access_token()
    finally:
        await cleanup()


@pytest.mark.asyncio
async def test_lazy_refresh_does_not_return_token_that_expires_during_failed_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 1000.0
    monkeypatch.setattr(client_module, "monotonic", lambda: now)

    def fail_after_token_expires() -> web.Response:
        nonlocal now
        now = 1101.0
        return web.json_response({"error": "temporarily_unavailable"}, status=503)

    endpoint = TokenEndpoint(
        [
            {"access_token": "token-1", "expires_in": 100},
            fail_after_token_expires,
        ],
    )
    base_url, cleanup = await start_token_server(endpoint)

    try:
        async with KeycloakTokenClient(
            make_config(base_url, refresh_before_expiry_seconds=30)
        ) as client:
            assert await client.get_access_token() == "token-1"

            now = 1081.0
            with pytest.raises(TokenResponseError):
                await client.get_access_token()
    finally:
        await cleanup()


@pytest.mark.asyncio
async def test_background_refresh_updates_token_and_retries_after_error() -> None:
    endpoint = TokenEndpoint(
        [
            {"access_token": "token-1", "expires_in": 0.2},
            web.json_response({"error": "temporarily_unavailable"}, status=503),
            {"access_token": "token-2", "expires_in": 60},
        ],
    )
    base_url, cleanup = await start_token_server(endpoint)

    try:
        client = KeycloakTokenClient(make_config(base_url, background_refresh=True))
        client._BACKGROUND_RETRY_DELAYS_SECONDS = (0.01,)

        async with client:
            await wait_until(lambda: len(endpoint.calls) >= 1)
            assert await client.get_access_token() == "token-1"

            await wait_until(lambda: len(endpoint.calls) >= 3)
            assert await client.get_access_token() == "token-2"
    finally:
        await cleanup()


@pytest.mark.asyncio
async def test_response_validation_errors() -> None:
    endpoint = TokenEndpoint(
        [
            web.Response(text="not-json", status=200),
            {"expires_in": 60},
            {"access_token": "token-1"},
        ],
    )
    base_url, cleanup = await start_token_server(endpoint)

    try:
        async with KeycloakTokenClient(make_config(base_url)) as client:
            with pytest.raises(TokenResponseError, match="not valid JSON"):
                await client.get_access_token(force_refresh=True)

            with pytest.raises(TokenResponseError, match="access_token"):
                await client.get_access_token(force_refresh=True)

            with pytest.raises(TokenResponseError, match="expires_in"):
                await client.get_access_token(force_refresh=True)
    finally:
        await cleanup()


@pytest.mark.asyncio
async def test_network_errors_are_wrapped() -> None:
    config = make_config("http://127.0.0.1:1", request_timeout_seconds=0.1)

    async with KeycloakTokenClient(config) as client:
        with pytest.raises(TokenRequestError):
            await client.get_access_token()


@pytest.mark.asyncio
async def test_external_session_is_not_closed_by_client() -> None:
    endpoint = TokenEndpoint([{"access_token": "token-1", "expires_in": 60}])
    base_url, cleanup = await start_token_server(endpoint)

    try:
        async with aiohttp.ClientSession() as session:
            async with KeycloakTokenClient(make_config(base_url), session=session) as client:
                assert await client.get_access_token() == "token-1"

            assert not session.closed
    finally:
        await cleanup()


@pytest.mark.asyncio
async def test_internal_session_is_closed_by_client_and_rejects_later_calls() -> None:
    endpoint = TokenEndpoint([{"access_token": "token-1", "expires_in": 60}])
    base_url, cleanup = await start_token_server(endpoint)

    try:
        client = KeycloakTokenClient(make_config(base_url))
        async with client:
            assert await client.get_access_token() == "token-1"
            session = client._session

        assert session is not None
        assert session.closed
        with pytest.raises(TokenClientClosedError):
            await client.get_access_token()
    finally:
        await cleanup()


async def wait_until(predicate: Callable[[], bool], *, timeout_seconds: float = 1.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout_seconds
    while asyncio.get_running_loop().time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition was not reached before timeout")
