"""Async Keycloak token client implementation.

The module contains the runtime client used by services to obtain and cache
Keycloak access tokens for the OAuth2 ``client_credentials`` grant. It is
deliberately framework-agnostic: web frameworks, MCP servers, workers, and
agents can all own their application lifecycle and call this client directly.
"""

from __future__ import annotations

import asyncio
import json
from contextlib import suppress
from time import monotonic
from typing import Any

import aiohttp

from idu_service_auth.config import KeycloakTokenConfig
from idu_service_auth.errors import (
    KeycloakAuthError,
    TokenClientClosedError,
    TokenRequestError,
    TokenResponseError,
)
from idu_service_auth.token import AccessToken


class KeycloakTokenClient:
    """Asynchronous token client for one Keycloak confidential client.

    The client is designed to be created once per service client and kept for
    the whole application lifecycle. It caches the most recent access token,
    refreshes it lazily before expiry, and optionally runs a background refresh
    loop for long-running processes.

    Token refresh is concurrency-safe. If many coroutines request a token at the
    same time while the cache is empty or stale, only one HTTP request is sent
    to Keycloak and the remaining coroutines wait for that result.

    Args:
        config: Immutable Keycloak token configuration.
        session: Optional externally owned ``aiohttp.ClientSession``. When a
            session is provided, the client never closes it. When omitted, the
            client creates an internal session and closes it from ``aclose`` or
            the async context manager.

    Raises:
        TokenClientClosedError: If a public operation is attempted after the
            client has been closed.
        TokenRequestError: If the token endpoint request cannot be completed.
        TokenResponseError: If Keycloak returns an error response or an invalid
            token payload.
    """

    _BACKGROUND_RETRY_DELAYS_SECONDS = (1.0, 2.0, 5.0, 10.0, 30.0)

    def __init__(
        self,
        config: KeycloakTokenConfig,
        *,
        session: aiohttp.ClientSession | None = None,
    ) -> None:
        """Initialize the client without performing network I/O.

        The constructor does not create an ``aiohttp`` session and does not
        start background refresh. Those actions happen when entering the async
        context manager, calling a token method, or explicitly starting
        background refresh.
        """

        self._config = config
        self._session = session
        self._owns_session = session is None
        self._token: AccessToken | None = None
        self._refresh_lock = asyncio.Lock()
        self._background_task: asyncio.Task[None] | None = None
        self._closed = False

    async def __aenter__(self) -> KeycloakTokenClient:
        """Enter the client lifecycle and optionally start background refresh.

        If ``config.background_refresh`` is true, the background task is started
        here rather than in ``__init__`` so task creation always happens inside
        a running event loop.
        """

        await self._ensure_session()
        if self._config.background_refresh:
            await self.start_background_refresh()
        return self

    async def __aexit__(self, exc_type: object, exc: object, traceback: object) -> None:
        """Close the client lifecycle when leaving an async context manager."""

        await self.aclose()

    @property
    def config(self) -> KeycloakTokenConfig:
        """Return the immutable configuration used by this client."""

        return self._config

    @property
    def token(self) -> AccessToken | None:
        """Return the currently cached token, if one has been obtained.

        The returned object is immutable and safe to inspect. Callers should not
        use this property as their primary integration point; prefer
        ``get_access_token`` or ``get_authorization_headers`` so refresh
        decisions remain centralized in the client.
        """

        return self._token

    async def get_access_token(self, *, force_refresh: bool = False) -> str:
        """Return a valid access token string.

        Args:
            force_refresh: When true, bypass the cache and request a new token
                from Keycloak. The previous cached token is not returned as a
                fallback for forced refresh failures.

        Returns:
            Raw access token suitable for a bearer authorization header.
        """

        token = await self._get_token(force_refresh=force_refresh)
        return token.access_token

    async def get_authorization_header(self, *, force_refresh: bool = False) -> str:
        """Return the value for an HTTP ``Authorization`` header.

        Args:
            force_refresh: When true, force a new token request before building
                the header.

        Returns:
            Header value in the form ``"<token_type> <access_token>"``.
        """

        token = await self._get_token(force_refresh=force_refresh)
        return token.authorization_header

    async def get_authorization_headers(self, *, force_refresh: bool = False) -> dict[str, str]:
        """Return an HTTP headers dictionary containing authorization.

        This convenience method is intended for outgoing HTTP clients that
        accept a mapping of headers.
        """

        return {"Authorization": await self.get_authorization_header(force_refresh=force_refresh)}

    async def refresh(self) -> AccessToken:
        """Request a new token from Keycloak and replace the cached token.

        Unlike lazy token retrieval, this method always calls the token endpoint.
        It is still protected by the refresh lock, so concurrent refresh calls
        are serialized.
        """

        self._ensure_open()
        async with self._refresh_lock:
            return await self._request_token()

    async def start_background_refresh(self) -> None:
        """Start the optional background refresh loop.

        The method is idempotent: calling it while the loop is already running
        does nothing. The first loop iteration refreshes immediately when no
        token is cached.
        """

        self._ensure_open()
        await self._ensure_session()

        if self._background_task is not None and not self._background_task.done():
            return

        self._background_task = asyncio.create_task(
            self._run_background_refresh(),
            name="keycloak-token-refresh",
        )

    async def stop_background_refresh(self) -> None:
        """Stop the background refresh loop if it is running."""

        task = self._background_task
        self._background_task = None
        if task is None or task.done():
            return

        task.cancel()
        with suppress(asyncio.CancelledError):
            await task

    async def aclose(self) -> None:
        """Close the client, stop background work, and release owned resources.

        Closing is idempotent. Externally supplied ``aiohttp`` sessions are left
        open because their lifecycle belongs to the caller.
        """

        if self._closed:
            return

        await self.stop_background_refresh()
        if self._owns_session and self._session is not None and not self._session.closed:
            await self._session.close()
        self._closed = True

    async def _get_token(self, *, force_refresh: bool) -> AccessToken:
        self._ensure_open()

        now = monotonic()
        token = self._token
        if (
            not force_refresh
            and token is not None
            and not token.needs_refresh(
                now=now,
                refresh_before_expiry_seconds=self._config.refresh_before_expiry_seconds,
            )
        ):
            return token

        async with self._refresh_lock:
            now = monotonic()
            token = self._token
            if (
                not force_refresh
                and token is not None
                and not token.needs_refresh(
                    now=now,
                    refresh_before_expiry_seconds=self._config.refresh_before_expiry_seconds,
                )
            ):
                return token

            try:
                return await self._request_token()
            except KeycloakAuthError:
                fallback = self._token
                if (
                    not force_refresh
                    and fallback is not None
                    and not fallback.is_expired(now=monotonic())
                ):
                    return fallback
                raise

    async def _request_token(self) -> AccessToken:
        session = await self._ensure_session()
        data = self._build_token_request_data()
        timeout = aiohttp.ClientTimeout(total=self._config.request_timeout_seconds)

        try:
            async with session.post(
                self._config.token_url,
                data=data,
                headers={
                    "Accept": "application/json",
                    "Authorization": aiohttp.encode_basic_auth(
                        self._config.client_id,
                        self._config.client_secret,
                    ),
                },
                timeout=timeout,
            ) as response:
                response_text = await response.text()
                if response.status >= 400:
                    raise TokenResponseError(
                        self._format_error_response(response.status, response_text),
                        status_code=response.status,
                    )

                payload = self._decode_token_response(response_text, response.status)
        except TokenResponseError:
            raise
        except (TimeoutError, aiohttp.ClientError) as exc:
            raise TokenRequestError(f"Failed to request Keycloak token: {exc}") from exc

        token = self._build_access_token(payload)
        self._token = token
        return token

    def _build_token_request_data(self) -> dict[str, str]:
        data = dict(self._config.extra_token_params)
        data["grant_type"] = "client_credentials"
        if self._config.scope:
            data["scope"] = self._config.scope
        return data

    def _decode_token_response(self, response_text: str, status_code: int) -> dict[str, Any]:
        try:
            payload = json.loads(response_text)
        except json.JSONDecodeError as exc:
            raise TokenResponseError(
                "Keycloak token response is not valid JSON.",
                status_code=status_code,
            ) from exc

        if not isinstance(payload, dict):
            raise TokenResponseError(
                "Keycloak token response must be a JSON object.",
                status_code=status_code,
            )
        return payload

    def _build_access_token(self, payload: dict[str, Any]) -> AccessToken:
        access_token = payload.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise TokenResponseError("Keycloak token response does not contain access_token.")

        expires_in = payload.get("expires_in")
        if not isinstance(expires_in, int | float) or expires_in <= 0:
            raise TokenResponseError("Keycloak token response does not contain valid expires_in.")

        token_type = payload.get("token_type", "Bearer")
        if not isinstance(token_type, str) or not token_type:
            token_type = "Bearer"

        scope = payload.get("scope")
        if not isinstance(scope, str):
            scope = None

        obtained_at = monotonic()
        return AccessToken(
            access_token=access_token,
            token_type=token_type,
            expires_in=float(expires_in),
            obtained_at=obtained_at,
            expires_at=obtained_at + float(expires_in),
            scope=scope,
        )

    async def _run_background_refresh(self) -> None:
        retry_index = 0

        while True:
            delay = self._seconds_until_refresh()
            if delay > 0:
                await asyncio.sleep(delay)

            try:
                await self.refresh()
                retry_index = 0
            except asyncio.CancelledError:
                raise
            except KeycloakAuthError:
                retry_delay = self._BACKGROUND_RETRY_DELAYS_SECONDS[
                    min(retry_index, len(self._BACKGROUND_RETRY_DELAYS_SECONDS) - 1)
                ]
                retry_index += 1
                await asyncio.sleep(retry_delay)

    def _seconds_until_refresh(self) -> float:
        token = self._token
        if token is None:
            return 0.0

        now = monotonic()
        return max(
            0.0,
            token.expires_at
            - token.refresh_margin(self._config.refresh_before_expiry_seconds)
            - now,
        )

    async def _ensure_session(self) -> aiohttp.ClientSession:
        self._ensure_open()

        if self._session is None:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self._config.request_timeout_seconds),
            )

        if self._session.closed:
            raise TokenClientClosedError("The aiohttp session is closed.")

        return self._session

    def _ensure_open(self) -> None:
        if self._closed:
            raise TokenClientClosedError("The Keycloak token client is closed.")

    @staticmethod
    def _format_error_response(status_code: int, response_text: str) -> str:
        text = response_text.strip()
        if len(text) > 500:
            text = f"{text[:500]}..."
        if not text:
            text = "<empty response body>"
        return f"Keycloak token endpoint returned HTTP {status_code}: {text}"
