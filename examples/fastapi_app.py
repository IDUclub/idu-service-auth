"""FastAPI integration example for idu-service-auth.

Run with environment variables similar to:

    KEYCLOAK_URL=https://keycloak.example.com/auth
    KEYCLOAK_REALM=services
    KEYCLOAK_CLIENT_ID=orders-api
    KEYCLOAK_CLIENT_SECRET=secret
    BILLING_API_URL=https://billing.example.com

The important part is lifecycle ownership: one KeycloakTokenClient is created
for the application process and reused by request handlers. Do not create a new
token client inside each endpoint, otherwise token caching and refresh locking
will not be useful.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import aiohttp
from fastapi import Depends, FastAPI, HTTPException, Request
from idu_service_auth import KeycloakAuthError, KeycloakTokenClient, KeycloakTokenConfig


def build_keycloak_config() -> KeycloakTokenConfig:
    """Build token-client configuration from application environment variables."""

    return KeycloakTokenConfig(
        auth_server_url=os.environ["KEYCLOAK_URL"],
        realm=os.environ["KEYCLOAK_REALM"],
        client_id=os.environ["KEYCLOAK_CLIENT_ID"],
        client_secret=os.environ["KEYCLOAK_CLIENT_SECRET"],
        scope=os.getenv("KEYCLOAK_SCOPE") or None,
        background_refresh=True,
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Create shared HTTP/auth clients for the whole FastAPI application."""

    async with aiohttp.ClientSession() as http:
        async with KeycloakTokenClient(build_keycloak_config(), session=http) as auth:
            # Optional fail-fast: startup fails if Keycloak credentials are wrong
            # or the token endpoint is unavailable.
            await auth.get_access_token()

            app.state.http = http
            app.state.auth = auth
            app.state.billing_url = os.environ["BILLING_API_URL"].rstrip("/")
            yield


app = FastAPI(lifespan=lifespan)


def get_auth(request: Request) -> KeycloakTokenClient:
    """Return the process-wide token client from FastAPI application state."""

    return request.app.state.auth


def get_http(request: Request) -> aiohttp.ClientSession:
    """Return the process-wide aiohttp session from FastAPI application state."""

    return request.app.state.http


@app.get("/orders/{order_id}/invoice")
async def get_invoice(
    order_id: str,
    request: Request,
    auth: KeycloakTokenClient = Depends(get_auth),
    http: aiohttp.ClientSession = Depends(get_http),
) -> dict:
    """Call another internal service with a Machine-to-Machine bearer token."""

    try:
        headers = await auth.get_authorization_headers()
    except KeycloakAuthError as exc:
        raise HTTPException(status_code=503, detail="Auth provider unavailable") from exc

    billing_url = request.app.state.billing_url
    async with http.get(f"{billing_url}/internal/invoices/{order_id}", headers=headers) as response:
        if response.status == 404:
            raise HTTPException(status_code=404, detail="Invoice not found")
        if response.status >= 400:
            raise HTTPException(status_code=502, detail="Billing service error")

        return await response.json()
