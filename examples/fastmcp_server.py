"""FastMCP integration example for idu-service-auth.

Run with environment variables similar to:

    KEYCLOAK_URL=https://keycloak.example.com/auth
    KEYCLOAK_REALM=services
    KEYCLOAK_CLIENT_ID=profile-tools
    KEYCLOAK_CLIENT_SECRET=secret
    PROFILE_API_URL=https://profiles.example.com

The example keeps auth and HTTP clients in FastMCP lifespan context so tools can
reuse the same token cache and the same aiohttp connection pool.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from dataclasses import dataclass

import aiohttp
from fastmcp import Context, FastMCP
from idu_service_auth import KeycloakAuthError, KeycloakTokenClient, KeycloakTokenConfig


@dataclass(slots=True)
class Runtime:
    """Shared runtime resources available to FastMCP tools."""

    http: aiohttp.ClientSession
    auth: KeycloakTokenClient
    profile_api_url: str


def build_keycloak_config() -> KeycloakTokenConfig:
    """Build token-client configuration from process environment variables."""

    return KeycloakTokenConfig(
        auth_server_url=os.environ["KEYCLOAK_URL"],
        realm=os.environ["KEYCLOAK_REALM"],
        client_id=os.environ["KEYCLOAK_CLIENT_ID"],
        client_secret=os.environ["KEYCLOAK_CLIENT_SECRET"],
        scope=os.getenv("KEYCLOAK_SCOPE") or None,
        background_refresh=True,
    )


async def lifespan(server: FastMCP) -> AsyncIterator[dict[str, Runtime]]:
    """Create shared resources for the FastMCP server lifecycle."""

    async with aiohttp.ClientSession() as http:
        async with KeycloakTokenClient(build_keycloak_config(), session=http) as auth:
            # Optional fail-fast: the server does not start with broken service
            # account credentials.
            await auth.get_access_token()

            yield {
                "runtime": Runtime(
                    http=http,
                    auth=auth,
                    profile_api_url=os.environ["PROFILE_API_URL"].rstrip("/"),
                ),
            }


mcp = FastMCP("Profile tools", lifespan=lifespan)


@mcp.tool
async def get_user_profile(user_id: str, ctx: Context) -> dict:
    """Fetch a user profile from an internal API using a Keycloak bearer token."""

    runtime = ctx.lifespan_context["runtime"]

    try:
        headers = await runtime.auth.get_authorization_headers()
    except KeycloakAuthError:
        return {"error": "auth provider unavailable"}

    async with runtime.http.get(
        f"{runtime.profile_api_url}/internal/users/{user_id}",
        headers=headers,
    ) as response:
        if response.status == 404:
            return {"found": False}
        if response.status >= 400:
            return {"error": "profile service unavailable", "status": response.status}

        return {"found": True, "profile": await response.json()}


if __name__ == "__main__":
    mcp.run(transport="http", host="0.0.0.0", port=9000)
