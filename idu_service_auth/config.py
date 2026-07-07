from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from urllib.parse import quote


@dataclass(frozen=True, slots=True)
class KeycloakTokenConfig:
    """Configuration for a single Keycloak `client_credentials` token client.

    The object is intentionally immutable so it can be safely shared between
    application startup code, dependency containers, and long-lived client
    instances.

    Args:
        auth_server_url: Base Keycloak URL without the realm suffix. Both modern
            URLs such as ``https://keycloak.example.com`` and legacy URLs such
            as ``https://keycloak.example.com/auth`` are supported.
        realm: Realm name that owns the confidential service client.
        client_id: Keycloak client ID used for Machine-to-Machine requests.
        client_secret: Secret for the confidential client. It is hidden from
            dataclass ``repr`` output.
        scope: Optional OAuth2 scope string to send to the token endpoint.
        extra_token_params: Additional form parameters for installations that
            require vendor-specific token endpoint options.
        request_timeout_seconds: Total timeout for token endpoint requests.
        refresh_before_expiry_seconds: Preferred refresh margin. The client
            caps the effective margin to 20 percent of the token TTL so short
            lived tokens do not enter an immediate refresh loop.
        background_refresh: Whether :class:`KeycloakTokenClient` should start a
            refresh task automatically when entering its async context manager.

    Raises:
        ValueError: If required string fields are empty or timeout/refresh
            values are outside their supported ranges.
    """

    auth_server_url: str
    realm: str
    client_id: str
    client_secret: str = field(repr=False)
    scope: str | None = None
    extra_token_params: Mapping[str, str] = field(default_factory=dict)
    request_timeout_seconds: float = 10.0
    refresh_before_expiry_seconds: float = 30.0
    background_refresh: bool = False

    def __post_init__(self) -> None:
        auth_server_url = self.auth_server_url.strip().rstrip("/")
        realm = self.realm.strip().strip("/")
        client_id = self.client_id.strip()

        if not auth_server_url:
            raise ValueError("auth_server_url must not be empty.")
        if not realm:
            raise ValueError("realm must not be empty.")
        if not client_id:
            raise ValueError("client_id must not be empty.")
        if not self.client_secret:
            raise ValueError("client_secret must not be empty.")
        if self.request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be positive.")
        if self.refresh_before_expiry_seconds < 0:
            raise ValueError("refresh_before_expiry_seconds must not be negative.")

        object.__setattr__(self, "auth_server_url", auth_server_url)
        object.__setattr__(self, "realm", realm)
        object.__setattr__(self, "client_id", client_id)
        object.__setattr__(
            self, "extra_token_params", MappingProxyType(dict(self.extra_token_params))
        )

    @property
    def token_url(self) -> str:
        """Return the Keycloak OpenID Connect token endpoint URL.

        The base URL is normalized by removing trailing slashes, while any
        meaningful path segment such as ``/auth`` is preserved.
        """

        encoded_realm = quote(self.realm, safe="")
        return f"{self.auth_server_url}/realms/{encoded_realm}/protocol/openid-connect/token"
