"""Public API for asynchronous service authentication with Keycloak.

The package exposes a small framework-independent client for services that need
Machine-to-Machine access tokens from Keycloak. Applications are expected to
load configuration themselves and then create one :class:`KeycloakTokenClient`
per Keycloak confidential client.
"""

from idu_service_auth.client import KeycloakTokenClient
from idu_service_auth.config import KeycloakTokenConfig
from idu_service_auth.errors import (
    KeycloakAuthError,
    TokenClientClosedError,
    TokenRequestError,
    TokenResponseError,
)
from idu_service_auth.token import AccessToken

__all__ = [
    "AccessToken",
    "KeycloakAuthError",
    "KeycloakTokenClient",
    "KeycloakTokenConfig",
    "TokenClientClosedError",
    "TokenRequestError",
    "TokenResponseError",
]
