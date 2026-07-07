class KeycloakAuthError(Exception):
    """Base exception for all errors raised by ``idu-service-auth``.

    Catch this error when the caller wants to handle all library-level
    authentication failures in the same way while still allowing unrelated
    application exceptions to propagate.
    """


class TokenRequestError(KeycloakAuthError):
    """Raised when the token endpoint request cannot be completed.

    Typical causes are network failures, DNS failures, connection errors, and
    request timeouts. The exception is raised before a valid Keycloak response
    payload can be processed.
    """


class TokenResponseError(KeycloakAuthError):
    """Raised when Keycloak returns an unsuccessful or invalid token response.

    This covers HTTP error statuses, invalid JSON, missing ``access_token``,
    missing or invalid ``expires_in``, and any other response shape that cannot
    produce a usable cached token.
    """

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class TokenClientClosedError(KeycloakAuthError):
    """Raised when an operation is attempted on a closed token client.

    A closed client cannot create new sessions, refresh tokens, or return
    authorization headers. Create a new client instance for a new lifecycle.
    """
