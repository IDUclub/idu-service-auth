from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class AccessToken:
    """Cached Keycloak access token with monotonic-clock expiry metadata.

    The model stores the raw access token and timing values derived at the
    moment the token response is accepted. ``obtained_at`` and ``expires_at``
    use ``time.monotonic()`` values rather than wall-clock timestamps, making
    refresh decisions robust against system time changes.

    Args:
        access_token: Raw bearer token returned by Keycloak. It is hidden from
            dataclass ``repr`` output to avoid accidental logging.
        token_type: Token type from the token endpoint response. Keycloak
            normally returns ``Bearer``.
        expires_in: Token lifetime in seconds.
        obtained_at: Monotonic timestamp when the token was accepted.
        expires_at: Monotonic timestamp when the token expires.
        scope: Optional scope returned by Keycloak.
    """

    access_token: str = field(repr=False)
    token_type: str
    expires_in: float
    obtained_at: float
    expires_at: float
    scope: str | None = None

    @property
    def authorization_header(self) -> str:
        """Return the value for an HTTP ``Authorization`` header."""

        return f"{self.token_type} {self.access_token}"

    def refresh_margin(self, refresh_before_expiry_seconds: float) -> float:
        """Return the effective refresh margin for this token.

        The configured margin is capped to 20 percent of the token lifetime.
        Without this cap, very short-lived tokens could be considered stale
        immediately after being obtained.
        """

        return min(refresh_before_expiry_seconds, self.expires_in * 0.2)

    def needs_refresh(self, *, now: float, refresh_before_expiry_seconds: float) -> bool:
        """Return whether the token should be refreshed at ``now``."""

        return now >= self.expires_at - self.refresh_margin(refresh_before_expiry_seconds)

    def is_expired(self, *, now: float) -> bool:
        """Return whether the token is expired at ``now``."""

        return now >= self.expires_at
