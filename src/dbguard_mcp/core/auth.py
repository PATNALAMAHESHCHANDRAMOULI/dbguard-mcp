from __future__ import annotations

import hmac

from fastmcp.server.auth import AccessToken, TokenVerifier


class ApiKeyTokenVerifier(TokenVerifier):
    """Constant-time Bearer token verifier protecting remote Streamable HTTP MCP endpoints."""

    def __init__(self, api_key: str) -> None:
        super().__init__()
        self._api_key = api_key.strip()

    async def verify_token(self, token: str) -> AccessToken | None:
        """Validate incoming Bearer token using constant-time HMAC comparison."""
        if not token or not self._api_key:
            return None
        if hmac.compare_digest(token, self._api_key):
            return AccessToken(
                token=token,
                client_id="dbguard-api-client",
                scopes=["dbguard:read", "dbguard:write"],
            )
        return None


def build_auth_verifier(api_key: str) -> TokenVerifier | None:
    """Return a TokenVerifier when DBGUARD_API_KEY is configured, else None (local STDIO mode)."""
    cleaned = api_key.strip()
    if not cleaned:
        return None
    return ApiKeyTokenVerifier(cleaned)