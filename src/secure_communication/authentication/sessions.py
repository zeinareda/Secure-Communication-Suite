
import secrets
import time


# Session configuration
SESSION_LIFETIME = 30 * 60  # 30 minutes
TOKEN_ENTROPY = 32  # 32 random bytes

# In-memory session storage
# Format: token -> (account, expiration_time)
_sessions = {}


class InvalidSessionError(Exception):
    """Raised when a session is missing, invalid, or expired."""
    pass


def issue_session(account: str) -> tuple[str, float]:
    """Create a new session for an authenticated account."""

    if not isinstance(account, str) or not account:
        raise ValueError("Account must be a non-empty string")

    token = secrets.token_urlsafe(TOKEN_ENTROPY)

    expires_at = time.time() + SESSION_LIFETIME

    _sessions[token] = (account, expires_at)

    return token, expires_at


def require_session(token: str) -> str:
    """Validate a session and return its associated account."""

    if not isinstance(token, str) or not token:
        raise InvalidSessionError("Missing session token")

    session = _sessions.get(token)

    if session is None:
        raise InvalidSessionError("Invalid session token")

    account, expires_at = session

    if time.time() >= expires_at:
        _sessions.pop(token, None)
        raise InvalidSessionError("Session has expired")

    return account


def revoke_session(token: str) -> None:
    """Remove a session from memory."""

    _sessions.pop(token, None)
