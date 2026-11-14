"""Security dependencies, authentication guards, tenant isolation, and rate limiting."""

import os
import time
from collections import defaultdict
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status

from bountypilot.api.routes.auth import ACTIVE_SESSIONS
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.core.config import BountyPilotConfig

config = BountyPilotConfig()

# In-memory sliding window rate limiter: ip -> list of timestamps
_RATE_LIMIT_BUCKETS: dict[str, list[float]] = defaultdict(list)


def create_session_token(username: str, role: str = "Lead Application Security Analyst") -> str:
    """Register and return an active session token for an analyst."""
    import secrets

    token = f"bp_sec_{secrets.token_hex(16)}"
    ACTIVE_SESSIONS[token] = UserResponse(
        username=username,
        role=role,
        token=token,
        authenticated=True,
    )
    return token


def rate_limit_guard(request: Request) -> None:
    """Enforce request rate limiting per client IP."""
    if not config.rate_limit_per_minute:
        return

    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    window_start = now - 60.0

    # Clean old timestamps
    timestamps = [t for t in _RATE_LIMIT_BUCKETS[client_ip] if t > window_start]
    if len(timestamps) >= config.rate_limit_per_minute:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please wait before submitting additional requests.",
            headers={"Retry-After": "60"},
        )

    timestamps.append(now)
    _RATE_LIMIT_BUCKETS[client_ip] = timestamps


def get_current_analyst(
    authorization: Annotated[str | None, Header(description="Bearer session token")] = None,
    x_session_token: Annotated[str | None, Header(alias="X-Session-Token")] = None,
) -> UserResponse:
    """
    Retrieve current operator session context.

    In local single-user mode (default), user login and account creation are not required.
    All operations proceed under the local operator session context while strictly preserving
    ScopeGuard boundary checks, target authorizations, and audit trails.
    """
    token = None
    if authorization:
        parts = authorization.split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token = parts[1]
        elif len(parts) == 1:
            token = parts[0]
    elif x_session_token:
        token = x_session_token

    if token and token in ACTIVE_SESSIONS:
        return ACTIVE_SESSIONS[token]

    # In production mode (explicit public deployment flag), require authentication token
    is_prod = os.getenv("BOUNTYPILOT_ENV", "development").lower() == "production"
    if is_prod:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please provide a valid session token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Local single-user mode: seamless local operator identity without login friction
    return UserResponse(
        username="Operator",
        role="Local Operator",
        token="bp_local_session",
        authenticated=True,
    )


def require_admin_analyst(
    analyst: Annotated[UserResponse, Depends(get_current_analyst)],
) -> UserResponse:
    """Verify that current analyst holds administrative authorization."""
    is_prod = os.getenv("BOUNTYPILOT_ENV", "development").lower() == "production"
    if is_prod and "admin" not in analyst.role.lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrative privileges required to access internal diagnostics.",
        )
    return analyst
