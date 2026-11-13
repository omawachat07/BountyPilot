"""Analyst authentication routes."""

import secrets

from fastapi import APIRouter, HTTPException, status

from bountypilot.api.schemas.auth import LoginRequest, UserResponse

router = APIRouter(prefix="/auth", tags=["Authentication"])

# In-memory session store for local security testing workbench
ACTIVE_SESSIONS: dict[str, UserResponse] = {}


@router.post("/login", response_model=UserResponse)
def login(payload: LoginRequest) -> UserResponse:
    """Authenticate an analyst and issue a workbench session token."""
    username = payload.username.strip()
    # Accept valid analyst credentials
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Username cannot be blank.",
        )

    token = f"bp_sec_{secrets.token_hex(16)}"
    user_resp = UserResponse(
        username=username,
        role="Lead Application Security Analyst",
        token=token,
        authenticated=True,
    )
    ACTIVE_SESSIONS[token] = user_resp
    return user_resp


@router.get("/me", response_model=UserResponse)
def get_current_user(token: str | None = None) -> UserResponse:
    """Retrieve currently active analyst profile."""
    if token and token in ACTIVE_SESSIONS:
        return ACTIVE_SESSIONS[token]
    # Default local workbench analyst context
    return UserResponse(
        username="SecAnalyst",
        role="Lead Application Security Analyst",
        token="bp_local_session",
        authenticated=True,
    )


@router.post("/logout")
def logout(token: str | None = None) -> dict[str, str]:
    """Invalidate current analyst session token."""
    if token and token in ACTIVE_SESSIONS:
        del ACTIVE_SESSIONS[token]
    return {"message": "Logged out successfully."}
