"""Authentication schemas."""

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    """Analyst authentication payload."""

    username: str = Field(..., description="Analyst username or email", min_length=1)
    password: str = Field(..., description="Analyst password or API key", min_length=1)


class UserResponse(BaseModel):
    """Authenticated user info."""

    username: str
    role: str = "Lead Security Analyst"
    token: str
    authenticated: bool = True
