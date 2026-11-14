"""Managed Security Toolchain API routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.tools.manager import ToolchainManager

router = APIRouter(
    prefix="/tools", tags=["Managed Security Toolchain"], dependencies=[Depends(rate_limit_guard)]
)


class ToolInstallRequest(BaseModel):
    """Payload to authorize downloading and installing an external tool."""

    confirm: bool = Field(
        ...,
        description="Explicit acknowledgement and confirmation to download external binary from official release source.",
    )


class ToolStatusResponse(BaseModel):
    """Status telemetry for an individual scanner engine."""

    name: str
    display_name: str
    executable_path: str | None = None
    is_installed: bool
    installed_version: str | None = None
    required_version: str
    health_status: str
    last_verification: str | None = None
    installation_source: str
    license: str
    capabilities: list[str]
    notes: str
    dependencies: list[str] = Field(default_factory=list)
    is_native: bool = False


@router.get("", response_model=list[ToolStatusResponse])
def list_managed_tools(
    _analyst: UserResponse = Depends(get_current_analyst),
) -> list[ToolStatusResponse]:
    """
    List all external scanning tools and Native Python Engine.
    Accurately reports real installation status and verified versions.
    """
    manager = ToolchainManager()
    return manager.list_all_tools()  # type: ignore[return-value]


@router.get("/{tool_name}", response_model=ToolStatusResponse)
def get_tool_status(
    tool_name: str,
    _analyst: UserResponse = Depends(get_current_analyst),
) -> ToolStatusResponse:
    """Inspect availability, version, and health of a single tool."""
    manager = ToolchainManager()
    try:
        return manager.get_tool_status(tool_name)  # type: ignore[return-value]
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from None


@router.post("/{tool_name}/preview", response_model=dict[str, Any])
def preview_tool_installation(
    tool_name: str,
    _analyst: UserResponse = Depends(get_current_analyst),
) -> dict[str, Any]:
    """Dry-run preview of installation steps, download URL, and checksums."""
    manager = ToolchainManager()
    try:
        return manager.preview_installation(tool_name)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from None


@router.post("/{tool_name}/install", response_model=dict[str, Any])
def install_tool(
    tool_name: str,
    payload: ToolInstallRequest,
    _analyst: UserResponse = Depends(get_current_analyst),
) -> dict[str, Any]:
    """
    Download and install tool binary into C:\\BountyPilot\\tools after explicit operator confirmation.
    Rejects corrupted downloads and checks SHA-256 integrity.
    """
    manager = ToolchainManager()
    try:
        return manager.install_tool(tool_name, confirm=payload.confirm)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Security verification error: {exc}",
        ) from None
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from None
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Installation failed: {exc}",
        ) from None
