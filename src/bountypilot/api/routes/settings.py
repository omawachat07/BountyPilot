"""System configuration and active limits route."""

from fastapi import APIRouter, Depends

from bountypilot.api.schemas.settings import SystemSettingsResponse
from bountypilot.api.security import rate_limit_guard

router = APIRouter(prefix="/settings", tags=["Settings"])


@router.get("", response_model=SystemSettingsResponse)
def get_system_settings(_rate_limit: None = Depends(rate_limit_guard)) -> SystemSettingsResponse:
    """Retrieve active system safety controls, HTTP bounds, and redaction patterns."""
    return SystemSettingsResponse()
