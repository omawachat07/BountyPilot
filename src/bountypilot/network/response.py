"""Response model for guarded HTTP requests."""

from dataclasses import dataclass, field


@dataclass
class GuardedResponse:
    """Safely processed HTTP response metadata and bounded body."""

    url: str
    status_code: int
    method: str
    headers: dict[str, str]
    text: str
    content_type: str = ""
    byte_size: int = 0
    response_time_ms: float = 0.0
    content: bytes = b""
    history: list[str] = field(default_factory=list)
    redirect_target: str | None = None
    truncated: bool = False

    @property
    def is_redirect(self) -> bool:
        """Return True if status code indicates a redirect."""
        return self.status_code in (301, 302, 303, 307, 308)

    @property
    def is_success(self) -> bool:
        """Return True if status code is in 200..299."""
        return 200 <= self.status_code < 300
