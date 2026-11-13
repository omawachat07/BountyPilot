"""Configuration models with enforced conservative limits and hard caps."""

import os

from pydantic import BaseModel, Field, field_validator


class NetworkLimits(BaseModel):
    """Network limits and conservative boundaries."""

    max_requests_per_engagement: int = Field(
        default=100,
        ge=1,
        le=500,
        description="Maximum HTTP requests permitted per assessment run (hard cap 500).",
    )
    requests_per_second: float = Field(
        default=1.0,
        ge=0.1,
        le=5.0,
        description="Target request rate per second (hard cap 5.0).",
    )
    connection_timeout_seconds: float = Field(
        default=5.0,
        ge=1.0,
        le=15.0,
        description="TCP connection timeout in seconds (hard cap 15s).",
    )
    read_timeout_seconds: float = Field(
        default=10.0,
        ge=1.0,
        le=30.0,
        description="Socket read timeout in seconds (hard cap 30s).",
    )
    max_response_bytes: int = Field(
        default=2 * 1024 * 1024,  # 2 MB
        ge=1024,
        le=10 * 1024 * 1024,  # 10 MB
        description="Maximum permitted response body size in bytes (hard cap 10 MB).",
    )
    max_redirects: int = Field(
        default=5,
        ge=0,
        le=10,
        description="Maximum redirect hops followed (hard cap 10).",
    )
    verify_tls: bool = Field(
        default=True,
        description="Enforce TLS certificate verification. Insecure bypass is forbidden.",
    )

    @field_validator("verify_tls")
    @classmethod
    def enforce_verify_tls(cls, v: bool) -> bool:
        if not v:
            raise ValueError(
                "Disabling TLS certificate verification is forbidden by safety policy."
            )
        return True


class CrawlerLimits(BaseModel):
    """Crawler boundaries and pagination controls."""

    max_depth: int = Field(
        default=2,
        ge=0,
        le=5,
        description="Maximum crawl recursion depth from target root (hard cap 5).",
    )
    max_pages: int = Field(
        default=50,
        ge=1,
        le=200,
        description="Maximum unique in-scope pages to index (hard cap 200).",
    )
    max_html_bytes: int = Field(
        default=1024 * 1024,  # 1 MB
        ge=1024,
        le=5 * 1024 * 1024,  # 5 MB
        description="Maximum HTML parse buffer size (hard cap 5 MB).",
    )


class BountyPilotConfig(BaseModel):
    """Global configuration for BountyPilot execution."""

    network: NetworkLimits = Field(default_factory=NetworkLimits)
    crawler: CrawlerLimits = Field(default_factory=CrawlerLimits)
    database_path: str = Field(
        default="bountypilot.db",
        description="Path to SQLite database file.",
    )
    allow_private_network: bool = Field(
        default=False,
        description="Opt-in flag for private/loopback network targets in local lab testing.",
    )
    sentinel_origin: str = Field(
        default="https://bountypilot.sentinel.local",
        description="Harmless sentinel origin used for safe CORS inspection.",
    )
    user_agent: str = Field(
        default="BountyPilot/0.1.0 (Defensive Security Scanner; Authorized Assessment)",
        description="HTTP User-Agent header string.",
    )
    env: str = Field(
        default_factory=lambda: os.getenv("BOUNTYPILOT_ENV", "development").lower(),
        description="Runtime environment mode ('development', 'testing', 'production').",
    )
    allowed_origins: list[str] = Field(
        default_factory=lambda: [
            o.strip()
            for o in os.getenv(
                "BOUNTYPILOT_ALLOWED_ORIGINS",
                "http://127.0.0.1:8000,http://localhost:8000",
            ).split(",")
            if o.strip()
        ],
        description="Allowed CORS origins in production.",
    )
    enable_api_docs: bool = Field(
        default_factory=lambda: (
            os.getenv("BOUNTYPILOT_ENABLE_DOCS", "").lower() in ("true", "1")
            or os.getenv("BOUNTYPILOT_ENV", "development").lower() != "production"
        ),
        description="Whether to expose interactive API docs (/api/docs, /api/redoc, /api/openapi.json).",
    )
    enable_diagnostics_api: bool = Field(
        default_factory=lambda: (
            os.getenv("BOUNTYPILOT_ENABLE_DIAGNOSTICS", "").lower() in ("true", "1")
            or os.getenv("BOUNTYPILOT_ENV", "development").lower() != "production"
        ),
        description="Whether to expose internal diagnostics and live evaluator endpoints.",
    )
    rate_limit_per_minute: int = Field(
        default_factory=lambda: int(os.getenv("BOUNTYPILOT_RATE_LIMIT_PER_MINUTE", "120")),
        ge=10,
        le=1000,
        description="Maximum incoming API requests allowed per client IP per minute.",
    )

    @property
    def is_production(self) -> bool:
        """Return True if running in production mode."""
        return self.env == "production"


_global_config: BountyPilotConfig | None = None


def get_app_config(reload: bool = False) -> BountyPilotConfig:
    """Retrieve or initialize singleton BountyPilot application configuration."""
    global _global_config
    if _global_config is None or reload:
        _global_config = BountyPilotConfig()
    return _global_config
