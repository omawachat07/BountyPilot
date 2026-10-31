"""Foundation and architecture tests for BountyPilot (M0)."""

import sys

import pytest
from pydantic import ValidationError

import bountypilot
from bountypilot.cli.main import main
from bountypilot.core.config import BountyPilotConfig, CrawlerLimits, NetworkLimits
from bountypilot.core.enums import (
    AssessmentStatus,
    AuditEventType,
    CheckStatus,
    Confidence,
    FindingStatus,
    PermittedMethod,
    Severity,
)
from bountypilot.core.exceptions import (
    BountyPilotError,
    ProhibitedMethodError,
    ScopeError,
    SSRFProtectionError,
)
from bountypilot.core.models import (
    AuditEvent,
    AuthorizationRecord,
    TargetDefinition,
)


def test_package_import_and_metadata() -> None:
    """Verify package import, version, and author metadata."""
    assert bountypilot.__version__ == "0.1.0"
    assert bountypilot.__author__ == "BountyPilot Engineering Team"


def test_python_version_requirement() -> None:
    """Verify runtime environment meets the minimum Python 3.11 requirement."""
    assert sys.version_info >= (3, 11)


def test_default_config_validity() -> None:
    """Verify that default configuration adheres to conservative limits."""
    config = BountyPilotConfig()
    assert config.network.max_requests_per_engagement == 100
    assert config.network.requests_per_second == 1.0
    assert config.network.verify_tls is True
    assert config.crawler.max_depth == 2
    assert config.crawler.max_pages == 50
    assert config.allow_private_network is False


def test_config_hard_caps_enforced() -> None:
    """Verify that configuration limits cannot exceed hard caps."""
    # Exceed max requests per engagement (hard cap 500)
    with pytest.raises(ValidationError):
        NetworkLimits(max_requests_per_engagement=1000)

    # Exceed requests per second (hard cap 5.0)
    with pytest.raises(ValidationError):
        NetworkLimits(requests_per_second=10.0)

    # Exceed crawl depth (hard cap 5)
    with pytest.raises(ValidationError):
        CrawlerLimits(max_depth=10)

    # Exceed max pages (hard cap 200)
    with pytest.raises(ValidationError):
        CrawlerLimits(max_pages=500)


def test_tls_verification_bypass_forbidden() -> None:
    """Verify that disabling TLS verification raises a validation error."""
    with pytest.raises(
        ValidationError, match="Disabling TLS certificate verification is forbidden"
    ):
        NetworkLimits(verify_tls=False)  # type: ignore[arg-type]


def test_core_enums() -> None:
    """Verify enum members and values."""
    assert Severity.CRITICAL.value == "Critical"
    assert Confidence.CONFIRMED.value == "Confirmed"
    assert FindingStatus.OPEN.value == "Open"
    assert AssessmentStatus.PENDING.value == "Pending"
    assert CheckStatus.PASSED.value == "Passed"
    assert PermittedMethod.GET.value == "GET"
    assert AuditEventType.ENGAGEMENT_CREATED.value == "ENGAGEMENT_CREATED"


def test_exception_hierarchy() -> None:
    """Verify custom exception hierarchy and detail capture."""
    err = SSRFProtectionError("Target IP blocked", details={"ip": "169.254.169.254"})
    assert isinstance(err, ScopeError)
    assert isinstance(err, BountyPilotError)
    assert err.details["ip"] == "169.254.169.254"

    net_err = ProhibitedMethodError("POST is forbidden")
    assert isinstance(net_err, BountyPilotError)


def test_core_models() -> None:
    """Verify model instantiation and defaults."""
    target = TargetDefinition(
        raw_target="https://example.com/app",
        normalized_url="https://example.com/app",
        scheme="https",
        hostname="example.com",
        port=443,
        path="/app",
    )
    assert target.hostname == "example.com"
    assert target.allow_subdomains is False

    auth = AuthorizationRecord(
        analyst_name="Jane Doe",
        target_summary="https://example.com",
    )
    assert auth.analyst_name == "Jane Doe"
    assert "explicitly confirm" in auth.assertion_text
    assert auth.acknowledged_at is not None

    event = AuditEvent(
        engagement_id="eng-123",
        event_type=AuditEventType.ENGAGEMENT_CREATED,
        description="Engagement initialized",
    )
    assert event.engagement_id == "eng-123"


def test_cli_version_and_config(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify CLI version and config subcommands."""
    ret_version = main(["version"])
    assert ret_version == 0
    captured = capsys.readouterr()
    assert "BountyPilot v0.1.0" in captured.out
    assert "Safety Policy" in captured.out

    ret_config = main(["config"])
    assert ret_config == 0
    captured_cfg = capsys.readouterr()
    assert "BountyPilot Active Safety Configuration" in captured_cfg.out
    assert "Max Requests/Engagement : 100" in captured_cfg.out

    ret_help = main([])
    assert ret_help == 0
