"""Security regression and public hosting hardening tests for BountyPilot."""

from unittest.mock import patch

from fastapi.testclient import TestClient

from bountypilot.api.app import create_app
from bountypilot.api.security import _RATE_LIMIT_BUCKETS, create_session_token
from bountypilot.engagements.manager import EngagementManager
from bountypilot.evidence.redactor import redact_headers, sanitize_text_snippet
from bountypilot.findings.models import Finding
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


def test_evidence_redaction_secrets_and_paths():
    """Verify Bearer tokens, JWTs, API keys, and server filesystem paths are redacted."""
    raw_snippet = (
        "Error in C:\\Users\\Administrator\\BountyPilot\\secret.py at line 42: "
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c "
        "and api_key='secret12345678' on /home/ubuntu/app/server.js"
    )
    sanitized = sanitize_text_snippet(raw_snippet)
    assert "[REDACTED_PATH]" in sanitized
    assert "C:\\Users" not in sanitized
    assert "/home/ubuntu" not in sanitized
    assert "Bearer [REDACTED]" in sanitized or "[REDACTED_JWT]" in sanitized
    assert "[REDACTED_SECRET]" in sanitized
    assert "secret12345678" not in sanitized

    headers = {
        "Authorization": "Bearer secret_token_xyz",
        "Cookie": "session_id=super_secret; Path=/; Secure; HttpOnly",
        "X-Api-Key": "my-secret-key-12345",
        "Content-Type": "application/json",
    }
    redacted = redact_headers(headers)
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["X-Api-Key"] == "[REDACTED]"
    assert redacted["Cookie"] == "session_id=[REDACTED]; Path=/; Secure; HttpOnly"
    assert redacted["Content-Type"] == "application/json"


def test_production_mode_api_docs_disabled(monkeypatch, tmp_path):
    """Verify OpenAPI, Swagger, and ReDoc are disabled in production."""
    db_file = str(tmp_path / "prod_test.db")
    monkeypatch.setenv("BOUNTYPILOT_ENV", "production")
    monkeypatch.setenv("BOUNTYPILOT_DB", db_file)

    app = create_app()
    client = TestClient(app)

    # In production docs should return 404
    assert client.get("/api/docs").status_code == 404
    assert client.get("/api/redoc").status_code == 404
    assert client.get("/api/openapi.json").status_code == 404


def test_security_response_headers_and_cache_control(monkeypatch, tmp_path):
    """Verify production security headers and no-cache controls on /api/*."""
    db_file = str(tmp_path / "headers_test.db")
    monkeypatch.setenv("BOUNTYPILOT_ENV", "production")
    monkeypatch.setenv("BOUNTYPILOT_DB", db_file)

    app = create_app()
    client = TestClient(app)

    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-XSS-Protection"] == "1; mode=block"
    assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "no-store" in resp.headers["Cache-Control"]
    assert "private" in resp.headers["Cache-Control"]


def test_production_authentication_enforcement(monkeypatch, tmp_path):
    """Verify endpoints reject unauthenticated requests in production with 401."""
    db_file = str(tmp_path / "auth_test.db")
    monkeypatch.setenv("BOUNTYPILOT_ENV", "production")
    monkeypatch.setenv("BOUNTYPILOT_DB", db_file)

    app = create_app()
    client = TestClient(app)

    # Targets endpoint without token in production
    resp = client.get("/api/targets")
    assert resp.status_code == 401
    assert "Authentication required" in resp.json()["detail"]


def test_tenant_isolation_cross_tenant_access_rejected(tmp_path):
    """Verify complete tenant isolation between two distinct customer accounts."""
    db_file = str(tmp_path / "tenants.db")
    db = Database(db_file)
    db.init_schema()
    repo = Repository(db)

    mgr = EngagementManager()
    # 1. Tenant Alice creates an engagement
    eng_alice = mgr.create_engagement(
        name="Alice Target",
        raw_target="https://alice-corp.example.com",
        description="Private scope for Alice Corp",
    )
    eng_alice.owner_id = "alice"
    repo.save_engagement(eng_alice)

    # 2. Add finding to Alice's engagement
    finding_alice = Finding(
        engagement_id=eng_alice.engagement_id,
        rule_id="SEC-001",
        title="Alice Sensitive Exposure",
        description="Internal finding for Alice",
        category="Configuration",
        severity="High",
        confidence="Confirmed",
        affected_urls=["https://alice-corp.example.com/admin"],
        detection_method="Passive Header Inspection",
        reproduction_steps="GET /admin and inspect headers",
        impact="Information disclosure",
        remediation="Restrict access to admin interface",
    )
    repo.save_findings([finding_alice])

    # 3. Tenant Bob creates an engagement
    eng_bob = mgr.create_engagement(
        name="Bob Target",
        raw_target="https://bob-corp.example.com",
        description="Private scope for Bob Corp",
    )
    eng_bob.owner_id = "bob"
    repo.save_engagement(eng_bob)

    # Test repository-level filtering
    alice_engs = repo.list_engagements(owner_id="alice")
    bob_engs = repo.list_engagements(owner_id="bob")
    assert len(alice_engs) == 1
    assert alice_engs[0].name == "Alice Target"
    assert len(bob_engs) == 1
    assert bob_engs[0].name == "Bob Target"

    import pytest

    from bountypilot.core.exceptions import RecordNotFoundError

    # Bob cannot fetch Alice's engagement (raises RecordNotFoundError)
    with pytest.raises(RecordNotFoundError):
        repo.get_engagement(eng_alice.engagement_id, owner_id="bob")

    # Alice cannot fetch Bob's engagement (raises RecordNotFoundError)
    with pytest.raises(RecordNotFoundError):
        repo.get_engagement(eng_bob.engagement_id, owner_id="alice")

    # Test API-level cross-tenant isolation
    with patch("bountypilot.api.database.get_database", return_value=db):
        app = create_app()
        client = TestClient(app)

        token_bob = create_session_token("bob", role="analyst")
        headers_bob = {"Authorization": f"Bearer {token_bob}"}

        # Bob attempts to access Alice's target
        resp = client.get(f"/api/targets/{eng_alice.engagement_id}", headers=headers_bob)
        assert resp.status_code == 404

        # Bob attempts to list Alice's findings
        resp = client.get(
            f"/api/findings?engagement_id={eng_alice.engagement_id}", headers=headers_bob
        )
        assert resp.status_code == 404

        # Bob attempts to get finding detail for Alice's finding
        resp = client.get(f"/api/findings/{finding_alice.finding_id}", headers=headers_bob)
        assert resp.status_code == 404

        # Bob attempts to delete Alice's target
        resp = client.delete(f"/api/targets/{eng_alice.engagement_id}", headers=headers_bob)
        assert resp.status_code == 404

        # Bob lists his own findings - must not see Alice's finding
        resp = client.get("/api/findings", headers=headers_bob)
        assert resp.status_code == 200
        assert len(resp.json()) == 0


def test_rate_limiting_guard():
    """Verify excessive requests trigger rate limiting (429 Too Many Requests)."""
    _RATE_LIMIT_BUCKETS.clear()
    app = create_app()
    client = TestClient(app)

    # Set rate limit to 5 requests per minute for testing
    with patch("bountypilot.api.security.config") as mock_cfg:
        mock_cfg.rate_limit_per_minute = 5

        responses = [client.get("/api/settings") for _ in range(7)]
        status_codes = [r.status_code for r in responses]
        assert 429 in status_codes
        _RATE_LIMIT_BUCKETS.clear()
