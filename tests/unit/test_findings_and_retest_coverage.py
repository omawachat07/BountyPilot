"""Comprehensive unit tests covering findings API and RetestEngine branches."""

from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from bountypilot.api.app import app
from bountypilot.api.database import get_database, get_repository
from bountypilot.api.security import create_session_token
from bountypilot.core.enums import AssessmentStatus, Confidence, FindingStatus, Severity
from bountypilot.core.models import TargetDefinition
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.findings.retest import RetestEngine
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


def test_findings_api_filters_and_crud(tmp_path: pytest.TempPathFactory) -> None:
    db_file = tmp_path / "findings_api.db"
    db = Database(str(db_file))
    repo = Repository(db)

    app.dependency_overrides[get_database] = lambda: db
    app.dependency_overrides[get_repository] = lambda: repo

    client = TestClient(app)
    token = create_session_token(username="Operator")
    headers = {"Authorization": f"Bearer {token}"}

    try:
        tdef = TargetDefinition(
            raw_target="http://127.0.0.1:8000",
            normalized_url="http://127.0.0.1:8000",
            scheme="http",
            hostname="127.0.0.1",
            port=8000,
            path="",
            allow_private_network=True,
        )
        eng = Engagement(
            name="Findings Test Eng",
            description="Testing findings API",
            target_definition=tdef,
            status=AssessmentStatus.COMPLETED,
            owner_id="Operator",
        )
        repo.save_engagement(eng)

        f1 = Finding(
            engagement_id=eng.engagement_id,
            rule_id="RULE-HIGH-XSS",
            title="Reflected XSS Vulnerability",
            description="Parameter q reflected without sanitization",
            category="injection",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            detection_method="active",
            reproduction_steps="GET /?q=<script>",
            impact="Session hijack",
            remediation="Sanitize input",
            heuristic_score=8.0,
            status=FindingStatus.OPEN,
            affected_urls=["http://127.0.0.1:8000/search"],
            evidence_items=[EvidenceItem(url="http://127.0.0.1:8000/search", snippet="<script>")],
        )
        f2 = Finding(
            engagement_id=eng.engagement_id,
            rule_id="RULE-LOW-HEADER",
            title="Missing Server Header",
            description="Server header is suppressed",
            category="headers",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            detection_method="passive",
            reproduction_steps="HEAD /",
            impact="None",
            remediation="None",
            heuristic_score=2.0,
            status=FindingStatus.RESOLVED,
            affected_urls=["http://127.0.0.1:8000/"],
        )
        repo.save_findings([f1, f2])

        # 1. Filter by severity
        r_sev = client.get("/api/findings?severity=high", headers=headers)
        assert r_sev.status_code == 200
        items_sev = r_sev.json()
        assert len(items_sev) == 1
        assert items_sev[0]["title"] == "Reflected XSS Vulnerability"

        # 2. Filter by status
        r_st = client.get("/api/findings?status=resolved", headers=headers)
        assert r_st.status_code == 200
        items_st = r_st.json()
        assert len(items_st) == 1
        assert items_st[0]["title"] == "Missing Server Header"

        # 3. Filter by search
        r_search = client.get("/api/findings?search=XSS", headers=headers)
        assert r_search.status_code == 200
        items_search = r_search.json()
        assert len(items_search) == 1
        assert items_search[0]["title"] == "Reflected XSS Vulnerability"

        # 4. Detail endpoint
        r_detail = client.get(f"/api/findings/{f1.finding_id}", headers=headers)
        assert r_detail.status_code == 200
        assert r_detail.json()["finding_id"] == f1.finding_id

        # 404 for non-existent detail
        r_detail_404 = client.get("/api/findings/non-existent-id", headers=headers)
        assert r_detail_404.status_code == 404

        # 5. Status update (PATCH)
        # Valid update with normalized name
        r_upd = client.patch(
            f"/api/findings/{f1.finding_id}/status",
            json={"status": "resolved", "notes": "Sanitized via DOMPurify"},
            headers=headers,
        )
        assert r_upd.status_code == 200
        assert r_upd.json()["status"] == "Resolved"

        # Valid update with direct enum value
        r_upd2 = client.patch(
            f"/api/findings/{f1.finding_id}/status",
            json={"status": "False Positive", "notes": "Internal parameter"},
            headers=headers,
        )
        assert r_upd2.status_code == 200
        assert r_upd2.json()["status"] == "False Positive"

        # Invalid status returns 422
        r_inv = client.patch(
            f"/api/findings/{f1.finding_id}/status",
            json={"status": "INVALID_STATUS_STRING", "notes": "test"},
            headers=headers,
        )
        assert r_inv.status_code == 422

        # 404 for status update of missing finding
        r_upd_404 = client.patch(
            "/api/findings/missing-finding-id/status",
            json={"status": "open"},
            headers=headers,
        )
        assert r_upd_404.status_code == 404

    finally:
        app.dependency_overrides.clear()
        db.close()


def test_retest_engine_fallbacks_and_errors(tmp_path: pytest.TempPathFactory) -> None:
    db_file = tmp_path / "retest_engine.db"
    db = Database(str(db_file))
    repo = Repository(db)

    try:
        engine = RetestEngine(repo)

        # 1. Non-existent finding raises ValueError
        with pytest.raises(ValueError, match="not found"):
            engine.retest_finding("missing-finding-id")

        # 2. Finding with missing parent engagement raises ValueError
        tdef_dummy = TargetDefinition(
            raw_target="http://127.0.0.1:8000",
            normalized_url="http://127.0.0.1:8000",
            scheme="http",
            hostname="127.0.0.1",
            port=8000,
            path="",
            allow_private_network=True,
        )
        eng_temp = Engagement(
            name="Temp Eng",
            description="desc",
            target_definition=tdef_dummy,
            status=AssessmentStatus.COMPLETED,
            owner_id="Operator",
        )
        repo.save_engagement(eng_temp)

        orphan = Finding(
            engagement_id=eng_temp.engagement_id,
            rule_id="RULE-01",
            title="Orphan Finding",
            description="desc",
            category="cat",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            detection_method="passive",
            reproduction_steps="GET /",
            impact="none",
            remediation="none",
            heuristic_score=1.0,
            status=FindingStatus.OPEN,
        )
        repo.save_findings([orphan])

        real_get = repo.get_engagement
        first_call = True

        def conditional_get_eng(eid: str, *args, **kwargs):
            nonlocal first_call
            if first_call:
                first_call = False
                return real_get(eid, *args, **kwargs)
            return None

        with (
            patch.object(repo, "get_engagement", side_effect=conditional_get_eng),
            pytest.raises(ValueError, match="Parent engagement"),
        ):
            engine.retest_finding(orphan.finding_id)

        # 3. Create engagement for fallback prefix tests
        tdef = TargetDefinition(
            raw_target="http://127.0.0.1:8000",
            normalized_url="http://127.0.0.1:8000",
            scheme="http",
            hostname="127.0.0.1",
            port=8000,
            path="",
            allow_private_network=True,
        )
        eng = Engagement(
            name="Retest Fallback Eng",
            description="Testing fallback analyzer prefixes",
            target_definition=tdef,
            status=AssessmentStatus.COMPLETED,
            owner_id="Operator",
        )
        repo.save_engagement(eng)

        test_prefixes = [
            ("COOKIE_CUSTOM_01", "CookieSecurityAnalyzer"),
            ("CORS_CUSTOM_02", "CorsPolicyAnalyzer"),
            ("DISCLOSURE_CUSTOM_03", "InformationDisclosureAnalyzer"),
            ("FORM_CUSTOM_04", "HtmlFormAnalyzer"),
            ("METHOD_CUSTOM_05", "HttpMethodsAnalyzer"),
            ("DIR_CUSTOM_06", "DirectoryListingAnalyzer"),
            ("CACHE_CUSTOM_07", "CacheBehaviorAnalyzer"),
            ("TLS_CUSTOM_08", "TlsHttpsAnalyzer"),
            ("MIXED_CUSTOM_09", "MixedContentAnalyzer"),
            ("UPGRADE_CUSTOM_10", "HttpUpgradeAnalyzer"),
            ("UNKNOWN_CUSTOM_11", "SecurityHeadersAnalyzer"),
        ]

        for rule_id, _ in test_prefixes:
            f = Finding(
                engagement_id=eng.engagement_id,
                rule_id=rule_id,
                title=f"Test {rule_id}",
                description="desc",
                category="test",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                detection_method="passive",
                reproduction_steps="GET /",
                impact="none",
                remediation="none",
                heuristic_score=1.0,
                status=FindingStatus.OPEN,
                affected_urls=["http://127.0.0.1:8000/"],
            )
            repo.save_findings([f])

            # Mock GuardedHttpClient inside retest_finding
            mock_resp = MagicMock()
            mock_resp.url = "http://127.0.0.1:8000/"
            mock_resp.status_code = 200
            mock_resp.content_type = "text/html"
            mock_resp.byte_size = 100
            mock_resp.headers = {"Content-Type": "text/html"}
            mock_resp.text = "<html><body>Clean</body></html>"
            mock_resp.cookies = {}

            with patch("bountypilot.findings.retest.GuardedHttpClient") as mock_client_cls:
                mock_client = MagicMock()
                mock_client.__enter__.return_value = mock_client
                mock_client.get.return_value = mock_resp
                mock_client_cls.return_value = mock_client

                res = engine.retest_finding(f.finding_id, analyst_note="Test verification")
                assert res.outcome in ("RESOLVED", "PERSISTS")

        # 4. Connection failure returns CANNOT_VERIFY
        f_conn_err = Finding(
            engagement_id=eng.engagement_id,
            rule_id="SEC_HDR_NO_CSP",
            title="Test Connection Error",
            description="desc",
            category="test",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            detection_method="passive",
            reproduction_steps="GET /",
            impact="none",
            remediation="none",
            heuristic_score=1.0,
            status=FindingStatus.OPEN,
            affected_urls=["http://127.0.0.1:8000/"],
        )
        repo.save_findings([f_conn_err])

        with patch("bountypilot.findings.retest.GuardedHttpClient") as mock_client_cls:
            mock_client = MagicMock()
            mock_client.__enter__.return_value = mock_client
            mock_client.get.side_effect = ConnectionError("Target refused connection")
            mock_client_cls.return_value = mock_client

            res_err = engine.retest_finding(f_conn_err.finding_id)
            assert res_err.outcome == "CANNOT_VERIFY"
            assert "Target refused connection" in res_err.new_evidence

    finally:
        db.close()
