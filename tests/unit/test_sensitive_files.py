"""Unit tests for SensitiveFilesAnalyzer (Phase 3)."""

from bountypilot.analyzers.sensitive_files import SENSITIVE_PATH_DEFINITIONS, SensitiveFilesAnalyzer
from bountypilot.core.enums import Confidence, Severity
from bountypilot.network.response import GuardedResponse


def _make_response(
    url: str, text: str, content_type: str = "text/plain", status_code: int = 200
) -> GuardedResponse:
    return GuardedResponse(
        url=url,
        status_code=status_code,
        method="GET",
        headers={"content-type": content_type},
        text=text,
        content_type=content_type,
        byte_size=len(text.encode("utf-8")),
        response_time_ms=10.0,
    )


def test_git_head_detection_valid() -> None:
    analyzer = SensitiveFilesAnalyzer()
    defn = next(d for d in SENSITIVE_PATH_DEFINITIONS if d["rule_id"] == "SENSITIVE_GIT_EXPOSED")

    # Real git HEAD content
    resp = _make_response(
        url="https://target.local/.git/HEAD",
        status_code=200,
        content_type="text/plain",
        text="ref: refs/heads/main\n",
    )
    is_vuln, snippet = analyzer.verify_response_signature(defn, resp)
    assert is_vuln is True
    assert "ref: refs/heads/main" in snippet


def test_git_head_spa_fallback_rejection() -> None:
    analyzer = SensitiveFilesAnalyzer()
    defn = next(d for d in SENSITIVE_PATH_DEFINITIONS if d["rule_id"] == "SENSITIVE_GIT_EXPOSED")

    # SPA catch-all 200 containing HTML
    resp = _make_response(
        url="https://target.local/.git/HEAD",
        status_code=200,
        content_type="text/html; charset=utf-8",
        text="<!DOCTYPE html><html><head><title>App</title></head><body><app-root></app-root></body></html>",
    )
    is_vuln, snippet = analyzer.verify_response_signature(defn, resp)
    assert is_vuln is False
    assert snippet == ""


def test_env_file_detection() -> None:
    analyzer = SensitiveFilesAnalyzer()
    defn = next(d for d in SENSITIVE_PATH_DEFINITIONS if d["rule_id"] == "SENSITIVE_ENV_EXPOSED")

    resp = _make_response(
        url="https://target.local/.env",
        status_code=200,
        content_type="text/plain",
        text="# Configuration\nAPP_ENV=production\nDB_PASSWORD=SuperSecretPass123!\nPORT=3306\n",
    )
    is_vuln, snippet = analyzer.verify_response_signature(defn, resp)
    assert is_vuln is True
    assert "APP_ENV" in snippet or "DB_PASSWORD" in snippet


def test_backup_sql_detection() -> None:
    analyzer = SensitiveFilesAnalyzer()
    defn = next(d for d in SENSITIVE_PATH_DEFINITIONS if d["rule_id"] == "SENSITIVE_BACKUP_EXPOSED")

    resp = _make_response(
        url="https://target.local/backup.sql",
        status_code=200,
        content_type="application/sql",
        text="-- MySQL dump 10.13  Distrib 8.0.28\nCREATE TABLE users (id INT, email VARCHAR(255));\n",
    )
    is_vuln, snippet = analyzer.verify_response_signature(defn, resp)
    assert is_vuln is True
    assert "MySQL dump" in snippet or "CREATE TABLE" in snippet


def test_robots_txt_disclosure() -> None:
    analyzer = SensitiveFilesAnalyzer()
    defn = next(
        d for d in SENSITIVE_PATH_DEFINITIONS if d["rule_id"] == "INFO_ROBOTS_TXT_DISCLOSURE"
    )

    resp = _make_response(
        url="https://target.local/robots.txt",
        status_code=200,
        content_type="text/plain",
        text="User-agent: *\nDisallow: /admin\nDisallow: /private\n",
    )
    is_vuln, _ = analyzer.verify_response_signature(defn, resp)
    assert is_vuln is True


def test_analyze_passive_endpoint() -> None:
    analyzer = SensitiveFilesAnalyzer()
    resp = _make_response(
        url="https://target.local/.git/HEAD",
        status_code=200,
        content_type="text/plain",
        text="ref: refs/heads/develop\n",
    )
    findings = analyzer.analyze(resp)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "SENSITIVE_GIT_EXPOSED"
    assert f.severity == Severity.CRITICAL
    assert f.confidence == Confidence.CONFIRMED
    assert f.owasp_category == "A01:2021-Broken Access Control"
    assert f.wstg_id == "WSTG-CONF-04"
