"""Unit tests for ToolOutputNormalizer across external tools (Phase 4A)."""

from bountypilot.core.enums import Severity
from bountypilot.core.models import TargetDefinition
from bountypilot.recon.adapters.normalizer import ToolOutputNormalizer
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.resolver import MockDNSResolver


def test_nuclei_finding_normalization_and_redaction() -> None:
    raw_nuclei = {
        "template-id": "git-head-disclosure",
        "info": {
            "name": "Git HEAD Information Disclosure",
            "description": "Exposed Git repository metadata discloses application source code.",
            "severity": "critical",
            "classification": {
                "cwe-id": ["CWE-538"],
                "cve-id": ["CVE-2021-1234"],
            },
            "reference": ["https://owasp.org/www-project-top-ten/"],
            "remediation": "Block access to .git directories.",
        },
        "matched-at": "https://app.local/.git/HEAD",
        "curl-command": "curl -s https://app.local/.git/HEAD",
        "extracted-results": ["ref: refs/heads/master"],
        "request": "GET /.git/HEAD HTTP/1.1\r\nHost: app.local\r\nAuthorization: Bearer secret_token_12345\r\n\r\n",
        "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: session=xyz98765\r\n\r\nref: refs/heads/master\n",
    }

    finding = ToolOutputNormalizer.normalize_nuclei_record(
        record=raw_nuclei,
        engagement_id="eng_test_01",
        tool_version="v3.2.4",
    )
    assert finding is not None
    assert finding.rule_id == "git-head-disclosure"
    assert finding.severity == Severity.CRITICAL
    assert finding.cwe_id == "CWE-538"
    assert "ref: refs/heads/master" in finding.evidence_items[0].snippet
    assert finding.detection_method.startswith("ProjectDiscovery Nuclei (v3.2.4)")

    # Assert secret token was redacted
    snippet = finding.evidence_items[0].snippet
    assert "[REDACTED]" in snippet
    assert "secret_token_12345" not in snippet


def test_subfinder_normalization_and_scope_guard() -> None:
    target = TargetDefinition(
        raw_target="https://example.com",
        normalized_url="https://example.com/",
        scheme="https",
        hostname="example.com",
        port=443,
        allow_subdomains=True,
    )
    dns = MockDNSResolver(
        {
            "api.example.com": ["93.184.216.34"],
            "external-leak.com": ["198.51.100.1"],
        }
    )
    guard = ScopeGuard(target_url=target.normalized_url, allow_subdomains=True, dns_resolver=dns)

    # In-scope asset
    in_scope = ToolOutputNormalizer.normalize_subfinder_record(
        record={"host": "api.example.com", "source": "crtsh"},
        engagement_id="eng_test_01",
        apex_domain="example.com",
        scope_guard=guard,
    )
    assert in_scope is not None
    assert in_scope.hostname == "api.example.com"
    assert in_scope.is_in_scope is True
    assert in_scope.verification_status == "UNVERIFIED"
    assert in_scope.source == "subfinder (crtsh)"

    # Out-of-scope asset
    out_scope = ToolOutputNormalizer.normalize_subfinder_record(
        record={"host": "external-leak.com", "source": "alienvault"},
        engagement_id="eng_test_01",
        apex_domain="example.com",
        scope_guard=guard,
    )
    assert out_scope is not None
    assert out_scope.hostname == "external-leak.com"
    assert out_scope.is_in_scope is False


def test_dnsx_record_normalization() -> None:
    raw_dnsx = {
        "host": "mail.example.com",
        "a": ["93.184.216.34", "93.184.216.35"],
        "mx": ["10 mail.example.com"],
        "txt": ["v=spf1 include:_spf.google.com ~all"],
    }
    records = ToolOutputNormalizer.normalize_dnsx_record(raw_dnsx, "eng_test_01")
    assert len(records) == 4
    types = [r.query_type for r in records]
    assert types.count("A") == 2
    assert "MX" in types
    assert "TXT" in types


def test_httpx_record_normalization() -> None:
    raw_httpx = {
        "url": "https://example.com:443",
        "status_code": 200,
        "title": "Example Domain",
        "webserver": "Apache/2.4.52",
        "tech": ["PHP", "Bootstrap"],
        "content_length": 1250,
    }
    ep, techs = ToolOutputNormalizer.normalize_httpx_record(raw_httpx, "eng_test_01")
    assert ep is not None
    assert ep.url == "https://example.com:443"
    assert ep.status_code == 200

    assert len(techs) == 3
    names = [t.tech_name for t in techs]
    assert "Apache/2.4.52" in names
    assert "PHP" in names


def test_naabu_record_normalization() -> None:
    raw_naabu = {
        "host": "127.0.0.1",
        "ip": "127.0.0.1",
        "port": 443,
    }
    res = ToolOutputNormalizer.normalize_naabu_record(raw_naabu, "eng_test_01")
    assert res is not None
    assert res.port == 443
    assert res.state == "open"
    assert res.service_name == "https"
