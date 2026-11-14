"""Unit tests for Advanced Analyzers (Part 2): Input Testing, Injection, API Security, Access Control, Business Logic."""

from bountypilot.analyzers.api_security import ApiSecurityAnalyzer
from bountypilot.analyzers.authenticated import AccessControlAnalyzer
from bountypilot.analyzers.business_logic import BusinessLogicAnalyzer
from bountypilot.analyzers.injection import InjectionAnalyzer
from bountypilot.analyzers.input_testing import InputTestingAnalyzer
from bountypilot.core.enums import Confidence, Severity
from bountypilot.network.response import GuardedResponse


def test_input_testing_analyzer_traversal_and_tampering() -> None:
    analyzer = InputTestingAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/view?file=report.pdf&admin=true",
        status_code=200,
        headers={"content-type": "text/html"},
        text="Report content",
        method="GET",
    )
    findings = analyzer.analyze(resp)
    rule_ids = {f.rule_id for f in findings}
    assert "INPUT_PATH_TRAVERSAL_INDICATOR" in rule_ids
    assert "INPUT_PRIVILEGED_PARAMETER_EXPOSED" in rule_ids


def test_injection_analyzer_sql_error() -> None:
    analyzer = InjectionAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/rest/products/search?q='",
        status_code=500,
        headers={"content-type": "text/html"},
        text="SQLite3::SQLException: near \"'\": syntax error in SELECT * FROM Products",
        method="GET",
    )
    findings = analyzer.analyze(resp)
    assert any(f.rule_id == "INJ_SQL_SYNTAX_ERROR" for f in findings)
    sql_finding = next(f for f in findings if f.rule_id == "INJ_SQL_SYNTAX_ERROR")
    assert sql_finding.severity == Severity.HIGH
    assert sql_finding.confidence == Confidence.CONFIRMED


def test_injection_analyzer_xss_reflection() -> None:
    analyzer = InjectionAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/search?q=bpcanaryxss",
        status_code=200,
        headers={"content-type": "text/html"},
        text="<div>Results for <b>bpcanaryxss</b></div>",
        method="GET",
    )
    findings = analyzer.analyze(resp)
    assert any(f.rule_id == "INJ_REFLECTED_XSS_INDICATOR" for f in findings)


def test_api_security_analyzer_sensitive_route_and_graphql() -> None:
    analyzer = ApiSecurityAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/graphql",
        status_code=200,
        headers={"content-type": "application/json"},
        text='{"data": {"__schema": {"types": []}}}',
        method="POST",
    )
    findings = analyzer.analyze(resp)
    rule_ids = {f.rule_id for f in findings}
    assert "API_GRAPHQL_ENDPOINT_DISCOVERED" in rule_ids


def test_api_security_analyzer_sensitive_unauth() -> None:
    analyzer = ApiSecurityAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/api/users",
        status_code=200,
        headers={"content-type": "application/json"},
        text='[{"id": 1, "username": "admin"}]',
        method="GET",
    )
    findings = analyzer.analyze(resp)
    assert any(f.rule_id == "API_SENSITIVE_UNAUTHENTICATED_ROUTE" for f in findings)


def test_access_control_analyzer_idor() -> None:
    analyzer = AccessControlAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/api/users/42",
        status_code=200,
        headers={"content-type": "application/json"},
        text='{"id": 42, "email": "user@test.local"}',
        method="GET",
    )
    findings = analyzer.analyze(resp)
    assert any(f.rule_id == "AUTH_IDOR_PATH_INDICATOR" for f in findings)


def test_business_logic_analyzer_price_tampering() -> None:
    analyzer = BusinessLogicAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/checkout?price=10.00&quantity=2",
        status_code=200,
        headers={"content-type": "text/html"},
        text="Checkout summary",
        method="GET",
    )
    findings = analyzer.analyze(resp)
    rule_ids = {f.rule_id for f in findings}
    assert "LOGIC_PRICE_PARAMETER_EXPOSED" in rule_ids
    assert "LOGIC_QUANTITY_PARAMETER_DETECTED" in rule_ids
