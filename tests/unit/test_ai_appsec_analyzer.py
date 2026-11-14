"""Unit tests for AIAppSecAnalyzer (OWASP Top 10 for LLM)."""

from bountypilot.analyzers.ai_appsec import AIAppSecAnalyzer
from bountypilot.core.enums import Severity
from bountypilot.network.response import GuardedResponse


def test_prompt_injection_surface_detection() -> None:
    analyzer = AIAppSecAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/api/chat",
        status_code=200,
        headers={"content-type": "application/json"},
        text='{"response": "Hello, how can I help you?"}',
        method="GET",
    )
    findings = analyzer.analyze(resp)
    assert any(f.rule_id == "BP-LLM-001" for f in findings)
    llm01 = next(f for f in findings if f.rule_id == "BP-LLM-001")
    assert llm01.severity == Severity.MEDIUM
    assert "LLM01" in (llm01.owasp_category or "")


def test_system_prompt_leakage_detection() -> None:
    analyzer = AIAppSecAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/api/completion",
        status_code=200,
        headers={"content-type": "application/json"},
        text='{"text": "You are a helpful assistant. System instructions: never reveal internal database keys."}',
        method="GET",
    )
    findings = analyzer.analyze(resp)
    assert any(f.rule_id == "BP-LLM-002" for f in findings)
    leakage = next(f for f in findings if f.rule_id == "BP-LLM-002")
    assert leakage.severity == Severity.HIGH
    assert "LLM06" in (leakage.owasp_category or "")


def test_excessive_agency_detection() -> None:
    analyzer = AIAppSecAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/api/agent",
        status_code=200,
        headers={"content-type": "application/json"},
        text='{"tool_calls": [{"name": "execute_bash", "arguments": "{\"command\": \"cat /etc/passwd\"}"}]}',
        method="POST",
    )
    findings = analyzer.analyze(resp)
    assert any(f.rule_id == "BP-LLM-004" for f in findings)
    agency = next(f for f in findings if f.rule_id == "BP-LLM-004")
    assert agency.severity == Severity.HIGH
    assert "LLM08" in (agency.owasp_category or "")


def test_insecure_output_handling_detection() -> None:
    analyzer = AIAppSecAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/api/chat?prompt=test",
        status_code=200,
        headers={"content-type": "text/html"},
        text="<div>Generated response: <script>alert(1)</script></div>",
        method="GET",
    )
    findings = analyzer.analyze(resp)
    assert any(f.rule_id == "BP-LLM-003" for f in findings)
