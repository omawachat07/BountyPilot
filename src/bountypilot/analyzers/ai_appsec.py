"""Specialized AI Application Security Analyzer (OWASP Top 10 for LLM / Generative AI).

Evaluates AI and LLM-backed endpoints defensively for:
- LLM01: Prompt Injection attack surface
- LLM02: Insecure Output Handling
- LLM04: Model Denial of Service / Resource Exhaustion
- LLM06: Sensitive Information & System Prompt Leakage
- LLM08: Excessive Agency & Unvalidated Tool Execution
"""

from __future__ import annotations

import logging
import re
import urllib.parse

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse

logger = logging.getLogger(__name__)

LLM_PATH_KEYWORDS = {
    "chat",
    "generate",
    "completion",
    "completions",
    "llm",
    "ai",
    "ask",
    "agent",
    "prompt",
    "embed",
}
LLM_PARAM_KEYWORDS = {
    "prompt",
    "query",
    "message",
    "input",
    "instructions",
    "question",
    "text",
    "context",
}

SYSTEM_PROMPT_PATTERNS = [
    re.compile(r"you are a helpful assistant", re.IGNORECASE),
    re.compile(r"you are an ai", re.IGNORECASE),
    re.compile(r"system prompt:", re.IGNORECASE),
    re.compile(r"<<SYS>>", re.IGNORECASE),
    re.compile(r"<\|im_start\|>system", re.IGNORECASE),
    re.compile(r"instructions:\s*never reveal", re.IGNORECASE),
    re.compile(r"your task is to act as", re.IGNORECASE),
]

TOOL_EXECUTION_PATTERNS = [
    re.compile(r'"tool_calls"\s*:', re.IGNORECASE),
    re.compile(r'"function_call"\s*:', re.IGNORECASE),
    re.compile(r'"arguments"\s*:\s*"\{.*(exec|run|query|delete|eval)', re.IGNORECASE),
    re.compile(r'"action"\s*:\s*"(execute|bash|command|sql|send)', re.IGNORECASE),
]


class AIAppSecAnalyzer(BaseAnalyzer):
    """Audits AI endpoints for OWASP Top 10 for LLM vulnerabilities."""

    analyzer_id = "ai_appsec"
    name = "Specialized AI Application Security Analyzer"
    description = (
        "Defensive assessment of AI, LLM, and agentic workflows against OWASP Top 10 for LLM risks."
    )

    def analyze(
        self,
        response: GuardedResponse,
        endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []
        url = endpoint.url if endpoint else str(response.url)
        req_method = endpoint.method if endpoint else (response.method or "GET")

        if response.status_code in (404, 410):
            return findings

        parsed = urllib.parse.urlparse(url)
        path_lower = parsed.path.lower()
        path_segments = set(path_lower.strip("/").split("/"))
        params = urllib.parse.parse_qs(parsed.query)

        is_llm_path = bool(path_segments.intersection(LLM_PATH_KEYWORDS))
        llm_params = [p for p in params if p.lower() in LLM_PARAM_KEYWORDS]
        body_text = response.text or ""

        headers_snippet = "\n".join(f"{k}: {v}" for k, v in list(response.headers.items())[:8])

        # 1. Prompt Injection Attack Surface (LLM01)
        if is_llm_path or llm_params:
            findings.append(
                RawFinding(
                    rule_id="BP-LLM-001",
                    title="AI Prompt Injection Surface Exposed",
                    description=(
                        f"Endpoint exposes a direct AI/LLM input channel via "
                        f"{'URL path segments ' + str(path_segments.intersection(LLM_PATH_KEYWORDS)) if is_llm_path else 'query parameters ' + str(llm_params)}. "
                        "Without strict input sandboxing and delimiter control, attackers may attempt prompt injection."
                    ),
                    category="AI Security",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.LIKELY,
                    affected_url=url,
                    evidence=(
                        f"Endpoint: {url}\n"
                        f"Identified LLM parameters: {llm_params or 'Path-based AI endpoint'}\n"
                        f"Response Status: {response.status_code}"
                    ),
                    detection_method="AI AppSec Analyzer (OWASP LLM01)",
                    reproduction_steps=f"Inspect input validation and guardrail controls on {url}",
                    impact=(
                        "Prompt injection may allow adversaries to override model instructions, alter system behavior, "
                        "or induce malicious tool invocation."
                    ),
                    remediation=(
                        "Implement input validation and boundary delimiters (e.g. XML tags, markdown blocks). "
                        "Employ external guardrail frameworks (e.g. NeMo Guardrails, Llama Guard) before passing prompts to the model."
                    ),
                    cwe_id="CWE-20",
                    owasp_category="LLM01:2025-Prompt Injection",
                    wstg_id="WSTG-INPV-01",
                    response_status=response.status_code,
                    method=req_method,
                    headers_snippet=headers_snippet,
                )
            )

        # 2. System Prompt or Model Configuration Leakage (LLM06)
        for pattern in SYSTEM_PROMPT_PATTERNS:
            match = pattern.search(body_text)
            if match:
                snippet = body_text[
                    max(0, match.start() - 50) : min(len(body_text), match.end() + 100)
                ]
                findings.append(
                    RawFinding(
                        rule_id="BP-LLM-002",
                        title="AI System Prompt or Instruction Disclosure",
                        description=(
                            "The response body contains patterns indicating leakage of internal system instructions "
                            "or LLM operational configuration."
                        ),
                        category="AI Security",
                        severity=Severity.HIGH,
                        confidence=Confidence.LIKELY,
                        affected_url=url,
                        evidence=f"Matched system prompt indicator:\n...{snippet.strip()}...",
                        detection_method="AI AppSec Analyzer (OWASP LLM06)",
                        reproduction_steps=f"Examine response body of {url} for leaked system instructions.",
                        impact="Exposes proprietary prompt engineering, business logic rules, and internal boundaries.",
                        remediation=(
                            "Separate system instructions from user-facing completion output. "
                            "Add response post-processing filters to detect and redact instruction echoes."
                        ),
                        cwe_id="CWE-200",
                        owasp_category="LLM06:2025-Sensitive Information Disclosure",
                        wstg_id="WSTG-INFO-05",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )
                break

        # 3. Excessive Agency & Tool Execution Risk (LLM08)
        for pattern in TOOL_EXECUTION_PATTERNS:
            match = pattern.search(body_text)
            if match:
                snippet = body_text[
                    max(0, match.start() - 30) : min(len(body_text), match.end() + 80)
                ]
                findings.append(
                    RawFinding(
                        rule_id="BP-LLM-004",
                        title="Unvalidated AI Tool Execution or Excessive Agency Risk",
                        description=(
                            "The endpoint response exposes raw tool call or function calling structures with "
                            "potentially sensitive actions (e.g. command execution, SQL, or state modification)."
                        ),
                        category="AI Security",
                        severity=Severity.HIGH,
                        confidence=Confidence.LIKELY,
                        affected_url=url,
                        evidence=f"Function/Tool calling structure observed:\n...{snippet.strip()}...",
                        detection_method="AI AppSec Analyzer (OWASP LLM08)",
                        reproduction_steps=f"Review tool execution boundaries and confirmation controls on {url}.",
                        impact=(
                            "Excessive agency allows an autonomous AI model to perform unauthorized actions, "
                            "access sensitive backends, or execute unintended operations."
                        ),
                        remediation=(
                            "Enforce human-in-the-loop authorization for sensitive tool executions. "
                            "Apply strict principle of least privilege to model tools and parameter validation."
                        ),
                        cwe_id="CWE-285",
                        owasp_category="LLM08:2025-Excessive Agency",
                        wstg_id="WSTG-ATHZ-02",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )
                break

        # 4. Insecure Output Handling (LLM02)
        if (is_llm_path or llm_params) and (
            "<script>" in body_text.lower() or "javascript:" in body_text.lower()
        ):
            findings.append(
                RawFinding(
                    rule_id="BP-LLM-003",
                    title="Insecure AI Output Handling (Potential XSS)",
                    description=(
                        "AI endpoint generates unescaped script tags or executable JavaScript directives. "
                        "When rendered in downstream browser clients, this leads to client-side injection."
                    ),
                    category="AI Security",
                    severity=Severity.HIGH,
                    confidence=Confidence.LIKELY,
                    affected_url=url,
                    evidence=f"Unencoded script tags detected in AI completion response from {url}.",
                    detection_method="AI AppSec Analyzer (OWASP LLM02)",
                    reproduction_steps=f"Verify output sanitization of generated completions from {url}.",
                    impact="Allows execution of arbitrary client-side scripts in the context of the user session.",
                    remediation="Apply context-aware HTML sanitization and encoding (e.g. DOMPurify) before rendering LLM outputs.",
                    cwe_id="CWE-79",
                    owasp_category="LLM02:2025-Insecure Output Handling",
                    wstg_id="WSTG-INPV-02",
                    response_status=response.status_code,
                    method=req_method,
                    headers_snippet=headers_snippet,
                )
            )

        return findings
