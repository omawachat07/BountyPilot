"""Scenario-based business logic vulnerability indicator analyzer.

Audits endpoints for:
- Price integrity & client-supplied monetary parameter indicators (LOGIC_PRICE_PARAMETER_EXPOSED)
- Quantity manipulation and boundary testing indicators (LOGIC_QUANTITY_PARAMETER_DETECTED)
- Workflow state transition parameter exposure (LOGIC_STATE_PARAMETER_EXPOSED)

Guarantees:
- Strictly safe and non-destructive: flags parameter exposure and provides reproducible
  manual verification scenarios without executing unauthorized financial transactions.
"""

from __future__ import annotations

import logging
import urllib.parse

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse

logger = logging.getLogger(__name__)

# Common monetary and pricing parameter names
PRICE_PARAMS = {"price", "amount", "total", "cost", "unit_price", "discount", "fee", "subtotal"}

# Common quantity and inventory parameter names
QUANTITY_PARAMS = {"quantity", "qty", "count", "items", "num", "units"}

# Common workflow state parameter names
STATE_PARAMS = {
    "state",
    "status",
    "step",
    "stage",
    "phase",
    "completed",
    "approved",
    "verified",
    "paid",
}


class BusinessLogicAnalyzer(BaseAnalyzer):
    """Audits endpoints for client-controllable business logic, price, and state parameters."""

    analyzer_id = "business_logic"
    name = "Business Logic & Transaction Boundary Analyzer"
    description = "Non-destructive scenario framework identifying price tampering, quantity boundaries, and state bypass risks."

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
        params = urllib.parse.parse_qs(parsed.query)
        headers_snippet = "\n".join(f"{k}: {v}" for k, v in list(response.headers.items())[:8])

        # 1. Price Integrity & Client-Controlled Monetary Parameters
        for param_name, vals in params.items():
            if param_name.lower() in PRICE_PARAMS:
                val = vals[0] if vals else ""
                findings.append(
                    RawFinding(
                        rule_id="LOGIC_PRICE_PARAMETER_EXPOSED",
                        title=f"Client-Supplied Monetary Parameter Detected ('{param_name}')",
                        description=(
                            f"The endpoint exposes monetary parameter '{param_name}={val}' in the request URI. "
                            "Financial amounts, prices, discounts, and fee structures must be derived strictly server-side "
                            "from authoritative database records. Allowing clients to submit or manipulate price values leads "
                            "to arbitrary price tampering vulnerabilities."
                        ),
                        category="Business Logic",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.INFORMATIONAL,
                        affected_url=url,
                        evidence=f"Parameter '{param_name}={val}' exposed in request.",
                        detection_method="Identification of monetary and pricing parameters in endpoint request URI",
                        reproduction_steps=(
                            f"Manual Verification Scenario:\n"
                            f"1. In a controlled test environment, inspect the shopping or checkout flow at {url}.\n"
                            f"2. Submit a test order with parameter '{param_name}' altered (e.g. 0.01 or negative values).\n"
                            f"3. Verify that the server validates and overrides client amounts with catalog prices from the database."
                        ),
                        impact="Attackers can alter prices, set negative item costs to reduce total order value, or purchase goods below cost.",
                        remediation="Calculate all transaction totals, item prices, and fees strictly on the backend. Accept only product IDs and validate prices against the authoritative catalog.",
                        cwe_id="CWE-472",
                        owasp_category="A04:2021-Insecure Design",
                        wstg_id="WSTG-BUSL-01",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )

        # 2. Quantity Manipulation & Integer Boundary Indicators
        for param_name, vals in params.items():
            if param_name.lower() in QUANTITY_PARAMS:
                val = vals[0] if vals else ""
                findings.append(
                    RawFinding(
                        rule_id="LOGIC_QUANTITY_PARAMETER_DETECTED",
                        title=f"Quantity Parameter Subject to Boundary Validation ('{param_name}')",
                        description=(
                            f"The endpoint processes quantity parameter '{param_name}={val}'. E-commerce and resource "
                            "allocation workflows must enforce strict boundary checks: positive integer validation, maximum order limits, "
                            "and rejection of negative quantities (which can artificially reduce basket totals)."
                        ),
                        category="Business Logic",
                        severity=Severity.LOW,
                        confidence=Confidence.INFORMATIONAL,
                        affected_url=url,
                        evidence=f"Quantity parameter '{param_name}={val}' identified.",
                        detection_method="Identification of quantity parameters in endpoint request URI",
                        reproduction_steps=(
                            f"Manual Verification Scenario:\n"
                            f"1. In a staging or local lab environment, test parameter '{param_name}' with edge cases (e.g. 0, -1, 999999999).\n"
                            f"2. Verify the server rejects non-positive or excessive quantities with HTTP 400 Bad Request."
                        ),
                        impact="Accepting negative quantities can subtract from total invoice costs; excessive quantities can cause integer overflow or inventory locking.",
                        remediation="Enforce server-side validation ensuring quantity is an integer strictly between 1 and a reasonable business maximum (e.g., 100).",
                        cwe_id="CWE-1284",
                        owasp_category="A04:2021-Insecure Design",
                        wstg_id="WSTG-BUSL-02",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )

        # 3. State Transition Parameters Exposed to Client
        for param_name, vals in params.items():
            if param_name.lower() in STATE_PARAMS:
                val = vals[0] if vals else ""
                findings.append(
                    RawFinding(
                        rule_id="LOGIC_STATE_PARAMETER_EXPOSED",
                        title=f"Client-Supplied Workflow State Parameter ('{param_name}={val}')",
                        description=(
                            f"The endpoint exposes workflow state parameter '{param_name}={val}' in the request URI. "
                            "Multi-step workflows (registration, approval, checkout, payment confirmation) must maintain state "
                            "in server-side sessions or database records. Permitting clients to supply state transitions allows "
                            "attackers to bypass mandatory intermediate verification steps."
                        ),
                        category="Business Logic",
                        severity=Severity.LOW,
                        confidence=Confidence.INFORMATIONAL,
                        affected_url=url,
                        evidence=f"Workflow state parameter '{param_name}={val}' exposed.",
                        detection_method="Identification of workflow/status parameters in endpoint request URI",
                        reproduction_steps=(
                            f"Manual Verification Scenario:\n"
                            f"1. Attempt to access later workflow steps directly on {url} (e.g. setting '{param_name}=complete' or skipping payment).\n"
                            f"2. Confirm that the server enforces sequential step prerequisites before completing the action."
                        ),
                        impact="Attackers may skip validation steps, circumvent identity verification, or mark unpaid orders as fulfilled.",
                        remediation="Track workflow progress strictly on the backend using state machines. Never permit client requests to declare their own completion state.",
                        cwe_id="CWE-840",
                        owasp_category="A04:2021-Insecure Design",
                        wstg_id="WSTG-BUSL-03",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )

        return findings
