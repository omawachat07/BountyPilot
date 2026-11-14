"""Defensive API security analyzer.

Audits endpoints for:
- Exposed OpenAPI / Swagger schemas (API_OPENAPI_SPEC_EXPOSED)
- GraphQL interface discovery (API_GRAPHQL_ENDPOINT_DISCOVERED)
- Unauthenticated sensitive API paths (API_SENSITIVE_UNAUTHENTICATED_ROUTE)
- Missing rate-limiting headers on API endpoints (API_MISSING_RATE_LIMIT_HEADERS)

Guarantees:
- Strictly passive evaluation of discovered API endpoints and responses.
- Enforces safe, non-destructive inspection.
"""

from __future__ import annotations

import json
import logging
import urllib.parse

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse

logger = logging.getLogger(__name__)

SENSITIVE_API_KEYWORDS = {
    "user",
    "users",
    "admin",
    "admins",
    "account",
    "accounts",
    "profile",
    "profiles",
    "payment",
    "payments",
    "card",
    "cards",
    "token",
    "tokens",
    "secret",
    "secrets",
    "credential",
    "credentials",
    "billing",
    "invoice",
    "invoices",
    "order",
    "orders",
    "basket",
    "baskets",
    "cart",
    "config",
    "settings",
    "backup",
    "export",
    "internal",
}


class ApiSecurityAnalyzer(BaseAnalyzer):
    """Audits API endpoints for schema exposure, unauthenticated routes, and rate limits."""

    analyzer_id = "api_security"
    name = "API Security Architecture Analyzer"
    description = "Evaluates OpenAPI specifications, GraphQL endpoints, sensitive route protections, and rate limiting controls."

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
        path = parsed.path.lower()
        content_type = response.headers.get("content-type", "").lower()
        is_json = "application/json" in content_type

        headers_snippet = "\n".join(f"{k}: {v}" for k, v in list(response.headers.items())[:8])

        # 1. OpenAPI / Swagger Schema Exposure
        if response.status_code == 200 and any(
            schema_path in path
            for schema_path in (
                "/openapi.json",
                "/swagger.json",
                "/api-docs",
                "/v2/api-docs",
                "/v3/api-docs",
            )
        ):
            try:
                data = json.loads(response.text)
                if isinstance(data, dict) and (
                    "openapi" in data or "swagger" in data or "paths" in data
                ):
                    paths_count = len(data.get("paths", {}))
                    findings.append(
                        RawFinding(
                            rule_id="API_OPENAPI_SPEC_EXPOSED",
                            title="Unprotected OpenAPI / Swagger Specification Exposed",
                            description=(
                                f"An interactive API specification document was discovered at '{path}' revealing {paths_count} API endpoints. "
                                "Publicly exposed API schemas assist threat actors in mapping internal routes, parameter requirements, "
                                "and hidden admin functions."
                            ),
                            category="API Security",
                            severity=Severity.LOW,
                            confidence=Confidence.CONFIRMED,
                            affected_url=url,
                            evidence=f"Discovered OpenAPI/Swagger specification containing {paths_count} endpoint definitions.",
                            detection_method="Discovery and JSON validation of OpenAPI/Swagger definition at public path",
                            reproduction_steps=f"Send GET request to {url}. Observe valid OpenAPI JSON schema containing route definitions.",
                            impact="Provides attackers with complete documentation of the application's attack surface, API endpoints, parameter schemas, and authentication schemes.",
                            remediation="Restrict access to OpenAPI / Swagger documentation to authorized developers or staging environments. Disable schema endpoints in production.",
                            cwe_id="CWE-200",
                            owasp_category="A05:2021-Security Misconfiguration",
                            wstg_id="WSTG-CONF-04",
                            response_status=response.status_code,
                            method=req_method,
                            headers_snippet=headers_snippet,
                        )
                    )
            except Exception:
                pass

        # 2. GraphQL Endpoint & Introspection Detection
        if (
            "graphql" in path
            and response.status_code in (200, 400)
            and (
                "graphql" in (response.text or "").lower()
                or "errors" in (response.text or "").lower()
                or "data" in (response.text or "").lower()
            )
        ):
            findings.append(
                RawFinding(
                    rule_id="API_GRAPHQL_ENDPOINT_DISCOVERED",
                    title=f"GraphQL Service Endpoint Identified ('{path}')",
                    description=(
                        f"The endpoint '{path}' was identified as an active GraphQL interface. GraphQL APIs require "
                        "careful authorization controls, query depth limiting, and disabled schema introspection in production."
                    ),
                    category="API Security",
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.CONFIRMED,
                    affected_url=url,
                    evidence=f"Active GraphQL interface identified at {path} (HTTP {response.status_code}).",
                    detection_method="Identification of GraphQL endpoint path and response indicators",
                    reproduction_steps=f"Inspect endpoint {url}. Verify GraphQL query complexity controls and ensure introspection is disabled in production.",
                    impact="Unrestricted GraphQL APIs may allow excessive query nesting (denial of service) or schema harvesting via introspection queries.",
                    remediation="Disable GraphQL schema introspection in production environments. Implement query depth limiting and strict field-level authorization.",
                    cwe_id="CWE-16",
                    owasp_category="A05:2021-Security Misconfiguration",
                    wstg_id="WSTG-CONF-04",
                    response_status=response.status_code,
                    method=req_method,
                    headers_snippet=headers_snippet,
                )
            )

        # 3. Unauthenticated Sensitive API Routes
        if response.status_code == 200 and is_json and ("/api/" in path or path.startswith("/api")):
            path_segments = set(path.strip("/").split("/"))
            sensitive_matches = path_segments.intersection(SENSITIVE_API_KEYWORDS)
            if sensitive_matches:
                findings.append(
                    RawFinding(
                        rule_id="API_SENSITIVE_UNAUTHENTICATED_ROUTE",
                        title=f"Unauthenticated Access to Sensitive API Endpoint ('{path}')",
                        description=(
                            f"API route '{path}' matches sensitive resource names ({', '.join(sensitive_matches)}) and returns "
                            "HTTP 200 OK with JSON data without requiring an Authorization header or authentication cookie."
                        ),
                        category="API Security",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.LIKELY,
                        affected_url=url,
                        evidence=f"HTTP 200 JSON response returned on sensitive API path {path} without credentials.",
                        detection_method="Verification of HTTP 200 JSON response on sensitive /api/* path without credentials",
                        reproduction_steps=f"Send unauthenticated GET request to {url}. Verify server returns sensitive JSON data without authentication challenge.",
                        impact="Unauthorized users can access sensitive records, user accounts, or administrative configurations.",
                        remediation="Enforce strict authentication and authorization checks on all /api/* routes. Return HTTP 401 Unauthorized for missing or invalid tokens.",
                        cwe_id="CWE-306",
                        owasp_category="A01:2021-Broken Access Control",
                        wstg_id="WSTG-ATHZ-02",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )

        # 4. API Rate Limiting Header Observation
        if ("/api/" in path or path.startswith("/api")) and response.status_code in (200, 201):
            has_rate_limit = any(
                h in response.headers
                for h in (
                    "x-ratelimit-limit",
                    "ratelimit-limit",
                    "retry-after",
                    "x-rate-limit-limit",
                )
            )
            if not has_rate_limit:
                findings.append(
                    RawFinding(
                        rule_id="API_MISSING_RATE_LIMIT_HEADERS",
                        title="API Endpoint Missing Explicit Rate Limiting Headers",
                        description=(
                            f"API endpoint '{path}' does not provide standard rate limiting headers (such as RateLimit-Limit or X-RateLimit-Limit). "
                            "APIs without rate limiting are susceptible to automated credential stuffing, brute-forcing, and resource exhaustion."
                        ),
                        category="API Security",
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.INFORMATIONAL,
                        affected_url=url,
                        evidence="No rate limiting headers identified in API response.",
                        detection_method="Inspection of API response headers for standard rate limiting directives",
                        reproduction_steps=f"Inspect response headers for {url}. Notice absence of X-RateLimit-Limit or RateLimit headers.",
                        impact="Lack of rate limiting exposes APIs to automated abuse, aggressive scraping, and volumetric resource exhaustion.",
                        remediation="Implement rate limiting on all public API endpoints using a token bucket or sliding window algorithm. Return standard RateLimit headers.",
                        cwe_id="CWE-770",
                        owasp_category="A04:2021-Insecure Design",
                        wstg_id="WSTG-APIT-01",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )

        return findings
