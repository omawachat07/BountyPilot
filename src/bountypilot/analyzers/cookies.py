"""Analyzer evaluating Set-Cookie security flags and scope attributes."""

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.evidence.redactor import redact_cookie_string
from bountypilot.network.response import GuardedResponse


class CookieSecurityAnalyzer(BaseAnalyzer):
    """Inspects Set-Cookie directives for missing Secure, HttpOnly, and SameSite attributes."""

    @property
    def analyzer_id(self) -> str:
        return "passive.cookies"

    @property
    def name(self) -> str:
        return "Cookie Security Flags Analyzer"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []
        set_cookie_raw = response.headers.get("set-cookie") or response.headers.get("Set-Cookie")
        if not set_cookie_raw:
            return findings

        # In httpx, multiple Set-Cookie headers may be joined or stored
        # Split on newline if present or handle individual cookie line
        cookie_lines = [c.strip() for c in set_cookie_raw.split("\n") if c.strip()]
        is_https = response.url.startswith("https://")

        for cookie_line in cookie_lines:
            sanitized_cookie = redact_cookie_string(cookie_line)
            parts = [p.strip() for p in cookie_line.split(";")]
            cookie_name = parts[0].split("=")[0].strip() if "=" in parts[0] else "Cookie"

            attr_dict = {
                p.split("=")[0].strip().lower(): (p.split("=")[1].strip() if "=" in p else "")
                for p in parts[1:]
            }

            # 1. Check Secure attribute on HTTPS pages
            has_secure = "secure" in attr_dict
            if is_https and not has_secure:
                findings.append(
                    RawFinding(
                        rule_id="COOKIE_MISSING_SECURE",
                        title=f"Cookie '{cookie_name}' Missing 'Secure' Attribute",
                        description=(
                            f"The cookie '{cookie_name}' was set over HTTPS without the 'Secure' attribute. "
                            "Browsers may transmit un-flagged cookies over cleartext HTTP connections if "
                            "the user visits an insecure link."
                        ),
                        category="Session Management",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        affected_url=response.url,
                        evidence=f"Sanitized Set-Cookie: {sanitized_cookie}",
                        detection_method="Passive inspection of Set-Cookie response header.",
                        reproduction_steps=f"Inspect Set-Cookie header on GET {response.url}.",
                        impact="Adversaries monitoring unencrypted network traffic could intercept the cookie.",
                        remediation=f"Append the '; Secure' directive when setting cookie '{cookie_name}'.",
                        cwe_id="CWE-614",
                        heuristic_score=5.5,
                    )
                )

            # 2. Check HttpOnly attribute
            has_httponly = "httponly" in attr_dict
            if not has_httponly:
                findings.append(
                    RawFinding(
                        rule_id="COOKIE_MISSING_HTTPONLY",
                        title=f"Cookie '{cookie_name}' Missing 'HttpOnly' Attribute",
                        description=(
                            f"The cookie '{cookie_name}' does not include the 'HttpOnly' flag. "
                            "Without this attribute, client-side JavaScript can read the cookie value via "
                            "document.cookie, exposing sessions if an XSS vulnerability exists."
                        ),
                        category="Session Management",
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        affected_url=response.url,
                        evidence=f"Sanitized Set-Cookie: {sanitized_cookie}",
                        detection_method="Passive inspection of Set-Cookie response header.",
                        reproduction_steps=f"Inspect Set-Cookie header on GET {response.url}.",
                        impact="Cross-site scripting (XSS) attacks can immediately exfiltrate the cookie value.",
                        remediation=f"Append '; HttpOnly' to the Set-Cookie directive for '{cookie_name}'.",
                        cwe_id="CWE-1004",
                        heuristic_score=4.0,
                    )
                )

            # 3. Check SameSite attribute
            samesite_val = attr_dict.get("samesite", "").lower()
            if not samesite_val or samesite_val not in ("lax", "strict"):
                findings.append(
                    RawFinding(
                        rule_id="COOKIE_INSECURE_SAMESITE",
                        title=f"Cookie '{cookie_name}' Missing or Permissive 'SameSite' Attribute",
                        description=(
                            f"The cookie '{cookie_name}' either omits the 'SameSite' attribute or sets it "
                            f"to '{samesite_val or 'None'}'. A strict or lax SameSite attribute prevents "
                            "the browser from sending the cookie with cross-site requests, mitigating CSRF."
                        ),
                        category="Session Management",
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        affected_url=response.url,
                        evidence=f"Sanitized Set-Cookie: {sanitized_cookie}",
                        detection_method="Passive inspection of Set-Cookie response header.",
                        reproduction_steps=f"Inspect Set-Cookie header on GET {response.url}.",
                        impact="Elevated risk of Cross-Site Request Forgery (CSRF) on authenticated actions.",
                        remediation=f"Set '; SameSite=Lax' or '; SameSite=Strict' for cookie '{cookie_name}'.",
                        cwe_id="CWE-1275",
                        heuristic_score=3.5,
                    )
                )

        return findings
