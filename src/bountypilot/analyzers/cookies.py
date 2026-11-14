"""Analyzer evaluating Set-Cookie security flags and scope attributes."""

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.evidence.redactor import redact_cookie_string
from bountypilot.network.response import GuardedResponse

SESSION_COOKIE_NAMES = {
    "session",
    "sessionid",
    "sessid",
    "phpsessid",
    "jsessionid",
    "aspsessionid",
    "asp.net_sessionid",
    "connect.sid",
    "sid",
    "token",
    "auth_token",
    "jwt",
    "authtoken",
    "access_token",
    "authorization",
    "id_token",
    "logged_in",
    "user_session",
    "session_key",
}

PREFERENCE_COOKIE_NAMES = {
    "lang",
    "language",
    "locale",
    "theme",
    "dark_mode",
    "mode",
    "currency",
    "timezone",
    "tz",
    "display",
    "cookie_consent",
    "consent",
    "gdpr",
    "accepted_cookies",
    "ui_settings",
    "view_mode",
}


def classify_cookie_purpose(cookie_name: str) -> str:
    """Classify cookie purpose into 'session_auth', 'preference', or 'unknown'."""
    cn = cookie_name.lower().replace("-", "_")
    for s_name in SESSION_COOKIE_NAMES:
        if s_name in cn:
            return "session_auth"
    for p_name in PREFERENCE_COOKIE_NAMES:
        if p_name in cn:
            return "preference"
    return "unknown"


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
            cookie_purpose = classify_cookie_purpose(cookie_name)

            attr_dict = {
                p.split("=")[0].strip().lower(): (p.split("=")[1].strip() if "=" in p else "")
                for p in parts[1:]
            }

            # 1. Check Secure attribute on HTTPS pages
            has_secure = "secure" in attr_dict
            if is_https and not has_secure:
                if cookie_purpose == "preference":
                    sev = Severity.INFORMATIONAL
                    conf = Confidence.CONFIRMED
                    title = f"Preference Cookie '{cookie_name}' Missing 'Secure' Attribute"
                    desc = (
                        f"The preference cookie '{cookie_name}' was set over HTTPS without the 'Secure' attribute. "
                        "Because this cookie stores non-sensitive UI preferences, cleartext transmission does not "
                        "compromise session authentication, but configuring Secure is recommended defense-in-depth."
                    )
                    impact = "Minor; non-sensitive display preference could be read by on-path observers."
                    score = 1.5
                elif cookie_purpose == "session_auth":
                    sev = Severity.MEDIUM
                    conf = Confidence.CONFIRMED
                    title = f"Session Cookie '{cookie_name}' Missing 'Secure' Attribute"
                    desc = (
                        f"The authentication/session cookie '{cookie_name}' was set over HTTPS without the 'Secure' attribute. "
                        "Browsers may transmit un-flagged cookies over cleartext HTTP connections if "
                        "the user visits an insecure link."
                    )
                    impact = "Adversaries monitoring unencrypted network traffic could intercept the session cookie."
                    score = 6.0
                else:
                    sev = Severity.LOW
                    conf = Confidence.LIKELY
                    title = f"Cookie '{cookie_name}' Missing 'Secure' Attribute"
                    desc = (
                        f"The cookie '{cookie_name}' was set over HTTPS without the 'Secure' attribute. "
                        "The application's purpose for this cookie is unverified. If it contains session or private state, "
                        "it could be transmitted over cleartext."
                    )
                    impact = "Potential interception of cookie value over insecure network links."
                    score = 3.5

                findings.append(
                    RawFinding(
                        rule_id="COOKIE_MISSING_SECURE",
                        title=title,
                        description=desc,
                        category="Session Management",
                        severity=sev,
                        confidence=conf,
                        affected_url=response.url,
                        evidence=f"Sanitized Set-Cookie: {sanitized_cookie}",
                        detection_method="Passive inspection of Set-Cookie response header.",
                        reproduction_steps=f"Inspect Set-Cookie header on GET {response.url}.",
                        impact=impact,
                        remediation=f"Append the '; Secure' directive when setting cookie '{cookie_name}'.",
                        cwe_id="CWE-614",
                        heuristic_score=score,
                        response_status=response.status_code,
                        method=response.method,
                        cookie_name=cookie_name,
                        cookie_category=cookie_purpose,
                    )
                )

            # 2. Check HttpOnly attribute
            has_httponly = "httponly" in attr_dict
            if not has_httponly:
                if cookie_purpose == "preference":
                    sev = Severity.INFORMATIONAL
                    conf = Confidence.INFORMATIONAL
                    title = (
                        f"Cookie '{cookie_name}' Missing 'HttpOnly' Attribute (Preference Cookie)"
                    )
                    desc = (
                        f"The cookie '{cookie_name}' does not include the 'HttpOnly' flag. "
                        f"This cookie appears to be a client preference/UI cookie ('{cookie_name}'), which web applications "
                        "commonly access via client-side JavaScript for localization or UI state. Missing 'HttpOnly' on "
                        "non-session preference cookies does not grant account takeover or session hijacking."
                    )
                    impact = "Minimal; JavaScript access is typically expected for preference cookies and does not expose session authentication credentials."
                    remediation = (
                        f"If '{cookie_name}' only controls client UI preferences (e.g. language or theme), HttpOnly may be omitted intentionally. "
                        f"If it ever stores sensitive session identifiers, append '; HttpOnly'."
                    )
                    score = 1.0
                elif cookie_purpose == "session_auth":
                    sev = Severity.LOW
                    conf = Confidence.CONFIRMED
                    title = f"Session Cookie '{cookie_name}' Missing 'HttpOnly' Attribute"
                    desc = (
                        f"The authentication/session cookie '{cookie_name}' does not include the 'HttpOnly' flag. "
                        "Without this attribute, client-side JavaScript can read the cookie value via "
                        "document.cookie, exposing sessions if an XSS vulnerability exists."
                    )
                    impact = "Cross-site scripting (XSS) attacks can immediately exfiltrate the session cookie value, leading to account takeover."
                    remediation = f"Append '; HttpOnly' to the Set-Cookie directive for session cookie '{cookie_name}'."
                    score = 4.5
                else:
                    sev = Severity.LOW
                    conf = Confidence.LIKELY
                    title = f"Cookie '{cookie_name}' Missing 'HttpOnly' Attribute"
                    desc = (
                        f"The cookie '{cookie_name}' does not include the 'HttpOnly' flag. "
                        "The application's purpose for this cookie could not be verified automatically. "
                        "If this cookie stores session or security state, absence of HttpOnly permits script access."
                    )
                    impact = "If this cookie contains session data, client script execution could lead to unauthorized cookie exfiltration."
                    remediation = f"Append '; HttpOnly' to the Set-Cookie directive for '{cookie_name}' if it contains sensitive state."
                    score = 3.0

                findings.append(
                    RawFinding(
                        rule_id="COOKIE_MISSING_HTTPONLY",
                        title=title,
                        description=desc,
                        category="Session Management",
                        severity=sev,
                        confidence=conf,
                        affected_url=response.url,
                        evidence=f"Sanitized Set-Cookie: {sanitized_cookie}",
                        detection_method="Passive inspection of Set-Cookie response header.",
                        reproduction_steps=f"Inspect Set-Cookie header on GET {response.url}.",
                        impact=impact,
                        remediation=remediation,
                        cwe_id="CWE-1004",
                        heuristic_score=score,
                        response_status=response.status_code,
                        method=response.method,
                        cookie_name=cookie_name,
                        cookie_category=cookie_purpose,
                    )
                )

            # 3. Check SameSite attribute
            samesite_val = attr_dict.get("samesite", "").lower()
            if not samesite_val or samesite_val not in ("lax", "strict"):
                if cookie_purpose == "preference":
                    sev = Severity.INFORMATIONAL
                    conf = Confidence.INFORMATIONAL
                    title = f"Cookie '{cookie_name}' Missing or Permissive 'SameSite' Attribute (Preference Cookie)"
                    desc = (
                        f"The cookie '{cookie_name}' does not specify SameSite=Lax or SameSite=Strict. "
                        f"Because '{cookie_name}' appears to store non-sensitive display or preference data, "
                        "cross-site transmission does not compromise authenticated operations."
                    )
                    impact = "Minimal; preference cookies sent with cross-site requests do not authorize privileged actions."
                    remediation = f"Set '; SameSite=Lax' or '; SameSite=Strict' for cookie '{cookie_name}' as a defense-in-depth measure."
                    score = 1.0
                elif cookie_purpose == "session_auth":
                    sev = Severity.LOW
                    conf = Confidence.CONFIRMED
                    title = (
                        f"Session Cookie '{cookie_name}' Missing or Permissive 'SameSite' Attribute"
                    )
                    desc = (
                        f"The session cookie '{cookie_name}' either omits the 'SameSite' attribute or sets it "
                        f"to '{samesite_val or 'None'}'. A strict or lax SameSite attribute prevents "
                        "the browser from sending the cookie with cross-site requests, mitigating CSRF."
                    )
                    impact = "Elevated risk of Cross-Site Request Forgery (CSRF) on authenticated actions."
                    remediation = f"Set '; SameSite=Lax' or '; SameSite=Strict' for session cookie '{cookie_name}'."
                    score = 3.5
                else:
                    sev = Severity.LOW
                    conf = Confidence.LIKELY
                    title = f"Cookie '{cookie_name}' Missing or Permissive 'SameSite' Attribute"
                    desc = (
                        f"The cookie '{cookie_name}' either omits the 'SameSite' attribute or sets it "
                        f"to '{samesite_val or 'None'}'. The cookie purpose is unverified."
                    )
                    impact = (
                        "If used for stateful operations, could increase susceptibility to CSRF."
                    )
                    remediation = (
                        f"Set '; SameSite=Lax' or '; SameSite=Strict' for cookie '{cookie_name}'."
                    )
                    score = 2.5

                findings.append(
                    RawFinding(
                        rule_id="COOKIE_INSECURE_SAMESITE",
                        title=title,
                        description=desc,
                        category="Session Management",
                        severity=sev,
                        confidence=conf,
                        affected_url=response.url,
                        evidence=f"Sanitized Set-Cookie: {sanitized_cookie}",
                        detection_method="Passive inspection of Set-Cookie response header.",
                        reproduction_steps=f"Inspect Set-Cookie header on GET {response.url}.",
                        impact=impact,
                        remediation=remediation,
                        cwe_id="CWE-1275",
                        heuristic_score=score,
                        response_status=response.status_code,
                        method=response.method,
                        cookie_name=cookie_name,
                        cookie_category=cookie_purpose,
                    )
                )

        return findings
