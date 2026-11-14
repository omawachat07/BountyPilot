"""Analyzer evaluating HTML form markup for transmission security and CSRF indicators."""

from html.parser import HTMLParser

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse

CSRF_TOKEN_HINTS = {
    "csrf",
    "xsrf",
    "_csrf",
    "_token",
    "token",
    "authenticity_token",
    "anti_forgery",
    "nonce",
}


class FormInspector(HTMLParser):
    """HTML parser specifically extracting detailed form attributes and input elements."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, object]] = []
        self._current_form: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_dict = {k.lower(): (v or "") for k, v in attrs}

        if tag == "form":
            self._current_form = {
                "action": attr_dict.get("action", ""),
                "method": attr_dict.get("method", "GET").upper(),
                "inputs": [],
                "has_password": False,
                "has_csrf_token": False,
            }

        elif tag == "input" and self._current_form is not None:
            input_type = attr_dict.get("type", "text").lower()
            name = attr_dict.get("name", "").lower()

            inputs_list = self._current_form["inputs"]
            assert isinstance(inputs_list, list)
            inputs_list.append({"name": name, "type": input_type})

            if input_type == "password":
                self._current_form["has_password"] = True

            if any(hint in name for hint in CSRF_TOKEN_HINTS):
                self._current_form["has_csrf_token"] = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


class HtmlFormAnalyzer(BaseAnalyzer):
    """Passively inspects HTML forms for transmission security and CSRF token presence."""

    @property
    def analyzer_id(self) -> str:
        return "passive.forms"

    @property
    def name(self) -> str:
        return "HTML Form Security Analyzer"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []

        ct = response.content_type
        if not ("text/html" in ct or "application/xhtml+xml" in ct):
            return findings

        inspector = FormInspector()
        try:
            inspector.feed(response.text)
        except Exception:
            return findings

        for form in inspector.forms:
            action = str(form.get("action", ""))
            method = str(form.get("method", "GET")).upper()
            has_password = bool(form.get("has_password", False))
            has_csrf = bool(form.get("has_csrf_token", False))

            # 1. Insecure HTTP action on HTTPS page
            if response.url.startswith("https://") and action.lower().startswith("http://"):
                findings.append(
                    RawFinding(
                        rule_id="FORM_INSECURE_ACTION_HTTP",
                        title="Form Submits Data Over Cleartext HTTP",
                        description=(
                            "The form action specifies an unencrypted cleartext 'http://' destination. "
                            "Submitted form fields will be transmitted in cleartext."
                        ),
                        category="Transmission Security",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        affected_url=response.url,
                        evidence=f"Form Action: '{action}', Method: '{method}'.",
                        detection_method="Passive inspection of HTML <form action> attribute.",
                        reproduction_steps=f"Inspect form attributes in source of {response.url}.",
                        impact="User-submitted credentials or inputs can be intercepted by an active network eavesdropper.",
                        remediation="Ensure form action URLs use HTTPS or relative paths.",
                        cwe_id="CWE-319",
                        heuristic_score=7.0,
                        response_status=response.status_code,
                        method=response.method,
                    )
                )

            # 2. Password input served over plain HTTP
            if response.url.startswith("http://") and has_password:
                findings.append(
                    RawFinding(
                        rule_id="FORM_PASSWORD_OVER_HTTP",
                        title="Password Form Served Over Cleartext HTTP",
                        description=(
                            "A password input form is served over an unencrypted cleartext HTTP channel. "
                            "Even if the form action uses HTTPS, an active attacker can alter the form "
                            "action in transit to steal user credentials."
                        ),
                        category="Transmission Security",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        affected_url=response.url,
                        evidence=f"Form contains password input on cleartext page: {response.url} (HTTP {response.status_code})",
                        detection_method="Passive inspection of <input type='password'> over HTTP.",
                        reproduction_steps=f"View form with password field on {response.url}.",
                        impact="Credentials can be stolen via network interception or man-in-the-middle script injection.",
                        remediation="Host all authentication and credential forms exclusively over HTTPS.",
                        cwe_id="CWE-319",
                        heuristic_score=7.5,
                        response_status=response.status_code,
                        method=response.method,
                    )
                )

            # 3. State-changing POST form missing apparent anti-CSRF token
            if method == "POST" and not has_csrf:
                findings.append(
                    RawFinding(
                        rule_id="FORM_MISSING_APPARENT_CSRF",
                        title="State-Changing Form Missing Apparent Anti-CSRF Token",
                        description=(
                            "The POST form does not contain any hidden input fields with recognizable "
                            "anti-CSRF token names (e.g. 'csrf', 'token', 'nonce')."
                        ),
                        category="Cross-Site Request Forgery",
                        severity=Severity.LOW,
                        confidence=Confidence.MANUAL_VERIFICATION,
                        affected_url=response.url,
                        evidence=f"Form Action: '{action}', Method: 'POST'. No common CSRF input name detected.",
                        detection_method="Passive heuristic inspection of form input elements.",
                        reproduction_steps=f"Inspect form fields on {response.url} for anti-CSRF tokens.",
                        impact="If the application relies solely on cookies without SameSite protection, attackers could perform unauthorized actions.",
                        remediation="Implement synchronized anti-CSRF tokens in form submissions or utilize SameSite=Strict cookies.",
                        cwe_id="CWE-352",
                        heuristic_score=3.0,
                        manual_review_notes=(
                            "Observation requiring manual verification. The application might enforce CSRF defenses "
                            "via custom HTTP headers, SameSite cookies, or non-standard token names."
                        ),
                        response_status=response.status_code,
                        method=response.method,
                    )
                )

        return findings
