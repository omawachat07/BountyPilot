"""Finding deduplication, correlation, evidence aggregation, and root-cause analysis."""

import hashlib
import re
from collections import defaultdict

from bountypilot.analyzers.base import RawFinding
from bountypilot.analyzers.catalog import enrich_finding_metadata
from bountypilot.core.enums import Confidence, FindingStatus, Severity
from bountypilot.evidence.redactor import sanitize_text_snippet
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.findings.scoring import calculate_heuristic_score

SEVERITY_ORDER = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFORMATIONAL: 1,
}

# Rules that require an existing, non-404 resource
REQUIRE_VALID_RESOURCE_RULES = {
    "SEC_HDR_NO_CSP",
    "SEC_HDR_NO_HSTS",
    "SEC_HDR_NO_XCTO",
    "SEC_HDR_NO_CLICKJACKING_DEFENSE",
    "SEC_HDR_NO_REFERRER_POLICY",
    "CORS_WILDCARD_WITH_CREDENTIALS",
    "CORS_ORIGIN_REFLECTION_WITH_CREDENTIALS",
    "CORS_ORIGIN_REFLECTION_ANONYMOUS",
    "CORS_NULL_ORIGIN_ALLOWED",
    "CACHE_SENSITIVE_ENDPOINT",
    "DIR_LISTING_ENABLED",
    "SENSITIVE_GIT_EXPOSED",
    "SENSITIVE_ENV_EXPOSED",
    "SENSITIVE_BACKUP_EXPOSED",
    "SENSITIVE_CONFIG_EXPOSED",
    "FORM_PASSWORD_OVER_HTTP",
    "AUTH_CLEARTEXT_LOGIN_FORM",
    "COOKIE_MISSING_HTTPONLY",
    "COOKIE_INSECURE_SAMESITE",
    "COOKIE_MISSING_SECURE",
}


def generate_deterministic_finding_id(engagement_id: str, rule_id: str) -> str:
    """Generate a stable finding identifier for an engagement and rule."""
    payload = f"{engagement_id}:{rule_id}".encode()
    hash_hex = hashlib.sha256(payload).hexdigest()[:16]
    return f"BP-{hash_hex.upper()}"


def extract_cookie_name_from_finding(title: str, evidence: str) -> str:
    """Extract cookie name from finding title or evidence snippet."""
    # Try finding title quotes first: e.g. Cookie 'language' Missing...
    match = re.search(r"Cookie\s+'([^']+)'", title, re.IGNORECASE)
    if match:
        return match.group(1).strip()
    match2 = re.search(r"Set-Cookie:\s*([a-zA-Z0-9_\-]+)=", evidence, re.IGNORECASE)
    if match2:
        return match2.group(1).strip()
    return "cookie"


class FindingCorrelator:
    """Deduplicates raw analyzer findings into consolidated, actionable findings with root-cause correlation."""

    @staticmethod
    def correlate(
        engagement_id: str,
        raw_findings: list[RawFinding],
        environment: str | None = None,
        target_hostname: str | None = None,
        endpoint_status_map: dict[str, int] | None = None,
    ) -> list[Finding]:
        """
        Group and merge raw findings by rule_id across all scanned endpoints.

        Performs:
        1. 404/non-existent endpoint filtering for page-level rules.
        2. Environment-aware severity adjustment (local lab loopback vs production).
        3. Root-cause correlation and primary vs supporting finding designation.
        4. Evidence aggregation with response status provenance.
        """
        # Determine if target is operating in a local lab or loopback environment
        is_local_lab = bool(
            (environment and environment.lower() in ("local-lab", "lab", "development", "local"))
            or (
                target_hostname
                and (
                    target_hostname.lower() in ("localhost", "127.0.0.1", "::1", "0.0.0.0")
                    or target_hostname.startswith("127.")
                )
            )
        )

        # Phase 1: Filter raw findings to reject 404 endpoints on page-level rules
        status_map = endpoint_status_map or {}
        valid_raw_findings: list[RawFinding] = []
        for rf in raw_findings:
            ep_status = rf.response_status or status_map.get(rf.affected_url)
            # If endpoint returned 404/410 and rule requires a valid resource, reject
            if ep_status in (404, 410) and rf.rule_id in REQUIRE_VALID_RESOURCE_RULES:
                continue
            valid_raw_findings.append(rf)

        # Phase 2: Group raw findings by rule_id
        grouped: dict[str, list[RawFinding]] = defaultdict(list)
        for rf in valid_raw_findings:
            grouped[rf.rule_id].append(rf)

        consolidated: list[Finding] = []

        for rule_id, items in grouped.items():
            first = items[0]

            # Collect unique affected URLs in order (excluding 404s if known)
            affected_urls_set: set[str] = set()
            affected_urls: list[str] = []
            for item in items:
                ep_status = item.response_status or status_map.get(item.affected_url)
                if ep_status in (404, 410) and rule_id in REQUIRE_VALID_RESOURCE_RULES:
                    continue
                if item.affected_url not in affected_urls_set:
                    affected_urls_set.add(item.affected_url)
                    affected_urls.append(item.affected_url)

            # If no affected URLs remain after 404 filtering, skip finding
            if not affected_urls and items:
                continue

            # Build sanitized evidence items with status provenance
            evidence_items: list[EvidenceItem] = []
            seen_evidence: set[tuple[str, str]] = set()
            for item in items:
                ep_status = item.response_status or status_map.get(item.affected_url)
                if ep_status in (404, 410) and rule_id in REQUIRE_VALID_RESOURCE_RULES:
                    continue
                sanitized_snippet = sanitize_text_snippet(item.evidence)
                key = (item.affected_url, sanitized_snippet)
                if key not in seen_evidence:
                    seen_evidence.add(key)
                    evidence_items.append(
                        EvidenceItem(
                            url=item.affected_url,
                            snippet=sanitized_snippet,
                            response_status=ep_status,
                            method=item.method or "GET",
                            headers_snippet=item.headers_snippet,
                        )
                    )

            # Determine highest severity among instances
            highest_sev = max(items, key=lambda x: SEVERITY_ORDER.get(x.severity, 0)).severity

            # Determine confidence (if any instance needs manual review, retain that)
            if any(x.confidence == Confidence.MANUAL_VERIFICATION for x in items):
                conf = Confidence.MANUAL_VERIFICATION
            else:
                conf = first.confidence

            # Environmental adjustment for cleartext HTTP on local lab / loopback targets
            finding_title = first.title
            finding_desc = first.description
            finding_impact = first.impact
            env_context: str | None = None

            if rule_id == "TRANS_CLEARTEXT_HTTP":
                if is_local_lab:
                    env_context = "local-lab"
                    highest_sev = Severity.LOW
                    conf = Confidence.CONFIRMED
                    finding_title = "Cleartext HTTP Communication Detected (Local Lab Environment)"
                    finding_desc = (
                        "The application served assessment endpoints over unencrypted cleartext HTTP on a "
                        "local loopback interface (127.0.0.1 / localhost). In a local lab or development "
                        "environment, loopback traffic is confined to internal host inter-process communication "
                        "and cannot be sniffed across the public Internet. However, unencrypted HTTP must not "
                        "be deployed to staging or production environments where traffic traverses shared networks."
                    )
                    finding_impact = (
                        "Minimal in local lab testing; loopback traffic cannot be passively intercepted across "
                        "public network transit. If deployed to production without TLS, traffic would be vulnerable "
                        "to eavesdropping and active tampering."
                    )
                else:
                    env_context = "production"

            # Calculate heuristic score
            score = calculate_heuristic_score(
                severity=highest_sev,
                confidence=conf,
                affected_endpoint_count=len(affected_urls),
            )

            stable_id = generate_deterministic_finding_id(engagement_id, rule_id)
            owasp, wstg, cwe = enrich_finding_metadata(
                rule_id, first.owasp_category, first.wstg_id, first.cwe_id
            )

            finding = Finding(
                finding_id=stable_id,
                engagement_id=engagement_id,
                rule_id=rule_id,
                title=finding_title,
                description=finding_desc,
                category=first.category,
                severity=highest_sev,
                confidence=conf,
                affected_urls=affected_urls,
                evidence_items=evidence_items,
                detection_method=first.detection_method,
                reproduction_steps=first.reproduction_steps,
                impact=finding_impact,
                remediation=first.remediation,
                cwe_id=cwe,
                heuristic_score=score,
                status=FindingStatus.OPEN,
                owasp_category=owasp,
                wstg_id=wstg,
                manual_review_notes=first.manual_review_notes,
                environmental_context=env_context,
            )
            consolidated.append(finding)

        # Phase 3: Root-Cause Correlation & Primary vs Supporting Designation
        FindingCorrelator._assign_root_causes(consolidated)

        # Sort findings by severity descending, then heuristic score descending
        consolidated.sort(
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 0), f.heuristic_score),
            reverse=True,
        )
        return consolidated

    @staticmethod
    def _assign_root_causes(findings: list[Finding]) -> None:
        """
        Assign root_cause_id, root_cause_title, is_primary, and correlated_finding_ids.

        Identifies:
        - Duplicate cleartext login form rules (FORM_PASSWORD_OVER_HTTP & AUTH_CLEARTEXT_LOGIN_FORM).
        - Multiple cookie security flags for the same cookie.
        - Related cleartext transport findings.
        - Related defensive security headers.
        - Related technology/version disclosure findings.
        - CORS policy misconfigurations.
        """
        findings_by_rule = {f.rule_id: f for f in findings}

        # 1. Cleartext Login Form duplicate rules
        # Both FORM_PASSWORD_OVER_HTTP and AUTH_CLEARTEXT_LOGIN_FORM describe the same root issue
        login_form_rules = ["FORM_PASSWORD_OVER_HTTP", "AUTH_CLEARTEXT_LOGIN_FORM"]
        present_login_rules = [r for r in login_form_rules if r in findings_by_rule]

        if len(present_login_rules) >= 2:
            f_primary = findings_by_rule["FORM_PASSWORD_OVER_HTTP"]
            f_supporting = findings_by_rule["AUTH_CLEARTEXT_LOGIN_FORM"]

            rc_id = "RC-CLEARTEXT-LOGIN-FORM"
            rc_title = "Insecure Cleartext Transmission of Login Credentials"

            f_primary.root_cause_id = rc_id
            f_primary.root_cause_title = rc_title
            f_primary.is_primary = True
            f_primary.correlated_finding_ids = [f_supporting.finding_id]

            f_supporting.root_cause_id = rc_id
            f_supporting.root_cause_title = rc_title
            f_supporting.is_primary = False
            f_supporting.correlated_finding_ids = [f_primary.finding_id]
        elif len(present_login_rules) == 1:
            f = findings_by_rule[present_login_rules[0]]
            f.root_cause_id = "RC-CLEARTEXT-LOGIN-FORM"
            f.root_cause_title = "Insecure Cleartext Transmission of Login Credentials"
            f.is_primary = True

        # 2. Cookie Security Flags Correlation (per cookie)
        cookie_findings: list[Finding] = [
            f for f in findings if f.rule_id.startswith("COOKIE_")
        ]
        cookies_grouped: dict[str, list[Finding]] = defaultdict(list)
        for cf in cookie_findings:
            c_name = extract_cookie_name_from_finding(
                cf.title,
                cf.evidence_items[0].snippet if cf.evidence_items else "",
            )
            cookies_grouped[c_name.lower()].append(cf)

        for c_name_clean, c_findings in cookies_grouped.items():
            rc_id = f"RC-COOKIE-FLAGS-{c_name_clean}"
            rc_title = f"Missing Cookie Security Flags on '{c_name_clean}'"
            all_c_ids = [f.finding_id for f in c_findings]

            # Primary is highest severity finding, or first in order
            c_findings.sort(
                key=lambda x: SEVERITY_ORDER.get(x.severity, 0),
                reverse=True,
            )
            for idx, cf in enumerate(c_findings):
                cf.root_cause_id = rc_id
                cf.root_cause_title = rc_title
                cf.is_primary = (idx == 0)
                cf.correlated_finding_ids = [fid for fid in all_c_ids if fid != cf.finding_id]

        # 3. Defensive Security Headers
        header_rules = {
            "SEC_HDR_NO_CSP",
            "SEC_HDR_NO_HSTS",
            "SEC_HDR_NO_XCTO",
            "SEC_HDR_NO_CLICKJACKING_DEFENSE",
            "SEC_HDR_NO_REFERRER_POLICY",
        }
        header_findings = [f for f in findings if f.rule_id in header_rules]
        for hf in header_findings:
            if not hf.root_cause_id:
                hf.root_cause_id = "RC-DEFENSIVE-HEADERS"
                hf.root_cause_title = "Missing HTTP Defensive Security Headers"
                hf.is_primary = True

        # 4. CORS Policy
        cors_rules = {
            "CORS_WILDCARD_WITH_CREDENTIALS",
            "CORS_ORIGIN_REFLECTION_WITH_CREDENTIALS",
            "CORS_ORIGIN_REFLECTION_ANONYMOUS",
            "CORS_NULL_ORIGIN_ALLOWED",
        }
        cors_findings = [f for f in findings if f.rule_id in cors_rules]
        cors_findings.sort(
            key=lambda x: SEVERITY_ORDER.get(x.severity, 0),
            reverse=True,
        )
        all_cors_ids = [f.finding_id for f in cors_findings]
        for idx, cf in enumerate(cors_findings):
            if not cf.root_cause_id:
                cf.root_cause_id = "RC-CORS-POLICY"
                cf.root_cause_title = "Cross-Origin Resource Sharing (CORS) Policy Configuration"
                cf.is_primary = (idx == 0)
                cf.correlated_finding_ids = [fid for fid in all_cors_ids if fid != cf.finding_id]

        # 5. Technology & Version Disclosure
        info_rules = ["INFO_VERSION_DISCLOSURE", "INFO_BANNER_DISCLOSURE"]
        present_info = [r for r in info_rules if r in findings_by_rule]
        if len(present_info) >= 2:
            f_ver = findings_by_rule["INFO_VERSION_DISCLOSURE"]
            f_ban = findings_by_rule["INFO_BANNER_DISCLOSURE"]
            rc_id = "RC-INFO-DISCLOSURE"
            rc_title = "Server Technology & Version Information Disclosure"
            f_ver.root_cause_id = rc_id
            f_ver.root_cause_title = rc_title
            f_ver.is_primary = True
            f_ver.correlated_finding_ids = [f_ban.finding_id]

            f_ban.root_cause_id = rc_id
            f_ban.root_cause_title = rc_title
            f_ban.is_primary = False
            f_ban.correlated_finding_ids = [f_ver.finding_id]
        elif len(present_info) == 1:
            f = findings_by_rule[present_info[0]]
            f.root_cause_id = "RC-INFO-DISCLOSURE"
            f.root_cause_title = "Server Technology & Version Information Disclosure"
            f.is_primary = True

        # 6. Unassigned / Standalone rules
        for f in findings:
            if not f.root_cause_id:
                if f.rule_id == "TRANS_CLEARTEXT_HTTP":
                    f.root_cause_id = "RC-CLEARTEXT-TRANSPORT"
                    f.root_cause_title = "Unencrypted Cleartext HTTP Transport"
                    f.is_primary = True
                elif f.rule_id == "DIR_LISTING_ENABLED":
                    f.root_cause_id = "RC-DIR-LISTING"
                    f.root_cause_title = "Web Server Directory Listing Enabled"
                    f.is_primary = True
                elif f.rule_id == "CACHE_SENSITIVE_ENDPOINT":
                    f.root_cause_id = "RC-CACHE-POLICY"
                    f.root_cause_title = "Non-Restrictive Cache Directives on Sensitive Endpoints"
                    f.is_primary = True
                elif f.rule_id.startswith("INJ_SQL"):
                    f.root_cause_id = "RC-INJECTION-SQL"
                    f.root_cause_title = "SQL Injection Error Signatures"
                    f.is_primary = True
                elif f.rule_id.startswith("INJ_COMMAND"):
                    f.root_cause_id = "RC-INJECTION-COMMAND"
                    f.root_cause_title = "Command Shell Error Signatures"
                    f.is_primary = True
                elif f.rule_id.startswith("INJ_REFLECTED_XSS"):
                    f.root_cause_id = "RC-INJECTION-XSS"
                    f.root_cause_title = "Unescaped HTML Parameter Reflection"
                    f.is_primary = True
                elif f.rule_id.startswith("INJ_SSRF"):
                    f.root_cause_id = "RC-INJECTION-SSRF"
                    f.root_cause_title = "Server-Side Request Forgery Indicator"
                    f.is_primary = True
                elif f.rule_id.startswith("API_"):
                    f.root_cause_id = "RC-API-ARCHITECTURE"
                    f.root_cause_title = "API Security and Endpoint Architecture Flaw"
                    f.is_primary = True
                elif f.rule_id.startswith("AUTH_IDOR") or f.rule_id.startswith("INPUT_PRIVILEGED"):
                    f.root_cause_id = "RC-ACCESS-CONTROL"
                    f.root_cause_title = "Access Control and Direct Object Reference Indicator"
                    f.is_primary = True
                elif f.rule_id.startswith("LOGIC_"):
                    f.root_cause_id = "RC-BUSINESS-LOGIC"
                    f.root_cause_title = "Business Logic and Transaction Boundary Anomaly"
                    f.is_primary = True
                elif f.rule_id.startswith("BP-LLM"):
                    f.root_cause_id = "RC-AI-SECURITY"
                    f.root_cause_title = "AI / LLM Application Security Weakness"
                    f.is_primary = True
                else:
                    f.root_cause_id = f"RC-{f.rule_id}"
                    f.root_cause_title = f.title
                    f.is_primary = True
