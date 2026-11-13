"""Finding deduplication, correlation, and evidence aggregation."""

import hashlib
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


def generate_deterministic_finding_id(engagement_id: str, rule_id: str) -> str:
    """Generate a stable finding identifier for an engagement and rule."""
    payload = f"{engagement_id}:{rule_id}".encode()
    hash_hex = hashlib.sha256(payload).hexdigest()[:16]
    return f"BP-{hash_hex.upper()}"


class FindingCorrelator:
    """Deduplicates raw analyzer findings into consolidated, actionable findings."""

    @staticmethod
    def correlate(
        engagement_id: str,
        raw_findings: list[RawFinding],
    ) -> list[Finding]:
        """
        Group and merge raw findings by rule_id across all scanned endpoints.
        """
        grouped: dict[str, list[RawFinding]] = defaultdict(list)
        for rf in raw_findings:
            grouped[rf.rule_id].append(rf)

        consolidated: list[Finding] = []

        for rule_id, items in grouped.items():
            first = items[0]

            # Collect unique affected URLs in order
            affected_urls_set: set[str] = set()
            affected_urls: list[str] = []
            for item in items:
                if item.affected_url not in affected_urls_set:
                    affected_urls_set.add(item.affected_url)
                    affected_urls.append(item.affected_url)

            # Build sanitized evidence items
            evidence_items: list[EvidenceItem] = []
            seen_evidence: set[tuple[str, str]] = set()
            for item in items:
                sanitized_snippet = sanitize_text_snippet(item.evidence)
                key = (item.affected_url, sanitized_snippet)
                if key not in seen_evidence:
                    seen_evidence.add(key)
                    evidence_items.append(
                        EvidenceItem(
                            url=item.affected_url,
                            snippet=sanitized_snippet,
                        )
                    )

            # Determine highest severity among instances
            highest_sev = max(items, key=lambda x: SEVERITY_ORDER.get(x.severity, 0)).severity

            # Determine confidence (if any instance needs manual review, retain that)
            if any(x.confidence == Confidence.MANUAL_VERIFICATION for x in items):
                conf = Confidence.MANUAL_VERIFICATION
            else:
                conf = first.confidence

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
                title=first.title,
                description=first.description,
                category=first.category,
                severity=highest_sev,
                confidence=conf,
                affected_urls=affected_urls,
                evidence_items=evidence_items,
                detection_method=first.detection_method,
                reproduction_steps=first.reproduction_steps,
                impact=first.impact,
                remediation=first.remediation,
                cwe_id=cwe,
                heuristic_score=score,
                status=FindingStatus.OPEN,
                owasp_category=owasp,
                wstg_id=wstg,
                manual_review_notes=first.manual_review_notes,
            )
            consolidated.append(finding)

        # Sort findings by severity descending, then heuristic score descending
        consolidated.sort(
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 0), f.heuristic_score),
            reverse=True,
        )
        return consolidated
