"""Markdown report generator for professional security assessment documentation."""

from collections import Counter

from bountypilot.reporting.models import ReportData


def generate_markdown_report(data: ReportData) -> str:
    """Generate professional Markdown assessment report."""
    eng = data.engagement
    target = eng.target_definition
    auth = eng.authorization

    sev_counts = Counter(f.severity.value for f in data.findings)
    lines: list[str] = []

    lines.append(f"# BountyPilot Security Assessment Report: {eng.name}")
    lines.append("")
    lines.append(f"**Report Generated:** {data.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    lines.append("")

    # 1. Executive Summary
    lines.append("## 1. Executive Summary")
    lines.append("")
    lines.append(
        f"BountyPilot conducted a bounded, non-destructive web application security assessment against "
        f"`{target.normalized_url}`. Testing adhered strictly to defensive safety policies, bounded crawl "
        "limits, and pre-authorized scope rules."
    )
    lines.append("")
    lines.append("| Severity | Finding Count |")
    lines.append("| :--- | :--- |")
    for sev in ["Critical", "High", "Medium", "Low", "Informational"]:
        lines.append(f"| **{sev}** | {sev_counts.get(sev, 0)} |")
    lines.append(f"| **Total Findings** | **{len(data.findings)}** |")
    lines.append("")

    # 2. Scope and Authorization
    lines.append("## 2. Scope and Authorization Record")
    lines.append("")
    lines.append(f"- **Primary Target URL:** `{target.normalized_url}`")
    lines.append(f"- **Hostname:** `{target.hostname}`")
    lines.append(f"- **Scheme:** `{target.scheme.upper()}`")
    lines.append(f"- **Port(s):** `{', '.join(str(p) for p in target.allowed_ports)}`")
    lines.append(
        f"- **Subdomains Authorized:** `{'Yes' if target.allow_subdomains else 'No (Strict Exact Host)'}`"
    )
    lines.append(
        f"- **Private Lab Testing:** `{'Enabled' if target.allow_private_network else 'Disabled (Default Safe)'}`"
    )
    if auth:
        lines.append(f"- **Authorized By Analyst:** `{auth.analyst_name}`")
        lines.append(
            f"- **Authorization Timestamp:** `{auth.acknowledged_at.strftime('%Y-%m-%d %H:%M:%S UTC')}`"
        )
        lines.append(f'- **Assertion Statement:** *"{auth.assertion_text}"*')
    lines.append("")

    # 3. Assessment Telemetry
    lines.append("## 3. Assessment Telemetry")
    lines.append("")
    lines.append(f"- **In-Scope Endpoints Discovered:** {len(data.endpoints)}")
    lines.append(f"- **Security Checks Executed:** {len(data.checks)}")
    passed_checks = sum(1 for c in data.checks if c.status.value == "Passed")
    failed_checks = sum(1 for c in data.checks if c.status.value == "Failed")
    incomplete_checks = sum(1 for c in data.checks if c.status.value == "Incomplete")
    manual_review_checks = sum(1 for c in data.checks if c.status.value == "Manual Review")
    lines.append(f"- **Checks Passed:** {passed_checks}")
    lines.append(f"- **Weaknesses Flagged:** {failed_checks}")
    lines.append(f"- **Checks Incomplete/Skipped:** {incomplete_checks}")
    lines.append(f"- **Manual Review Items:** {manual_review_checks}")
    lines.append("")

    # 4. Detailed Findings
    lines.append("## 4. Security Findings")
    lines.append("")
    if not data.findings:
        lines.append(
            "No security weaknesses or misconfigurations were identified within the bounded assessment scope."
        )
        lines.append("")
    else:
        for idx, f in enumerate(data.findings, 1):
            lines.append(f"### 4.{idx} [{f.severity.value}] {f.title}")
            lines.append("")
            lines.append(f"- **Finding ID:** `{f.finding_id}`")
            lines.append(f"- **Rule ID:** `{f.rule_id}`")
            lines.append(f"- **Category:** {f.category}")
            lines.append(f"- **Severity:** **{f.severity.value}**")
            lines.append(f"- **Confidence:** {f.confidence.value}")
            lines.append(f"- **BountyPilot Heuristic Score:** `{f.heuristic_score} / 10.0`")
            if f.cwe_id:
                lines.append(f"- **CWE:** `{f.cwe_id}`")
            lines.append(f"- **Status:** `{f.status.value}`")
            lines.append("")
            lines.append(f"**Description:**  \n{f.description}")
            lines.append("")
            lines.append(f"**Impact:**  \n{f.impact}")
            lines.append("")
            lines.append("**Affected Endpoints:**")
            for u in f.affected_urls:
                lines.append(f"- `{u}`")
            lines.append("")
            lines.append(f"**Reproduction Steps (Non-Destructive):**  \n{f.reproduction_steps}")
            lines.append("")
            lines.append("**Sanitized Evidence:**")
            lines.append("```text")
            for ev in f.evidence_items:
                lines.append(f"[{ev.url}] {ev.snippet}")
            lines.append("```")
            lines.append("")
            lines.append(f"**Remediation Guidance:**  \n{f.remediation}")
            lines.append("")
            if f.manual_review_notes:
                lines.append(f"> **Analyst Review Note:** {f.manual_review_notes}")
                lines.append("")
            lines.append("---")
            lines.append("")

    # 5. Endpoint Inventory
    lines.append("## 5. Discovered Endpoint Inventory")
    lines.append("")
    lines.append("| URL | Method | Status | Content-Type | Size (Bytes) | Depth |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
    for ep in data.endpoints:
        lines.append(
            f"| `{ep.url}` | {ep.method} | {ep.status_code} | {ep.content_type} | {ep.byte_size} | {ep.depth} |"
        )
    lines.append("")

    # 6. Explicit Limitations
    lines.append("## 6. Assessment Limitations & Boundaries")
    lines.append("")
    for lim in data.limitations:
        lines.append(f"- {lim}")
    lines.append("")

    return "\n".join(lines)
