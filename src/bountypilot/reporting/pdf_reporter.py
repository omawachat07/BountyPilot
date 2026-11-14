"""Professional PDF security assessment report generator using ReportLab."""

import html
import io
from collections import Counter
from datetime import UTC, datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from bountypilot.reporting.models import ReportData


def generate_pdf_report(data: ReportData) -> bytes:
    """Generate professional, audit-ready PDF assessment report."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40,
    )

    styles = getSampleStyleSheet()

    # Custom styles
    brand_title_style = ParagraphStyle(
        "BrandTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=22,
        leading=24,
        textColor=colors.HexColor("#0F172A"),
    )
    brand_sub_style = ParagraphStyle(
        "BrandSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#06B6D4"),
    )
    report_type_style = ParagraphStyle(
        "ReportType",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=14,
        alignment=2,
        textColor=colors.HexColor("#10B981"),
    )
    report_meta_style = ParagraphStyle(
        "ReportMeta",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        alignment=2,
        textColor=colors.HexColor("#64748B"),
    )
    subtitle_style = ParagraphStyle(
        "DocSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#64748B"),
        spaceAfter=15,
    )
    h1_style = ParagraphStyle(
        "Heading1_Custom",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=14,
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "Heading2_Custom",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=15,
        textColor=colors.HexColor("#1E293B"),
        spaceBefore=8,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "Body_Custom",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#334155"),
        spaceAfter=4,
    )
    mono_style = ParagraphStyle(
        "Mono_Custom",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#0F172A"),
        backColor=colors.HexColor("#F1F5F9"),
        borderPadding=3,
        spaceAfter=4,
    )
    code_block_style = ParagraphStyle(
        "CodeBlock_Custom",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#E2E8F0"),
        backColor=colors.HexColor("#0F172A"),
        borderPadding=5,
        spaceAfter=6,
    )
    callout_style = ParagraphStyle(
        "Callout_Custom",
        parent=styles["Normal"],
        fontName="Helvetica-Oblique",
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#065F46"),
        backColor=colors.HexColor("#ECFDF5"),
        borderPadding=5,
        spaceAfter=6,
    )

    story = []

    # Branded Header Table
    gen_time = (
        data.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC")
        if data.generated_at
        else datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    )
    header_table_data = [
        [
            Paragraph("<b>Bounty<font color='#06B6D4'>Pilot</font></b>", brand_title_style),
            Paragraph("EXECUTIVE SECURITY REPORT", report_type_style),
        ],
        [
            Paragraph("DEFENSIVE APPSEC PLATFORM &bull; v2.0.0", brand_sub_style),
            Paragraph(f"Generated: {gen_time}", report_meta_style),
        ],
    ]
    header_table = Table(header_table_data, colWidths=[3.5 * inch, 3.8 * inch])
    header_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    story.append(header_table)
    story.append(Spacer(1, 8))
    story.append(
        HRFlowable(width="100%", thickness=2, color=colors.HexColor("#06B6D4"), spaceAfter=12)
    )

    # Target Metadata Bar
    target_summary = (
        f"Target: <b>{html.escape(data.engagement.name)}</b> &nbsp;|&nbsp; "
        f"URL: <code>{html.escape(data.engagement.target_definition.normalized_url)}</code> &nbsp;|&nbsp; "
        f"Scope Status: <b>{'AUTHORIZED' if data.engagement.is_authorized else 'UNAUTHORIZED'}</b>"
    )
    story.append(Paragraph(target_summary, subtitle_style))
    story.append(Spacer(1, 6))

    # 1. Executive Summary & Findings Posture
    story.append(Paragraph("1. Executive Summary & Posture Breakdown", h1_style))
    story.append(
        Paragraph(
            f"BountyPilot conducted a bounded, non-destructive web application security assessment against target "
            f"<b>{html.escape(data.engagement.target_definition.normalized_url)}</b>. Testing strictly adhered to defensive authorization "
            f"boundaries, safe request limits, and sanitized evidence collection.",
            body_style,
        )
    )

    t_def = data.engagement.target_definition
    is_lab = (
        t_def.environment.lower() == "local-lab"
        or t_def.hostname.lower() in ("127.0.0.1", "localhost", "::1")
        or t_def.hostname.startswith("127.")
    )
    if is_lab:
        env_note = (
            "<b>Environmental Context (Local Lab):</b> Target is operating on a local loopback interface "
            f"({html.escape(t_def.hostname)}). Unencrypted HTTP communication reflects local host testing rather than "
            "public Internet transmission exposure. Severity and exploitability have been contextualized accordingly."
        )
    else:
        env_note = (
            f"<b>Environmental Context (Production):</b> Target is an external endpoint ({html.escape(t_def.hostname)}). "
            "Transport and configuration weaknesses represent real Internet-facing risk."
        )
    story.append(Paragraph(env_note, callout_style))
    story.append(Spacer(1, 4))

    unique_rc_count = len({f.root_cause_id for f in data.findings if f.root_cause_id})
    primary_count = sum(1 for f in data.findings if f.is_primary)
    supporting_count = len(data.findings) - primary_count

    root_cause_summary = (
        f"<b>Deduplication & Correlation Summary:</b> Identified <b>{len(data.findings)}</b> total technical observation(s) "
        f"correlated into <b>{unique_rc_count}</b> distinct security root cause(s) "
        f"({primary_count} primary vulnerability record(s), {supporting_count} correlated supporting observation(s))."
    )
    story.append(Paragraph(root_cause_summary, body_style))
    story.append(Spacer(1, 4))

    sev_counts = Counter(f.severity.value for f in data.findings)
    summary_data = [
        ["Severity Level", "Finding Count", "Risk Impact Summary"],
        [
            "Critical",
            str(sev_counts.get("Critical", 0)),
            "Immediate direct compromise or authentication bypass",
        ],
        [
            "High",
            str(sev_counts.get("High", 0)),
            "Significant weakness requiring remediation prior to release",
        ],
        ["Medium", str(sev_counts.get("Medium", 0)), "Security configuration or session weakness"],
        ["Low", str(sev_counts.get("Low", 0)), "Hardening omission or missing defensive headers"],
        [
            "Informational",
            str(sev_counts.get("Informational", 0)),
            "Target observation, banner disclosure, or diagnostic note",
        ],
    ]
    summary_table = Table(summary_data, colWidths=[1.4 * inch, 1.0 * inch, 4.4 * inch])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("ALIGN", (1, 0), (1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("TEXTCOLOR", (0, 1), (0, 1), colors.HexColor("#EF4444")),  # Critical
                ("TEXTCOLOR", (0, 2), (0, 2), colors.HexColor("#F97316")),  # High
                ("TEXTCOLOR", (0, 3), (0, 3), colors.HexColor("#D97706")),  # Medium
                ("TEXTCOLOR", (0, 4), (0, 4), colors.HexColor("#0284C7")),  # Low
                ("TEXTCOLOR", (0, 5), (0, 5), colors.HexColor("#64748B")),  # Info
            ]
        )
    )
    story.append(summary_table)
    story.append(Spacer(1, 15))

    # 2. Scope & Authorization Record
    story.append(Paragraph("2. Scope & Authorization Record", h1_style))
    t = data.engagement.target_definition
    auth = data.engagement.authorization
    scope_data = [
        ["Parameter", "Configured Setting / Value"],
        ["Target URL", t.normalized_url],
        ["Target Hostname", f"{t.hostname}:{t.port}"],
        [
            "Subdomain Scope",
            "Permitted (*.domain)" if t.allow_subdomains else "Exact Hostname Only",
        ],
        [
            "Private / Lab Testing",
            "Enabled (Local Lab Only)"
            if t.allow_private_network
            else "Disabled (Public Destinations Only)",
        ],
        ["Allowed Ports", ", ".join(str(p) for p in t.allowed_ports)],
        ["Authorized Analyst", auth.analyst_name if auth else "Unconfirmed"],
        ["Authorization Assertion", auth.assertion_text if auth else "No assertion recorded"],
    ]
    scope_table = Table(scope_data, colWidths=[2.0 * inch, 4.8 * inch])
    scope_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ]
        )
    )
    story.append(scope_table)
    story.append(Spacer(1, 15))

    # 3. Security Findings
    story.append(Paragraph("3. Detailed Security Findings", h1_style))
    if not data.findings:
        story.append(
            Paragraph(
                "No security weaknesses were identified within authorized scope boundaries.",
                body_style,
            )
        )
    else:
        for idx, f in enumerate(data.findings, start=1):
            finding_elements = []
            title_esc = html.escape(f.title)
            role_label = (
                "Primary Vulnerability" if f.is_primary else "Correlated Supporting Observation"
            )
            finding_elements.append(
                Paragraph(
                    f"<b>{idx}. [{f.severity.value}] {title_esc}</b> &nbsp;&nbsp;(Score: {f.heuristic_score}/10.0 &bull; {f.status.value} &bull; <i>{role_label}</i>)",
                    h2_style,
                )
            )
            meta_line = (
                f"<b>Finding ID:</b> {html.escape(f.finding_id)} &nbsp;|&nbsp; <b>Rule:</b> {html.escape(f.rule_id)} &nbsp;|&nbsp; "
                f"<b>CWE:</b> {html.escape(f.cwe_id or 'N/A')} &nbsp;|&nbsp; <b>Confidence:</b> {f.confidence.value}"
            )
            if f.root_cause_title:
                meta_line += f"<br/><b>Root Cause Group:</b> {html.escape(f.root_cause_title)} (<code>{html.escape(f.root_cause_id or '')}</code>)"
            if f.environmental_context:
                meta_line += f" &nbsp;|&nbsp; <b>Context:</b> <code>{html.escape(f.environmental_context)}</code>"
            if f.correlated_finding_ids:
                meta_line += f"<br/><b>Correlated Finding(s):</b> {html.escape(', '.join(f.correlated_finding_ids))}"
            finding_elements.append(Paragraph(meta_line, body_style))

            finding_elements.append(
                Paragraph(f"<b>Description:</b> {html.escape(f.description)}", body_style)
            )
            finding_elements.append(
                Paragraph(f"<b>Impact:</b> {html.escape(f.impact)}", body_style)
            )

            # Affected Endpoints
            endpoints_str = html.escape(", ".join(f.affected_urls))
            finding_elements.append(
                Paragraph(f"<b>Affected Endpoint(s):</b> {endpoints_str}", mono_style)
            )

            # Reproduction steps
            finding_elements.append(
                Paragraph(f"<b>Reproduction:</b> {html.escape(f.reproduction_steps)}", body_style)
            )

            # Evidence Snippets with response status provenance
            if f.evidence_items:
                ev_lines = []
                for item in f.evidence_items[:3]:
                    status_part = f" [HTTP {item.response_status}]" if item.response_status else ""
                    ev_lines.append(f"[{item.method} {item.url}{status_part}]\n{item.snippet}")
                ev_text = "\n".join(ev_lines)
                if len(ev_text) > 800:
                    ev_text = ev_text[:800] + "\n... [TRUNCATED]"
                ev_html = html.escape(ev_text).replace("\n", "<br/>")
                finding_elements.append(
                    Paragraph(
                        f"<b>Sanitized Evidence & Provenance:</b><br/>{ev_html}", code_block_style
                    )
                )

            # Remediation
            finding_elements.append(
                Paragraph(
                    f"<b>Remediation Guidance:</b> {html.escape(f.remediation)}", callout_style
                )
            )
            finding_elements.append(Spacer(1, 10))
            story.append(KeepTogether(finding_elements))

    # 4. Discovered Endpoints
    story.append(Spacer(1, 10))
    story.append(Paragraph("4. Discovered Route & Endpoint Inventory", h1_style))
    if not data.endpoints:
        story.append(Paragraph("No endpoints registered in inventory.", body_style))
    else:
        ep_data = [["HTTP Method", "Status", "Discovered Endpoint URL", "Size (B)", "Depth"]]
        for ep in data.endpoints[:25]:
            ep_data.append(
                [
                    ep.method,
                    str(ep.status_code),
                    ep.url[:50] + ("..." if len(ep.url) > 50 else ""),
                    str(ep.byte_size),
                    str(ep.depth),
                ]
            )
        ep_table = Table(
            ep_data, colWidths=[1.0 * inch, 0.7 * inch, 3.7 * inch, 0.8 * inch, 0.6 * inch]
        )
        ep_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, -1), "Courier"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    (
                        "ROWBACKGROUNDS",
                        (0, 1),
                        (-1, -1),
                        [colors.white, colors.HexColor("#F8FAFC")],
                    ),
                ]
            )
        )
        story.append(ep_table)

    # 5. Limitations & Defenses
    story.append(Spacer(1, 15))
    story.append(Paragraph("5. Assessment Limitations & Disclaimers", h1_style))
    for lim in data.limitations:
        story.append(Paragraph(f"&bull; {html.escape(lim)}", body_style))

    doc.build(story)
    return buf.getvalue()
