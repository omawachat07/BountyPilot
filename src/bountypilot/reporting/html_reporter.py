"""Self-contained, sanitized HTML assessment report generator."""

import html
from collections import Counter

from bountypilot.reporting.models import ReportData

HTML_CSS = """
:root {
  --font-sans: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --font-mono: "IBM Plex Mono", ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", Menlo, monospace;
  --bg-canvas: #F3F6F9;
  --bg-surface: #FFFFFF;
  --bg-surface-subtle: #EAF0F5;
  --text-main: #202D39;
  --text-secondary: #586978;
  --text-muted: #5C6A76;
  --border-color: #DCE3E9;
  --border-subtle: #EAEFF4;
  --brand-primary: #326C92;
  --sev-critical: #9C3438;
  --sev-critical-bg: #FDF2F2;
  --sev-high: #B14C40;
  --sev-high-bg: #FDF4F3;
  --sev-medium: #8A5E1E;
  --sev-medium-bg: #FEF8F0;
  --sev-low: #4B7590;
  --sev-low-bg: #F0F6FA;
  --sev-info: #506473;
  --sev-info-bg: #F2F5F7;
}

* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: var(--font-sans);
  background-color: var(--bg-canvas);
  color: var(--text-main);
  line-height: 1.6;
  padding: 2.5rem 1.5rem;
}
.container { max-width: 1100px; margin: 0 auto; }
header {
  margin-bottom: 2rem;
  background: var(--bg-surface);
  border: 1px solid var(--border-color);
  border-radius: 6px;
  padding: 1.75rem 2rem;
  box-shadow: 0 1px 3px rgba(32, 45, 57, 0.04);
}
h1 { font-size: 1.75rem; font-weight: 700; color: var(--text-main); margin-bottom: 0.35rem; }
.meta { color: var(--text-secondary); font-size: 0.9rem; }

.card {
  background: var(--bg-surface);
  border: 1px solid var(--border-color);
  border-radius: 6px;
  padding: 1.75rem 2rem;
  margin-bottom: 1.5rem;
  box-shadow: 0 1px 3px rgba(32, 45, 57, 0.04);
}
h2 {
  font-size: 1.25rem;
  font-weight: 600;
  margin-bottom: 1.25rem;
  color: var(--text-main);
  border-bottom: 1px solid var(--border-subtle);
  padding-bottom: 0.5rem;
}
h3 {
  font-size: 1.1rem;
  font-weight: 600;
  margin-bottom: 0.6rem;
  display: flex;
  align-items: center;
  gap: 0.75rem;
  color: var(--text-main);
}

.badge {
  display: inline-block;
  padding: 0.2rem 0.55rem;
  font-size: 0.72rem;
  font-weight: 700;
  border-radius: 4px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.badge-critical { background: var(--sev-critical-bg); color: var(--sev-critical); border: 1px solid #F5C2C4; }
.badge-high { background: var(--sev-high-bg); color: var(--sev-high); border: 1px solid #F7CCC8; }
.badge-medium { background: var(--sev-medium-bg); color: var(--sev-medium); border: 1px solid #FDE3C2; }
.badge-low { background: var(--sev-low-bg); color: var(--sev-low); border: 1px solid #CFDFEA; }
.badge-info { background: var(--sev-info-bg); color: var(--sev-info); border: 1px solid #D5DEE5; }

.grid-summary {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 1rem;
  margin-bottom: 1rem;
}
.metric-box {
  background: var(--bg-surface-subtle);
  border: 1px solid var(--border-color);
  padding: 1rem;
  border-radius: 6px;
  text-align: center;
}
.metric-val { font-size: 1.8rem; font-weight: 700; margin-top: 0.25rem; }

table {
  width: 100%;
  border-collapse: collapse;
  margin-top: 1rem;
  font-size: 0.88rem;
}
th, td {
  padding: 0.75rem 1rem;
  text-align: left;
  border-bottom: 1px solid var(--border-color);
}
th {
  background: var(--bg-surface-subtle);
  color: var(--text-main);
  font-weight: 600;
  font-size: 0.82rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
tr:hover { background: #F8FAFC; }

code, pre {
  font-family: var(--font-mono);
  font-size: 0.84rem;
}
code {
  background: var(--bg-surface-subtle);
  color: var(--text-main);
  padding: 0.15rem 0.35rem;
  border-radius: 3px;
  border: 1px solid var(--border-color);
}
pre {
  background: #1A2530;
  color: #E2E8F0;
  padding: 1rem;
  overflow-x: auto;
  border-radius: 4px;
  margin: 0.75rem 0;
  line-height: 1.45;
}
pre code {
  background: transparent;
  color: inherit;
  padding: 0;
  border: none;
}
.field-label { font-weight: 600; color: var(--text-secondary); margin-right: 0.5rem; }
.finding-block { border-top: 1px solid var(--border-color); padding-top: 1.5rem; margin-top: 1.5rem; }
.finding-block:first-of-type { border-top: none; padding-top: 0; margin-top: 0; }
ul { margin-left: 1.5rem; margin-top: 0.5rem; }
li { margin-bottom: 0.35rem; }
.callout {
  background: var(--bg-surface-subtle);
  border-left: 4px solid var(--brand-primary);
  padding: 0.85rem 1.15rem;
  border-radius: 0 4px 4px 0;
  margin-top: 0.85rem;
  font-size: 0.9rem;
}
"""


SEVERITY_BADGE_CLASSES = {
    "critical": "badge badge-critical",
    "high": "badge badge-high",
    "medium": "badge badge-medium",
    "low": "badge badge-low",
    "informational": "badge badge-info",
}


def _get_badge_class(severity: str) -> str:
    return SEVERITY_BADGE_CLASSES.get(severity.lower(), "badge badge-info")


def generate_html_report(data: ReportData) -> str:
    """Generate sanitized, standalone HTML assessment report."""
    eng = data.engagement
    target = eng.target_definition
    auth = eng.authorization

    sev_counts = Counter(f.severity.value for f in data.findings)

    # Safe escaping helper
    def esc(s: object) -> str:
        return html.escape(str(s) if s is not None else "", quote=True)

    html_out = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '  <meta charset="utf-8">',
        '  <meta name="viewport" content="width=device-width, initial-scale=1.0">',
        f"  <title>BountyPilot Report - {esc(eng.name)}</title>",
        f"  <style>{HTML_CSS}</style>",
        "</head>",
        "<body>",
        '  <div class="container">',
        "    <header>",
        f"      <h1>BountyPilot Security Assessment: {esc(eng.name)}</h1>",
        f'      <div class="meta">Report Generated: {esc(data.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC"))} | Tool: BountyPilot v0.1.0</div>',
        "    </header>",
        "",
        '    <section class="card">',
        "      <h2>Executive Summary</h2>",
        f"      <p>BountyPilot performed a defensive, bounded web security assessment of target <code>{esc(target.normalized_url)}</code>.</p>",
        '      <div class="grid-summary" style="margin-top: 1rem;">',
        f'        <div class="metric-box"><div class="meta">Critical</div><div class="metric-val" style="color:var(--sev-critical)">{sev_counts.get("Critical", 0)}</div></div>',
        f'        <div class="metric-box"><div class="meta">High</div><div class="metric-val" style="color:var(--sev-high)">{sev_counts.get("High", 0)}</div></div>',
        f'        <div class="metric-box"><div class="meta">Medium</div><div class="metric-val" style="color:var(--sev-medium)">{sev_counts.get("Medium", 0)}</div></div>',
        f'        <div class="metric-box"><div class="meta">Low</div><div class="metric-val" style="color:var(--sev-low)">{sev_counts.get("Low", 0)}</div></div>',
        f'        <div class="metric-box"><div class="meta">Informational</div><div class="metric-val" style="color:var(--sev-info)">{sev_counts.get("Informational", 0)}</div></div>',
        "      </div>",
        "    </section>",
        "",
        '    <section class="card">',
        "      <h2>Target Scope & Authorization Assertion</h2>",
        "      <ul>",
        f'        <li><span class="field-label">Normalized Target:</span><code>{esc(target.normalized_url)}</code></li>',
        f'        <li><span class="field-label">Target Hostname:</span><code>{esc(target.hostname)}</code></li>',
        f'        <li><span class="field-label">Subdomains In-Scope:</span>{"Yes" if target.allow_subdomains else "No (Exact Host Only)"}</li>',
        f'        <li><span class="field-label">Private Lab Testing:</span>{"Enabled" if target.allow_private_network else "Disabled"}</li>',
    ]

    if auth:
        html_out.extend(
            [
                f'        <li><span class="field-label">Authorized By:</span><code>{esc(auth.analyst_name)}</code></li>',
                f'        <li><span class="field-label">Acknowledgement Time:</span>{esc(auth.acknowledged_at.strftime("%Y-%m-%d %H:%M:%S UTC"))}</li>',
                f'        <li><span class="field-label">Analyst Assertion:</span><em>"{esc(auth.assertion_text)}"</em></li>',
            ]
        )

    html_out.extend(
        [
            "      </ul>",
            "    </section>",
            "",
            '    <section class="card">',
            "      <h2>Assessment Findings</h2>",
        ]
    )

    if not data.findings:
        html_out.append(
            "      <p>No security configuration weaknesses were identified within scope.</p>"
        )
    else:
        for f in data.findings:
            badge_cls = _get_badge_class(f.severity.value)
            html_out.extend(
                [
                    '      <div class="finding-block">',
                    f'        <h3><span class="{badge_cls}">{esc(f.severity.value)}</span> {esc(f.title)}</h3>',
                    f'        <p style="margin-bottom:0.5rem;"><span class="field-label">Finding ID:</span><code>{esc(f.finding_id)}</code> | '
                    f'<span class="field-label">Rule:</span><code>{esc(f.rule_id)}</code> | '
                    f'<span class="field-label">Confidence:</span>{esc(f.confidence.value)} | '
                    f'<span class="field-label">Heuristic Score:</span><code>{f.heuristic_score}/10.0</code>'
                    + (
                        f' | <span class="field-label">CWE:</span><code>{esc(f.cwe_id)}</code>'
                        if f.cwe_id
                        else ""
                    )
                    + "</p>",
                    f'        <p style="margin-bottom:0.5rem;">{esc(f.description)}</p>',
                    f'        <p style="margin-bottom:0.5rem;"><span class="field-label">Impact:</span>{esc(f.impact)}</p>',
                    '        <div style="margin-bottom:0.5rem;"><span class="field-label">Affected Endpoints:</span><ul>',
                ]
            )
            for u in f.affected_urls:
                html_out.append(f"          <li><code>{esc(u)}</code></li>")
            html_out.extend(
                [
                    "        </ul></div>",
                    f'        <p><span class="field-label">Reproduction:</span>{esc(f.reproduction_steps)}</p>',
                    "        <pre><code>",
                ]
            )
            for ev in f.evidence_items:
                html_out.append(f"[{esc(ev.url)}] {esc(ev.snippet)}")
            html_out.extend(
                [
                    "</code></pre>",
                    f'        <div class="callout"><strong>Remediation:</strong> {esc(f.remediation)}</div>',
                ]
            )
            if f.manual_review_notes:
                html_out.append(
                    f'        <p style="margin-top:0.5rem; color:var(--text-secondary);"><em>Analyst Note: {esc(f.manual_review_notes)}</em></p>'
                )
            html_out.append("      </div>")

    html_out.extend(
        [
            "    </section>",
            "",
            '    <section class="card">',
            "      <h2>Endpoint Inventory</h2>",
            "      <table>",
            "        <thead>",
            "          <tr><th>URL</th><th>Method</th><th>Status</th><th>Content-Type</th><th>Size</th><th>Depth</th></tr>",
            "        </thead>",
            "        <tbody>",
        ]
    )

    for ep in data.endpoints:
        html_out.append(
            f"          <tr><td><code>{esc(ep.url)}</code></td><td>{esc(ep.method)}</td><td>{ep.status_code}</td>"
            f"<td>{esc(ep.content_type)}</td><td>{ep.byte_size} B</td><td>{ep.depth}</td></tr>"
        )

    html_out.extend(
        [
            "        </tbody>",
            "      </table>",
            "    </section>",
            "",
            '    <section class="card">',
            "      <h2>Assessment Limitations & Defenses</h2>",
            "      <ul>",
        ]
    )
    for lim in data.limitations:
        html_out.append(f"        <li>{esc(lim)}</li>")
    html_out.extend(
        [
            "      </ul>",
            "    </section>",
            "  </div>",
            "</body>",
            "</html>",
        ]
    )

    return "\n".join(html_out)
