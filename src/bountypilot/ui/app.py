"""Streamlit interface for BountyPilot web application security assessment workbench."""

import json
import os

import streamlit as st

from bountypilot.analyzers.orchestrator import AnalysisOrchestrator
from bountypilot.core.config import CrawlerLimits, NetworkLimits
from bountypilot.core.enums import AssessmentStatus, AuditEventType, FindingStatus, Severity
from bountypilot.core.models import AuditEvent, AuthorizationRecord, TargetDefinition
from bountypilot.crawler.crawler import BoundedCrawler
from bountypilot.engagements.models import Engagement
from bountypilot.findings.correlator import FindingCorrelator
from bountypilot.network.client import GuardedHttpClient
from bountypilot.reporting.html_reporter import generate_html_report
from bountypilot.reporting.json_reporter import generate_json_report
from bountypilot.reporting.markdown_reporter import generate_markdown_report
from bountypilot.reporting.models import ReportData
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.normalizer import normalize_target_url
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository

# Configure page settings with professional brand identity
st.set_page_config(
    page_title="BountyPilot - Web Application Security Assessment Workbench",
    layout="wide",
    initial_sidebar_state="auto",
)

UI_CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@400;500;600;700&display=swap');

:root {
  --color-canvas: #F3F6F9;
  --color-surface: #FFFFFF;
  --color-surface-subtle: #EAF0F5;
  --color-sidebar: #1C3247;
  --color-sidebar-active: #2B4963;
  --color-primary: #326C92;
  --color-primary-hover: #285978;
  --color-text-main: #202D39;
  --color-text-secondary: #586978;
  --color-text-muted: #5C6A76;
  --color-border: #DCE3E9;
  --color-border-subtle: #EAEFF4;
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
  --sev-resolved: #39745B;
  --sev-resolved-bg: #F0F7F4;
}

html, body, [class*="css"] {
  font-family: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  color: var(--color-text-main);
}

/* Background canvas */
.stApp {
  background-color: var(--color-canvas);
}

/* Hide default deploy button and decorative bars for offline-first privacy */
.stDeployButton, [data-testid="stToolbarActions"], [data-testid="stDecoration"], [data-testid="stStatusWidget"] {
  display: none !important;
}

/* Top header bar */
header[data-testid="stHeader"] {
  background-color: var(--color-canvas);
  border-bottom: 1px solid var(--color-border);
}

/* Sidebar styling */
section[data-testid="stSidebar"] {
  background-color: var(--color-sidebar) !important;
  border-right: 1px solid #132433;
}
section[data-testid="stSidebar"] * {
  color: #FFFFFF !important;
}
section[data-testid="stSidebar"] .stRadio label {
  color: #D1DDE6 !important;
  font-size: 0.95rem;
  padding: 0.35rem 0.6rem;
  border-radius: 4px;
}
section[data-testid="stSidebar"] .stRadio label:hover {
  background-color: var(--color-sidebar-active) !important;
  color: #FFFFFF !important;
}

/* Main typography */
h1 {
  font-size: 1.75rem !important;
  font-weight: 700 !important;
  color: var(--color-text-main) !important;
  letter-spacing: -0.01em;
  margin-bottom: 0.5rem !important;
}
h2 {
  font-size: 1.35rem !important;
  font-weight: 600 !important;
  color: var(--color-text-main) !important;
  margin-top: 1.25rem !important;
  margin-bottom: 0.5rem !important;
}
h3 {
  font-size: 1.15rem !important;
  font-weight: 600 !important;
  color: var(--color-text-main) !important;
}

/* Monospace font application */
code, pre, .stCode, [data-testid="stCodeBlock"] {
  font-family: "IBM Plex Mono", ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", Menlo, monospace !important;
  font-size: 0.88rem !important;
}

/* Buttons */
.stButton > button, .stDownloadButton > button {
  background-color: var(--color-primary) !important;
  color: #FFFFFF !important;
  border: 1px solid var(--color-primary) !important;
  border-radius: 4px !important;
  font-weight: 500 !important;
  padding: 0.45rem 1rem !important;
  transition: background-color 0.15s ease-in-out;
}
.stButton > button:hover, .stDownloadButton > button:hover {
  background-color: var(--color-primary-hover) !important;
  border-color: var(--color-primary-hover) !important;
}
.stButton > button:disabled, .stDownloadButton > button:disabled {
  background-color: #DCE3E9 !important;
  border-color: #DCE3E9 !important;
  color: #4E5E6E !important;
  cursor: not-allowed !important;
}

/* Cards & Surface Containers */
div[data-testid="stMetric"] {
  background-color: var(--color-surface);
  border: 1px solid var(--color-border);
  border-radius: 6px;
  padding: 1rem 1.25rem;
  box-shadow: 0 1px 3px rgba(32, 45, 57, 0.04);
}
div[data-testid="stMetric"] label {
  color: var(--color-text-secondary) !important;
  font-size: 0.82rem !important;
  font-weight: 600 !important;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
div[data-testid="stMetric"] div[data-testid="stMetricValue"] {
  color: var(--color-text-main) !important;
  font-size: 1.85rem !important;
  font-weight: 700 !important;
}

/* Expanders */
div[data-testid="stExpander"] {
  background-color: var(--color-surface);
  border: 1px solid var(--color-border) !important;
  border-radius: 6px !important;
  box-shadow: 0 1px 3px rgba(32, 45, 57, 0.03);
  margin-bottom: 0.75rem;
}
div[data-testid="stExpander"] summary {
  font-weight: 600;
  color: var(--color-text-main);
  padding: 0.75rem 1rem !important;
}

/* Custom UI Component Classes */
.bp-card {
  background-color: var(--color-surface);
  border: 1px solid var(--color-border);
  border-radius: 6px;
  padding: 1.25rem 1.5rem;
  margin-bottom: 1.25rem;
  box-shadow: 0 1px 3px rgba(32, 45, 57, 0.04);
}
.bp-banner-authorized {
  background-color: var(--sev-resolved-bg);
  border-left: 4px solid var(--sev-resolved);
  border-radius: 0 4px 4px 0;
  padding: 0.85rem 1.15rem;
  margin-bottom: 1rem;
  font-size: 0.92rem;
  color: #1F4D3A;
}
.bp-banner-unauthorized {
  background-color: var(--sev-high-bg);
  border-left: 4px solid var(--sev-high);
  border-radius: 0 4px 4px 0;
  padding: 0.85rem 1.15rem;
  margin-bottom: 1rem;
  font-size: 0.92rem;
  color: #7A2820;
}
.bp-banner-info {
  background-color: var(--color-surface-subtle);
  border-left: 4px solid var(--color-primary);
  border-radius: 0 4px 4px 0;
  padding: 0.85rem 1.15rem;
  margin-bottom: 1rem;
  font-size: 0.92rem;
  color: var(--color-text-main);
}
.bp-badge {
  display: inline-block;
  font-size: 0.72rem;
  font-weight: 700;
  padding: 0.2rem 0.55rem;
  border-radius: 4px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  margin-right: 0.4rem;
}
.bp-badge-critical { background-color: var(--sev-critical-bg); color: var(--sev-critical); border: 1px solid #F5C2C4; }
.bp-badge-high { background-color: var(--sev-high-bg); color: var(--sev-high); border: 1px solid #F7CCC8; }
.bp-badge-medium { background-color: var(--sev-medium-bg); color: var(--sev-medium); border: 1px solid #FDE3C2; }
.bp-badge-low { background-color: var(--sev-low-bg); color: var(--sev-low); border: 1px solid #CFDFEA; }
.bp-badge-info { background-color: var(--sev-info-bg); color: var(--sev-info); border: 1px solid #D5DEE5; }
.bp-badge-resolved { background-color: var(--sev-resolved-bg); color: var(--sev-resolved); border: 1px solid #C6E2D5; }
.bp-badge-open { background-color: var(--color-surface-subtle); color: var(--color-primary); border: 1px solid #CFDFEA; }

.bp-table-container {
  overflow-x: auto;
  border: 1px solid var(--color-border);
  border-radius: 6px;
  background-color: var(--color-surface);
}
</style>
"""


def get_db_path() -> str:
    """Retrieve database path from environment or session state."""
    db_val = st.session_state.get("db_path", os.getenv("BOUNTYPILOT_DB", "bountypilot.db"))
    return str(db_val)


def get_repo() -> Repository:
    """Instantiate Repository with active database connection."""
    db_path = get_db_path()
    db = Database(db_path)
    return Repository(db)


def main() -> None:
    """Main Streamlit application entry point."""
    st.markdown(UI_CUSTOM_CSS, unsafe_allow_html=True)

    st.sidebar.markdown(
        """
        <div style="padding: 0.5rem 0.25rem 1rem 0.25rem; border-bottom: 1px solid #2B4963; margin-bottom: 1rem;">
          <div style="display: flex; align-items: center; gap: 10px;">
            <svg viewBox="0 0 100 100" width="36" height="36">
              <defs>
                <linearGradient id="stLogoGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stop-color="#10B981" />
                  <stop offset="50%" stop-color="#06B6D4" />
                  <stop offset="100%" stop-color="#3B82F6" />
                </linearGradient>
              </defs>
              <path d="M 50 6 L 88 20 C 88 65, 50 92, 50 95 C 50 92, 12 65, 12 20 Z" fill="#0F172A" stroke="url(#stLogoGrad)" stroke-width="3" />
              <circle cx="50" cy="45" r="28" fill="none" stroke="#334155" stroke-width="1.5" stroke-dasharray="3 3" />
              <circle cx="50" cy="45" r="18" fill="none" stroke="#0EA5E9" stroke-width="1.5" opacity="0.6" />
              <line x1="50" y1="20" x2="50" y2="70" stroke="#06B6D4" stroke-width="1.5" opacity="0.7" />
              <line x1="25" y1="45" x2="75" y2="45" stroke="#06B6D4" stroke-width="1.5" opacity="0.7" />
              <path d="M 50 32 L 68 55 L 50 49 L 32 55 Z" fill="url(#stLogoGrad)" />
              <circle cx="50" cy="45" r="3.5" fill="#10B981" />
            </svg>
            <div>
              <div style="font-size: 1.25rem; font-weight: 700; color: #FFFFFF; letter-spacing: -0.02em;">Bounty<span style="color: #06B6D4;">Pilot</span></div>
              <div style="font-size: 0.68rem; color: #10B981; font-family: monospace; font-weight: 600; text-transform: uppercase; letter-spacing: 0.08em;">DEFENSIVE APPSEC</div>
            </div>
          </div>
          <div style="margin-top: 0.75rem; padding: 0.5rem 0.6rem; background: #0F172A; border: 1px solid #06B6D4; border-radius: 6px; font-size: 0.75rem;">
            <a href="http://127.0.0.1:8000" target="_blank" style="color: #38BDF8; font-weight: 600; text-decoration: none;">🚀 Modern Workbench on :8000 &rarr;</a>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    menu_options = [
        "Overview",
        "Engagements",
        "Assessment",
        "Endpoint Inventory",
        "Findings",
        "Reports",
        "History & Settings",
    ]
    query_page = st.query_params.get("page")
    default_idx = menu_options.index(query_page) if query_page and query_page in menu_options else 0
    choice = st.sidebar.radio("Navigation", menu_options, index=default_idx, key="nav_radio")

    repo = get_repo()

    if choice == "Overview":
        render_overview(repo)
    elif choice == "Engagements":
        render_engagements(repo)
    elif choice == "Assessment":
        render_assessment(repo)
    elif choice == "Endpoint Inventory":
        render_endpoints(repo)
    elif choice == "Findings":
        render_findings(repo)
    elif choice == "Reports":
        render_reports(repo)
    elif choice == "History & Settings":
        render_history_settings(repo)


def render_overview(repo: Repository) -> None:
    """Render dashboard overview with actual engagement and finding metrics."""
    st.title("Assessment Operations Dashboard")
    st.markdown(
        "<p style='color: var(--color-text-secondary); margin-top: -0.25rem; margin-bottom: 1.5rem;'>"
        "Defensive, bounded, and evidence-backed web application security auditing."
        "</p>",
        unsafe_allow_html=True,
    )

    engagements = repo.list_engagements()
    all_findings = []
    for eng in engagements:
        all_findings.extend(repo.get_findings(eng.engagement_id))

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Engagements", len(engagements))
    with col2:
        st.metric("Active Findings", len(all_findings))
    with col3:
        high_sev = sum(1 for f in all_findings if f.severity in (Severity.CRITICAL, Severity.HIGH))
        st.metric("Critical / High", high_sev)
    with col4:
        resolved = sum(1 for f in all_findings if f.status == FindingStatus.RESOLVED)
        st.metric("Resolved Issues", resolved)

    st.markdown("<div style='height: 1rem;'></div>", unsafe_allow_html=True)

    # Severity distribution breakdown
    if all_findings:
        crit_c = sum(1 for f in all_findings if f.severity == Severity.CRITICAL)
        high_c = sum(1 for f in all_findings if f.severity == Severity.HIGH)
        med_c = sum(1 for f in all_findings if f.severity == Severity.MEDIUM)
        low_c = sum(1 for f in all_findings if f.severity == Severity.LOW)
        info_c = sum(1 for f in all_findings if f.severity == Severity.INFORMATIONAL)

        st.markdown(
            f"""
            <div class="bp-card">
              <div style="font-size: 0.82rem; font-weight: 600; color: var(--color-text-secondary); text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 0.75rem;">
                Consolidated Findings Posture Breakdown
              </div>
              <div style="display: flex; gap: 0.75rem; flex-wrap: wrap;">
                <span class="bp-badge bp-badge-critical">Critical: {crit_c}</span>
                <span class="bp-badge bp-badge-high">High: {high_c}</span>
                <span class="bp-badge bp-badge-medium">Medium: {med_c}</span>
                <span class="bp-badge bp-badge-low">Low: {low_c}</span>
                <span class="bp-badge bp-badge-info">Informational: {info_c}</span>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.subheader("Recent Engagements")
    if not engagements:
        st.info(
            "No engagements registered yet. Navigate to 'Engagements' to define an authorized assessment target."
        )
    else:
        eng_table = []
        for e in engagements[:10]:
            eng_table.append(
                {
                    "Engagement ID": e.engagement_id,
                    "Name": e.name,
                    "Target URL": e.target_definition.normalized_url,
                    "Authorization": (
                        f"Authorized by {e.authorization.analyst_name}"
                        if e.is_authorized and e.authorization
                        else "Authorization Pending"
                    ),
                    "Status": e.status.value,
                    "Subdomains": "In-Scope"
                    if e.target_definition.allow_subdomains
                    else "Exact Host Only",
                    "Created": e.created_at.strftime("%Y-%m-%d %H:%M UTC"),
                }
            )
        st.dataframe(eng_table, width="stretch")


def render_engagements(repo: Repository) -> None:
    """Render engagement creation, scope definition, and authorization recording."""
    st.title("Engagement Scope & Authorization")
    st.markdown(
        "<p style='color: var(--color-text-secondary); margin-top: -0.25rem; margin-bottom: 1.25rem;'>"
        "Define target parameters, inspect perimeter restrictions, and preserve legal authorization assertions."
        "</p>",
        unsafe_allow_html=True,
    )

    tab1, tab2 = st.tabs(["Active Engagements", "New Engagement"])

    with tab1:
        engagements = repo.list_engagements()
        if not engagements:
            st.info("No engagements found. Use the 'New Engagement' tab to create one.")
        else:
            for eng in engagements:
                with st.expander(
                    f"{eng.name} — {eng.target_definition.normalized_url}", expanded=False
                ):
                    col_a, col_b = st.columns([2, 1])
                    with col_a:
                        st.markdown(f"**Engagement ID:** `{eng.engagement_id}`")
                        st.markdown(
                            f"**Target Origin:** `{eng.target_definition.scheme}://{eng.target_definition.hostname}:{eng.target_definition.port}`"
                        )
                        st.markdown(
                            f"**Subdomain Boundary:** `{'Explicitly Allowed' if eng.target_definition.allow_subdomains else 'Exact Hostname Only'}`"
                        )
                        st.markdown(
                            f"**Private/Lab Opt-in:** `{'Enabled (Local Lab Only)' if eng.target_definition.allow_private_network else 'Disabled (Public Destinations Only)'}`"
                        )
                        st.markdown(f"**Allowed Ports:** `{eng.target_definition.allowed_ports}`")
                    with col_b:
                        st.markdown(f"**Assessment Status:** `{eng.status.value}`")
                        if eng.is_authorized and eng.authorization:
                            st.markdown(
                                f"""
                                <div class="bp-banner-authorized">
                                  <strong>Authorized</strong><br>
                                  Analyst: <code>{eng.authorization.analyst_name}</code><br>
                                  Acknowledged: {eng.authorization.acknowledged_at.strftime("%Y-%m-%d %H:%M UTC")}
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )
                        else:
                            st.markdown(
                                """
                                <div class="bp-banner-unauthorized">
                                  <strong>Unauthorized</strong><br>
                                  Network requests strictly blocked until authorization is recorded.
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )

                    # Authorization form if not authorized
                    if not eng.is_authorized:
                        st.markdown("---")
                        st.subheader("Record Authorization Assertion")
                        with st.form(key=f"auth_form_{eng.engagement_id}"):
                            analyst = st.text_input(
                                "Analyst Full Name",
                                placeholder="e.g. Jane Doe, Application Security Engineer",
                                key=f"analyst_{eng.engagement_id}",
                            )
                            ack = st.checkbox(
                                "I explicitly confirm that I am authorized to test this target application within defined boundaries.",
                                key=f"ack_{eng.engagement_id}",
                            )
                            if st.form_submit_button("Record Authorization Acknowledgement"):
                                if not analyst.strip() or not ack:
                                    st.error(
                                        "You must enter your full name and confirm the authorization assertion checkbox."
                                    )
                                else:
                                    auth_rec = AuthorizationRecord(
                                        analyst_name=analyst.strip(),
                                        target_summary=eng.target_definition.normalized_url,
                                    )
                                    eng.authorization = auth_rec
                                    repo.save_engagement(eng)
                                    repo.save_audit_event(
                                        AuditEvent(
                                            engagement_id=eng.engagement_id,
                                            event_type=AuditEventType.AUTHORIZATION_RECORDED,
                                            description=f"Authorization recorded for analyst '{analyst}'.",
                                            details={"analyst": analyst},
                                        )
                                    )
                                    st.success("Authorization assertion recorded successfully.")
                                    st.rerun()

    with tab2:
        st.subheader("Create New Assessment Scope")
        with st.form(key="create_engagement_form"):
            name = st.text_input(
                "Engagement Name",
                placeholder="e.g. Internal Portal Defensive Assessment",
                key="eng_name_input",
            )
            target = st.text_input(
                "Target URL",
                placeholder="https://app.example.com:8443",
                key="eng_target_input",
            )
            desc = st.text_area(
                "Description / Objective",
                placeholder="Authorized assessment scope details and compliance objectives...",
                key="eng_desc_input",
            )

            st.markdown("#### Safety & Scope Boundaries")
            subdomains = st.checkbox(
                "Allow in-scope subdomains (*.target.com)",
                value=False,
                key="eng_sub_input",
                help="When enabled, ScopeGuard permits crawler discovery across subdomains of the target host.",
            )
            private_lab = st.checkbox(
                "Allow private / loopback IP addresses (Local lab testing only)",
                value=False,
                key="eng_priv_input",
                help="Permits testing against 127.0.0.1 and private RFC 1918 addresses. Must remain disabled for external targets.",
            )
            custom_ports = st.text_input(
                "Additional Allowed Ports (comma-separated)",
                placeholder="e.g. 80,443,8443",
                key="eng_ports_input",
            )

            submitted = st.form_submit_button("Create Engagement")
            if submitted:
                if not name.strip() or not target.strip():
                    st.error("Engagement name and target URL are required.")
                else:
                    try:
                        norm = normalize_target_url(target.strip())
                        ports = [norm.port]
                        if custom_ports.strip():
                            for p in custom_ports.split(","):
                                if p.strip():
                                    ports.append(int(p.strip()))

                        target_def = TargetDefinition(
                            raw_target=target.strip(),
                            normalized_url=norm.url,
                            scheme=norm.scheme,
                            hostname=norm.hostname,
                            port=norm.port,
                            path=norm.path,
                            allow_subdomains=subdomains,
                            allow_private_network=private_lab,
                            allowed_ports=sorted(set(ports)),
                        )
                        new_eng = Engagement(
                            name=name.strip(),
                            description=desc.strip(),
                            target_definition=target_def,
                            status=AssessmentStatus.PENDING,
                        )
                        repo.save_engagement(new_eng)
                        repo.save_audit_event(
                            AuditEvent(
                                engagement_id=new_eng.engagement_id,
                                event_type=AuditEventType.ENGAGEMENT_CREATED,
                                description=f"Created engagement '{new_eng.name}'.",
                                details={"target": norm.url},
                            )
                        )
                        st.success(
                            f"Engagement '{new_eng.name}' created. Explicit authorization must be recorded before assessment can begin."
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Target validation failed: {exc}")


def render_assessment(repo: Repository) -> None:
    """Render assessment runner requiring explicit authorization confirm before scanning."""
    st.title("Execute Assessment")
    st.markdown(
        "<p style='color: var(--color-text-secondary); margin-top: -0.25rem; margin-bottom: 1.25rem;'>"
        "Review scope boundaries, configure rate limits, and initiate bounded defensive assessment."
        "</p>",
        unsafe_allow_html=True,
    )

    engagements = repo.list_engagements()
    if not engagements:
        st.info("No engagements available. Create an engagement first.")
        return

    eng_map = {f"{e.name} ({e.target_definition.normalized_url})": e for e in engagements}
    selected_label = st.selectbox(
        "Select Target Engagement", list(eng_map.keys()), key="assess_select_eng"
    )
    selected_eng = eng_map[selected_label]

    st.markdown("### Pre-Assessment Boundary Review")
    col1, col2 = st.columns(2)
    with col1:
        st.markdown(f"- **Target URL:** `{selected_eng.target_definition.normalized_url}`")
        st.markdown(f"- **Scheme:** `{selected_eng.target_definition.scheme.upper()}`")
        st.markdown(f"- **Allowed Ports:** `{selected_eng.target_definition.allowed_ports}`")
    with col2:
        st.markdown(
            f"- **Subdomains:** `{'Permitted' if selected_eng.target_definition.allow_subdomains else 'Forbidden (Exact Host Only)'}`"
        )
        st.markdown(
            f"- **Private Lab Testing:** `{'Enabled' if selected_eng.target_definition.allow_private_network else 'Disabled (Public Only)'}`"
        )
        if selected_eng.is_authorized and selected_eng.authorization:
            st.markdown(
                f"- **Authorization:** `Confirmed by {selected_eng.authorization.analyst_name}`"
            )
        else:
            st.markdown("- **Authorization:** `NOT RECORDED`")

    if not selected_eng.is_authorized:
        st.markdown(
            """
            <div class="bp-banner-unauthorized">
              <strong>Assessment Prohibited</strong><br>
              An explicit authorization acknowledgement must be recorded before any network requests begin.
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    st.markdown("### Execution Bounds")
    col_l1, col_l2, col_l3 = st.columns(3)
    with col_l1:
        max_depth = st.slider(
            "Crawl Depth Limit", min_value=0, max_value=5, value=2, key="assess_depth"
        )
    with col_l2:
        max_pages = st.slider(
            "Max Discovered Pages", min_value=5, max_value=200, value=50, key="assess_pages"
        )
    with col_l3:
        rps = st.slider(
            "Request Rate (req/sec)",
            min_value=0.5,
            max_value=5.0,
            value=1.0,
            step=0.5,
            key="assess_rps",
        )

    st.markdown("---")
    confirm_action = st.checkbox(
        "I explicitly confirm that I am initiating an authorized defensive scan against this target.",
        key="confirm_scan_checkbox",
    )

    if st.button("Start Bounded Assessment", disabled=not confirm_action, key="start_scan_btn"):
        with st.spinner("Initializing ScopeGuard and bounded network engine..."):
            try:
                t = selected_eng.target_definition
                guard = ScopeGuard(
                    target_url=t.normalized_url,
                    allow_subdomains=t.allow_subdomains,
                    allow_private_network=t.allow_private_network,
                    allowed_ports=t.allowed_ports,
                )
                net_limits = NetworkLimits(requests_per_second=rps)
                crawler_limits = CrawlerLimits(max_depth=max_depth, max_pages=max_pages)

                with GuardedHttpClient(scope_guard=guard, limits=net_limits) as client:
                    st.info("Crawling in-scope endpoints within bounded limits...")
                    crawler = BoundedCrawler(
                        client=client, scope_guard=guard, limits=crawler_limits
                    )
                    inventory, responses, summary = crawler.crawl(t.normalized_url)
                    repo.save_endpoints(selected_eng.engagement_id, inventory)

                    st.info(f"Discovered {len(inventory)} pages. Running security analyzers...")
                    orchestrator = AnalysisOrchestrator.create_default(client=client)
                    result = orchestrator.run_assessment(
                        engagement_id=selected_eng.engagement_id,
                        endpoints=inventory,
                        responses=responses,
                    )
                    repo.save_assessment_run(result)

                    st.info("Correlating evidence and classifying risk...")
                    findings = FindingCorrelator.correlate(
                        engagement_id=selected_eng.engagement_id,
                        raw_findings=result.raw_findings,
                    )
                    repo.save_findings(findings)

                    selected_eng.status = AssessmentStatus.COMPLETED
                    repo.save_engagement(selected_eng)

                    repo.save_audit_event(
                        AuditEvent(
                            engagement_id=selected_eng.engagement_id,
                            event_type=AuditEventType.ASSESSMENT_COMPLETED,
                            description=f"Assessment completed with {len(findings)} unique findings.",
                            details={"endpoints": len(inventory), "findings": len(findings)},
                        )
                    )

                st.success(
                    f"Assessment completed. Discovered {len(inventory)} endpoints and consolidated {len(findings)} findings."
                )
            except Exception as exc:
                st.error(f"Assessment error: {exc}")


def render_endpoints(repo: Repository) -> None:
    """Render endpoint inventory discovered during bounded crawl."""
    st.title("Discovered Endpoint Inventory")
    st.markdown(
        "<p style='color: var(--color-text-secondary); margin-top: -0.25rem; margin-bottom: 1.25rem;'>"
        "Review in-scope web application structure, HTTP status codes, and response characteristics."
        "</p>",
        unsafe_allow_html=True,
    )

    engagements = repo.list_engagements()
    if not engagements:
        st.info("No engagements found.")
        return

    eng_map = {f"{e.name} ({e.target_definition.normalized_url})": e for e in engagements}
    selected_label = st.selectbox("Select Engagement", list(eng_map.keys()), key="ep_eng_select")
    selected_eng = eng_map[selected_label]

    endpoints = repo.get_endpoints(selected_eng.engagement_id)
    if not endpoints:
        st.info(
            "No endpoints discovered yet for this engagement. Run an assessment to populate inventory."
        )
        return

    # Filter controls
    col1, col2 = st.columns(2)
    with col1:
        status_filter = st.multiselect(
            "Filter by HTTP Status",
            sorted({e.status_code for e in endpoints}),
            key="ep_status_filter",
        )
    with col2:
        ct_filter = st.multiselect(
            "Filter by Content-Type",
            sorted({e.content_type for e in endpoints if e.content_type}),
            key="ep_ct_filter",
        )

    filtered = endpoints
    if status_filter:
        filtered = [e for e in filtered if e.status_code in status_filter]
    if ct_filter:
        filtered = [e for e in filtered if e.content_type in ct_filter]

    st.markdown(
        f"<div style='font-size: 0.9rem; color: var(--color-text-secondary); margin-bottom: 0.75rem;'>"
        f"Displaying <strong>{len(filtered)}</strong> of <strong>{len(endpoints)}</strong> discovered endpoints"
        f"</div>",
        unsafe_allow_html=True,
    )

    table_data = []
    for ep in filtered:
        table_data.append(
            {
                "URL": ep.url,
                "Method": ep.method,
                "Status": ep.status_code,
                "Content-Type": ep.content_type,
                "Size (Bytes)": ep.byte_size,
                "Response Time (ms)": f"{ep.response_time_ms:.1f}",
                "Depth": ep.depth,
            }
        )
    st.dataframe(table_data, width="stretch")


def render_findings(repo: Repository) -> None:
    """Render findings, evidence inspector, remediation guidance, and status transitions."""
    st.title("Assessment Findings")
    st.markdown(
        "<p style='color: var(--color-text-secondary); margin-top: -0.25rem; margin-bottom: 1.25rem;'>"
        "Review identified security configuration weaknesses, sanitized reproduction evidence, and remediation steps."
        "</p>",
        unsafe_allow_html=True,
    )

    engagements = repo.list_engagements()
    if not engagements:
        st.info("No engagements found.")
        return

    eng_map = {f"{e.name} ({e.target_definition.normalized_url})": e for e in engagements}
    selected_label = st.selectbox("Select Engagement", list(eng_map.keys()), key="find_eng_select")
    selected_eng = eng_map[selected_label]

    findings = repo.get_findings(selected_eng.engagement_id)
    if not findings:
        st.info("No findings registered for this engagement.")
        return

    col1, col2 = st.columns(2)
    with col1:
        sev_filter = st.multiselect(
            "Filter by Severity", [s.value for s in Severity], key="find_sev_filter"
        )
    with col2:
        status_filter = st.multiselect(
            "Filter by Status", [st_enum.value for st_enum in FindingStatus], key="find_st_filter"
        )

    filtered = findings
    if sev_filter:
        filtered = [f for f in filtered if f.severity.value in sev_filter]
    if status_filter:
        filtered = [f for f in filtered if f.status.value in status_filter]

    st.markdown(
        f"<div style='font-size: 0.9rem; color: var(--color-text-secondary); margin-bottom: 1rem;'>"
        f"Displaying <strong>{len(filtered)}</strong> of <strong>{len(findings)}</strong> consolidated findings"
        f"</div>",
        unsafe_allow_html=True,
    )

    for f in filtered:
        badge_class = f"bp-badge bp-badge-{f.severity.value.lower()}"
        with st.expander(
            f"[{f.severity.value}] {f.title} (Score: {f.heuristic_score}) - {f.status.value}",
            expanded=False,
        ):
            st.markdown(
                f"""
                <div style="margin-bottom: 0.75rem;">
                  <span class="{badge_class}">{f.severity.value}</span>
                  <span class="bp-badge bp-badge-open">{f.status.value}</span>
                  <span style="font-size: 0.85rem; color: var(--color-text-secondary);">
                    Score: <strong>{f.heuristic_score} / 10.0</strong> (BountyPilot Defensive Heuristic)
                  </span>
                </div>
                """,
                unsafe_allow_html=True,
            )

            st.markdown(
                f"**Finding ID:** `{f.finding_id}` | **Rule ID:** `{f.rule_id}` | **CWE:** `{f.cwe_id or 'N/A'}` | **Confidence:** `{f.confidence.value}`"
            )
            st.markdown(f"**Description:** {f.description}")
            st.markdown(f"**Impact:** {f.impact}")

            st.markdown("**Affected Endpoints:**")
            for u in f.affected_urls:
                st.markdown(f"- `{u}`")

            st.markdown("**Sanitized Evidence:**")
            for ev in f.evidence_items:
                st.code(f"[{ev.url}]\n{ev.snippet}", language="text")

            st.markdown(
                f"""
                <div class="bp-banner-info">
                  <strong>Remediation Guidance:</strong><br>{f.remediation}
                </div>
                """,
                unsafe_allow_html=True,
            )

            if f.manual_review_notes:
                st.markdown(
                    f"""
                    <div style="background-color: var(--color-surface-subtle); border-left: 3px solid var(--color-text-secondary); padding: 0.6rem 0.9rem; margin-top: 0.5rem; font-size: 0.88rem;">
                      <strong>Analyst Review Note:</strong> {f.manual_review_notes}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            # Status updater form
            st.markdown("---")
            with st.form(key=f"status_form_{f.finding_id}"):
                c1, c2 = st.columns([1, 2])
                with c1:
                    new_st = st.selectbox(
                        "Update Status",
                        [s.value for s in FindingStatus],
                        index=[s.value for s in FindingStatus].index(f.status.value),
                        key=f"st_select_{f.finding_id}",
                    )
                with c2:
                    note = st.text_input(
                        "Status Transition Reason",
                        value=f.status_notes or "",
                        key=f"note_input_{f.finding_id}",
                    )

                if st.form_submit_button("Update Status"):
                    repo.update_finding_status(f.finding_id, FindingStatus(new_st), notes=note)
                    repo.save_audit_event(
                        AuditEvent(
                            engagement_id=selected_eng.engagement_id,
                            event_type=AuditEventType.FINDING_UPDATED,
                            description=f"Finding '{f.finding_id}' status updated to '{new_st}'.",
                            details={
                                "finding_id": f.finding_id,
                                "new_status": new_st,
                                "notes": note,
                            },
                        )
                    )
                    st.success(f"Status updated to '{new_st}'.")
                    st.rerun()


def render_reports(repo: Repository) -> None:
    """Render report preview and download interface (JSON, Markdown, sanitized HTML)."""
    st.title("Assessment Reports")
    st.markdown(
        "<p style='color: var(--color-text-secondary); margin-top: -0.25rem; margin-bottom: 1.25rem;'>"
        "Export audit-ready documentation in structured JSON, human-readable Markdown, or sanitized HTML."
        "</p>",
        unsafe_allow_html=True,
    )

    engagements = repo.list_engagements()
    if not engagements:
        st.info("No engagements found.")
        return

    eng_map = {f"{e.name} ({e.target_definition.normalized_url})": e for e in engagements}
    selected_label = st.selectbox("Select Engagement", list(eng_map.keys()), key="rep_eng_select")
    selected_eng = eng_map[selected_label]

    endpoints = repo.get_endpoints(selected_eng.engagement_id)
    checks = repo.get_latest_checks(selected_eng.engagement_id)
    findings = repo.get_findings(selected_eng.engagement_id)

    report_data = ReportData(
        engagement=selected_eng,
        endpoints=endpoints,
        checks=checks,
        findings=findings,
    )

    fmt = st.radio(
        "Report Format",
        ["Markdown", "Sanitized HTML", "JSON"],
        horizontal=True,
        key="rep_fmt_radio",
    )

    if fmt == "Markdown":
        content = generate_markdown_report(report_data)
        mime = "text/markdown"
        st.download_button(
            label="Download Markdown Report",
            data=content,
            file_name=f"bountypilot_{selected_eng.engagement_id}.md",
            mime=mime,
            key="dl_md_btn",
        )
        st.markdown(content)

    elif fmt == "Sanitized HTML":
        content = generate_html_report(report_data)
        mime = "text/html"
        st.download_button(
            label="Download Sanitized HTML Report",
            data=content,
            file_name=f"bountypilot_{selected_eng.engagement_id}.html",
            mime=mime,
            key="dl_html_btn",
        )
        if hasattr(st, "html"):
            st.html(content)
        else:
            st.components.v1.html(content, height=600, scrolling=True)

    else:
        content = generate_json_report(report_data)
        mime = "application/json"
        st.download_button(
            label="Download JSON Report",
            data=content,
            file_name=f"bountypilot_{selected_eng.engagement_id}.json",
            mime=mime,
            key="dl_json_btn",
        )
        st.json(content)


def render_history_settings(repo: Repository) -> None:
    """Render audit history, configuration display, and engagement deletion."""
    st.title("Assessment History & Scope Management")
    st.markdown(
        "<p style='color: var(--color-text-secondary); margin-top: -0.25rem; margin-bottom: 1.25rem;'>"
        "Review chronological audit trails, active boundary configurations, and manage stored engagement data."
        "</p>",
        unsafe_allow_html=True,
    )

    engagements = repo.list_engagements()
    if not engagements:
        st.info("No engagements found.")
        return

    eng_map = {f"{e.name} ({e.target_definition.normalized_url})": e for e in engagements}
    selected_label = st.selectbox("Select Engagement", list(eng_map.keys()), key="hist_eng_select")
    selected_eng = eng_map[selected_label]

    tab1, tab2, tab3 = st.tabs(
        ["Audit Event History", "Active Safety Bounds", "Engagement Deletion"]
    )

    with tab1:
        events = repo.get_audit_events(selected_eng.engagement_id)
        if not events:
            st.info("No audit events recorded.")
        else:
            table = []
            for ev in events:
                table.append(
                    {
                        "Timestamp": ev.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                        "Type": ev.event_type.value,
                        "Description": ev.description,
                        "Details": json.dumps(ev.details),
                    }
                )
            st.dataframe(table, width="stretch")

    with tab2:
        st.markdown("#### Configured Safety Limits")
        st.markdown(
            """
            BountyPilot enforces hard defensive bounds across all assessment runs:
            - **Max Requests per Engagement:** 100 requests (hard limit)
            - **Default Request Rate:** 1.0 request/second (token-bucket limiter)
            - **HTTP Verbs Permitted:** `GET`, `HEAD`, `OPTIONS` only (`POST`, `PUT`, `DELETE` unconditionally prohibited)
            - **Connection Timeout:** 5.0 seconds | **Read Timeout:** 10.0 seconds
            - **Max Response Size:** 2 MB streaming limit
            - **Max Redirect Hops:** 5 hops (revalidated against ScopeGuard at every hop)
            - **SSRF Defense:** Unconditionally blocks `169.254.169.254`, `metadata.google.internal`, and link-local ranges
            - **Private IP Defense:** Requires explicit analyst lab opt-in flag
            """
        )

    with tab3:
        st.markdown(
            """
            <div class="bp-banner-unauthorized">
              <strong>Caution: Permanent Deletion</strong><br>
              Deleting an engagement permanently removes its target definitions, endpoints, findings, and audit records.
            </div>
            """,
            unsafe_allow_html=True,
        )
        confirm_del = st.checkbox(
            "I understand that this action is irreversible.", key="del_confirm_check"
        )
        if st.button("Delete Engagement Permanently", disabled=not confirm_del, key="del_eng_btn"):
            repo.delete_engagement(selected_eng.engagement_id)
            st.success(f"Engagement '{selected_eng.name}' deleted successfully.")
            st.rerun()


if __name__ == "__main__":
    main()
