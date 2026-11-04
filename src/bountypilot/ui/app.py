"""Streamlit interface for BountyPilot web application security assessment."""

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

# Configure page settings
st.set_page_config(
    page_title="BountyPilot Security Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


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
    st.sidebar.title("🛡️ BountyPilot")
    st.sidebar.caption("Defensive Web Security Assessment Platform")

    menu_options = [
        "Overview",
        "Engagements",
        "Assessment",
        "Endpoint Inventory",
        "Findings",
        "Reports",
        "History & Settings",
    ]
    choice = st.sidebar.radio("Navigation", menu_options, index=0, key="nav_radio")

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
    st.title("🛡️ Assessment Operations Dashboard")
    st.markdown("Defensive, bounded, and evidence-backed web application security auditing.")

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

    st.subheader("Recent Engagements")
    if not engagements:
        st.info(
            "No engagements registered yet. Navigate to 'Engagements' to define an authorized assessment target."
        )
    else:
        eng_table = []
        for e in engagements[:5]:
            eng_table.append(
                {
                    "ID": e.engagement_id,
                    "Name": e.name,
                    "Target": e.target_definition.normalized_url,
                    "Authorized": "✅ Yes" if e.is_authorized else "❌ Pending",
                    "Status": e.status.value,
                    "Created": e.created_at.strftime("%Y-%m-%d %H:%M UTC"),
                }
            )
        st.dataframe(eng_table, width="stretch")


def render_engagements(repo: Repository) -> None:
    """Render engagement creation, scope definition, and authorization recording."""
    st.title("🎯 Engagement Scope & Authorization")

    tab1, tab2 = st.tabs(["Active Engagements", "New Engagement"])

    with tab1:
        engagements = repo.list_engagements()
        if not engagements:
            st.info("No engagements found. Use the 'New Engagement' tab to create one.")
        else:
            for eng in engagements:
                with st.expander(
                    f"📁 {eng.name} ({eng.target_definition.normalized_url})", expanded=False
                ):
                    col_a, col_b = st.columns([2, 1])
                    with col_a:
                        st.markdown(f"**Engagement ID:** `{eng.engagement_id}`")
                        st.markdown(
                            f"**Target Origin:** `{eng.target_definition.scheme}://{eng.target_definition.hostname}:{eng.target_definition.port}`"
                        )
                        st.markdown(
                            f"**Subdomain Scope:** `{'Explicitly Allowed' if eng.target_definition.allow_subdomains else 'Exact Hostname Only'}`"
                        )
                        st.markdown(
                            f"**Private/Lab Opt-in:** `{'Enabled' if eng.target_definition.allow_private_network else 'Disabled (Public Only)'}`"
                        )
                        st.markdown(f"**Allowed Ports:** `{eng.target_definition.allowed_ports}`")
                    with col_b:
                        st.markdown(f"**Status:** `{eng.status.value}`")
                        if eng.is_authorized and eng.authorization:
                            st.success(f"Authorized by: {eng.authorization.analyst_name}")
                            st.caption(
                                f"Acknowledged: {eng.authorization.acknowledged_at.strftime('%Y-%m-%d %H:%M UTC')}"
                            )
                        else:
                            st.warning("⚠️ Lacks Explicit Authorization")

                    # Authorization form if not authorized
                    if not eng.is_authorized:
                        st.markdown("---")
                        st.subheader("Record Authorization Assertion")
                        with st.form(key=f"auth_form_{eng.engagement_id}"):
                            analyst = st.text_input(
                                "Analyst Full Name", key=f"analyst_{eng.engagement_id}"
                            )
                            ack = st.checkbox(
                                "I explicitly confirm that I am authorized to test this target application within defined boundaries.",
                                key=f"ack_{eng.engagement_id}",
                            )
                            if st.form_submit_button("Record Authorization Acknowledgement"):
                                if not analyst.strip() or not ack:
                                    st.error(
                                        "You must enter your name and check the authorization confirmation."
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
                                    st.success("Authorization recorded successfully!")
                                    st.rerun()

    with tab2:
        st.subheader("Create New Assessment Scope")
        with st.form(key="create_engagement_form"):
            name = st.text_input(
                "Engagement Name", placeholder="e.g. Q4 Web Portal Audit", key="eng_name_input"
            )
            target = st.text_input(
                "Target URL", placeholder="https://example.com:8443", key="eng_target_input"
            )
            desc = st.text_area(
                "Description / Objective",
                placeholder="Defensive configuration audit...",
                key="eng_desc_input",
            )

            st.markdown("#### Safety & Scope Boundaries")
            subdomains = st.checkbox(
                "Allow in-scope subdomains (*.example.com)", value=False, key="eng_sub_input"
            )
            private_lab = st.checkbox(
                "Allow private / loopback IP addresses (Local lab testing only)",
                value=False,
                key="eng_priv_input",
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
                            f"Engagement '{new_eng.name}' created! Remember to record authorization before scanning."
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Target validation failed: {exc}")


def render_assessment(repo: Repository) -> None:
    """Render assessment runner requiring explicit authorization confirm before scanning."""
    st.title("🚀 Execute Assessment")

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
            f"- **Subdomains:** `{'Permitted' if selected_eng.target_definition.allow_subdomains else 'Forbidden'}`"
        )
        st.markdown(
            f"- **Private Lab Testing:** `{'Enabled' if selected_eng.target_definition.allow_private_network else 'Disabled'}`"
        )
        if selected_eng.is_authorized and selected_eng.authorization:
            st.markdown(
                f"- **Authorization:** `Confirmed by {selected_eng.authorization.analyst_name}`"
            )
        else:
            st.markdown("- **Authorization:** `❌ NOT RECORDED`")

    if not selected_eng.is_authorized:
        st.error(
            "⚠️ Cannot initiate assessment: An explicit authorization acknowledgement must be recorded first."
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
                    st.info("Crawling in-scope endpoints within bounds...")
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
                    f"Assessment complete! Discovered {len(inventory)} pages, flagged {len(findings)} findings."
                )
            except Exception as exc:
                st.error(f"Assessment error: {exc}")


def render_endpoints(repo: Repository) -> None:
    """Render endpoint inventory discovered during bounded crawl."""
    st.title("🌐 Discovered Endpoint Inventory")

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

    st.markdown(f"**Showing {len(filtered)} of {len(endpoints)} Discovered Endpoints**")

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
    st.title("🛡️ Assessment Findings")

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

    st.markdown(f"**Displaying {len(filtered)} of {len(findings)} Consolidated Findings**")

    for f in filtered:
        with st.expander(
            f"[{f.severity.value}] {f.title} (Score: {f.heuristic_score}) - {f.status.value}",
            expanded=False,
        ):
            st.markdown(
                f"**Finding ID:** `{f.finding_id}` | **Rule ID:** `{f.rule_id}` | **CWE:** `{f.cwe_id or 'N/A'}`"
            )
            st.markdown(
                f"**Confidence:** {f.confidence.value} | **BountyPilot Heuristic Score:** `{f.heuristic_score} / 10.0`"
            )
            st.markdown(f"**Description:** {f.description}")
            st.markdown(f"**Impact:** {f.impact}")

            st.markdown("**Affected Endpoints:**")
            for u in f.affected_urls:
                st.markdown(f"- `{u}`")

            st.markdown("**Sanitized Evidence:**")
            for ev in f.evidence_items:
                st.code(f"[{ev.url}]\n{ev.snippet}", language="text")

            st.info(f"💡 **Remediation Guidance:**\n\n{f.remediation}")

            if f.manual_review_notes:
                st.warning(f"🔍 **Analyst Review Note:** {f.manual_review_notes}")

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
                    st.success(f"Status updated to '{new_st}'!")
                    st.rerun()


def render_reports(repo: Repository) -> None:
    """Render report preview and download interface (JSON, Markdown, sanitized HTML)."""
    st.title("📄 Assessment Reports")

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
            label="📥 Download Markdown Report",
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
            label="📥 Download Sanitized HTML Report",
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
            label="📥 Download JSON Report",
            data=content,
            file_name=f"bountypilot_{selected_eng.engagement_id}.json",
            mime=mime,
            key="dl_json_btn",
        )
        st.json(content)


def render_history_settings(repo: Repository) -> None:
    """Render audit history, configuration display, and engagement deletion."""
    st.title("⚙️ Assessment History & Scope Management")

    engagements = repo.list_engagements()
    if not engagements:
        st.info("No engagements found.")
        return

    eng_map = {f"{e.name} ({e.target_definition.normalized_url})": e for e in engagements}
    selected_label = st.selectbox("Select Engagement", list(eng_map.keys()), key="hist_eng_select")
    selected_eng = eng_map[selected_label]

    tab1, tab2 = st.tabs(["Audit Event History", "Engagement Deletion"])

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
        st.warning(
            "⚠️ Deleting an engagement permanently removes its target definitions, endpoints, findings, and audit records."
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
