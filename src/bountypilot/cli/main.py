"""BountyPilot command-line interface entry point."""

import argparse
import sys

from bountypilot import __version__
from bountypilot.analyzers.orchestrator import AnalysisOrchestrator
from bountypilot.core.config import BountyPilotConfig, CrawlerLimits, NetworkLimits
from bountypilot.core.enums import AssessmentStatus, AuditEventType, FindingStatus, Severity
from bountypilot.core.exceptions import BountyPilotError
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


def build_parser() -> argparse.ArgumentParser:
    """Construct command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="bountypilot",
        description="BountyPilot - Defensive Web Application Security Assessment Platform",
    )
    parser.add_argument("--version", action="version", version=f"BountyPilot v{__version__}")
    parser.add_argument("--db", default="bountypilot.db", help="Path to SQLite database file")

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # version
    subparsers.add_parser("version", help="Display application version and safety defaults")

    # config
    subparsers.add_parser("config", help="Display current security bounds and configuration")

    # engagement
    eng_parser = subparsers.add_parser("engagement", help="Manage assessment engagements")
    eng_sub = eng_parser.add_subparsers(dest="subcommand", help="Engagement subcommands")

    # engagement create
    create_p = eng_sub.add_parser("create", help="Create a new assessment engagement")
    create_p.add_argument("--name", required=True, help="Engagement name")
    create_p.add_argument("--target", required=True, help="Target URL (e.g. https://example.com)")
    create_p.add_argument("--description", default="", help="Engagement description")
    create_p.add_argument(
        "--subdomains", action="store_true", help="Authorize subdomains (*.target)"
    )
    create_p.add_argument(
        "--private", action="store_true", help="Allow private/loopback IP (lab mode)"
    )
    create_p.add_argument(
        "--ports", default="", help="Comma-separated allowed ports (e.g. 80,443,8443)"
    )

    # engagement list
    eng_sub.add_parser("list", help="List all registered engagements")

    # engagement delete
    del_p = eng_sub.add_parser("delete", help="Delete an engagement and its records")
    del_p.add_argument("--id", required=True, help="Engagement ID")

    # engagement authorize
    auth_p = eng_sub.add_parser("authorize", help="Record explicit analyst authorization")
    auth_p.add_argument("--id", required=True, help="Engagement ID")
    auth_p.add_argument("--analyst", required=True, help="Analyst full name")
    auth_p.add_argument("--statement", default=None, help="Custom authorization statement")

    # scope validate
    scope_p = subparsers.add_parser("scope", help="Validate URLs against scope rules")
    scope_sub = scope_p.add_subparsers(dest="subcommand", help="Scope subcommands")
    val_p = scope_sub.add_parser("validate", help="Validate a candidate URL against target scope")
    val_p.add_argument("--target", required=True, help="Base target URL")
    val_p.add_argument("--url", required=True, help="Candidate URL to test")
    val_p.add_argument("--subdomains", action="store_true", help="Allow subdomains")
    val_p.add_argument("--private", action="store_true", help="Allow private IP")

    # scan
    scan_p = subparsers.add_parser(
        "scan", help="Run bounded crawl and assessment against authorized target"
    )
    scan_p.add_argument("--engagement", required=True, help="Engagement ID")
    scan_p.add_argument("--depth", type=int, default=2, help="Crawl depth (max 5)")
    scan_p.add_argument("--pages", type=int, default=50, help="Max pages (max 200)")
    scan_p.add_argument("--rps", type=float, default=1.0, help="Requests per second (max 5.0)")

    # findings
    f_parser = subparsers.add_parser("findings", help="Inspect and manage assessment findings")
    f_sub = f_parser.add_subparsers(dest="subcommand", help="Findings subcommands")
    f_list = f_sub.add_parser("list", help="List findings for an engagement")
    f_list.add_argument("--engagement", required=True, help="Engagement ID")
    f_list.add_argument(
        "--severity", choices=[s.value for s in Severity], help="Filter by severity"
    )
    f_list.add_argument(
        "--status", choices=[st.value for st in FindingStatus], help="Filter by status"
    )

    f_upd = f_sub.add_parser("update", help="Update finding status")
    f_upd.add_argument("--id", required=True, help="Finding ID")
    f_upd.add_argument(
        "--status", required=True, choices=[st.value for st in FindingStatus], help="New status"
    )
    f_upd.add_argument("--notes", default=None, help="Analyst notes for status transition")

    # report
    rep_p = subparsers.add_parser("report", help="Generate assessment report")
    rep_p.add_argument("--engagement", required=True, help="Engagement ID")
    rep_p.add_argument(
        "--format", choices=["json", "markdown", "html"], default="markdown", help="Report format"
    )
    rep_p.add_argument(
        "--output", default=None, help="File path to save report (prints to stdout if omitted)"
    )

    # recon
    recon_p = subparsers.add_parser(
        "recon", help="Execute security reconnaissance (DNS, TLS, assets, ports, tech)"
    )
    recon_p.add_argument("--id", required=True, help="Engagement ID")
    recon_p.add_argument("--ports", default="", help="Comma-separated authorized ports to probe")

    return parser


def handle_engagement_create(args: argparse.Namespace, repo: Repository) -> int:
    """Create engagement command handler."""
    norm = normalize_target_url(args.target)
    allowed_ports: list[int] = [norm.port]
    if args.ports:
        allowed_ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]

    from bountypilot.core.models import TargetDefinition

    target_def = TargetDefinition(
        raw_target=args.target,
        normalized_url=norm.url,
        scheme=norm.scheme,
        hostname=norm.hostname,
        port=norm.port,
        path=norm.path,
        allow_subdomains=args.subdomains,
        allow_private_network=args.private,
        allowed_ports=allowed_ports,
    )
    eng = Engagement(
        name=args.name,
        description=args.description,
        target_definition=target_def,
        status=AssessmentStatus.PENDING,
    )
    repo.save_engagement(eng)

    from bountypilot.core.models import AuditEvent

    event = AuditEvent(
        engagement_id=eng.engagement_id,
        event_type=AuditEventType.ENGAGEMENT_CREATED,
        description=f"Created engagement '{eng.name}' for target {norm.origin}.",
        details={"target": norm.url, "subdomains": args.subdomains, "private": args.private},
    )
    repo.save_audit_event(event)

    print(f"Created Engagement: {eng.name}")
    print(f"  ID         : {eng.engagement_id}")
    print(f"  Target URL : {target_def.normalized_url}")
    print(f"  Status     : {eng.status.value}")
    print("  Note       : Explicit authorization acknowledgement required before scanning.")
    return 0


def handle_engagement_list(repo: Repository) -> int:
    """List engagements command handler."""
    engs = repo.list_engagements()
    if not engs:
        print("No engagements found in database.")
        return 0

    print(f"{'ID':<38} | {'NAME':<20} | {'TARGET':<30} | {'AUTHORIZED':<10} | {'STATUS'}")
    print("-" * 115)
    for e in engs:
        auth_str = "Yes" if e.is_authorized else "No"
        print(
            f"{e.engagement_id:<38} | {e.name[:20]:<20} | {e.target_definition.normalized_url[:30]:<30} | {auth_str:<10} | {e.status.value}"
        )
    return 0


def handle_engagement_delete(args: argparse.Namespace, repo: Repository) -> int:
    """Delete engagement command handler."""
    repo.delete_engagement(args.id)
    print(f"Successfully deleted engagement '{args.id}' and all associated records.")
    return 0


def handle_engagement_authorize(args: argparse.Namespace, repo: Repository) -> int:
    """Authorize engagement command handler."""
    eng = repo.get_engagement(args.id)
    from bountypilot.core.models import AuditEvent, AuthorizationRecord

    auth = AuthorizationRecord(
        analyst_name=args.analyst,
        target_summary=eng.target_definition.normalized_url,
    )
    if args.statement:
        auth.assertion_text = args.statement

    eng.authorization = auth
    repo.save_engagement(eng)

    event = AuditEvent(
        engagement_id=eng.engagement_id,
        event_type=AuditEventType.AUTHORIZATION_RECORDED,
        description=f"Authorization asserted by analyst '{args.analyst}'.",
        details={"analyst": args.analyst, "statement": auth.assertion_text},
    )
    repo.save_audit_event(event)

    print(f"Authorization recorded for engagement '{eng.name}'.")
    print(f"  Analyst   : {auth.analyst_name}")
    print(f"  Timestamp : {auth.acknowledged_at.isoformat()}")
    print("  Ready for defensive assessment.")
    return 0


def handle_scope_validate(args: argparse.Namespace) -> int:
    """Scope validation command handler."""
    guard = ScopeGuard(
        target_url=args.target,
        allow_subdomains=args.subdomains,
        allow_private_network=args.private,
    )
    decision = guard.validate_url(args.url)
    print("Scope Decision:")
    print(f"  Candidate URL : {args.url}")
    print(f"  Allowed       : {decision.is_allowed}")
    print(f"  Reason        : {decision.reason}")
    if decision.resolved_ip:
        print(f"  Resolved IP   : {decision.resolved_ip}")
    return 0 if decision.is_allowed else 1


def handle_scan(args: argparse.Namespace, repo: Repository) -> int:
    """Execute scan command handler."""
    eng = repo.get_engagement(args.engagement)
    if not eng.is_authorized:
        print(f"ERROR: Engagement '{eng.name}' has not been authorized by an analyst.")
        print(
            f"Run: bountypilot engagement authorize --id {eng.engagement_id} --analyst 'Your Name'"
        )
        return 1

    target = eng.target_definition
    guard = ScopeGuard(
        target_url=target.normalized_url,
        allow_subdomains=target.allow_subdomains,
        allow_private_network=target.allow_private_network,
        allowed_ports=target.allowed_ports,
    )

    net_limits = NetworkLimits(requests_per_second=args.rps)
    crawler_limits = CrawlerLimits(max_depth=args.depth, max_pages=args.pages)

    print(f"Starting assessment for engagement: {eng.name}")
    print(f"  Target URL : {target.normalized_url}")
    print(
        f"  Limits     : depth={crawler_limits.max_depth}, max_pages={crawler_limits.max_pages}, rps={net_limits.requests_per_second}"
    )

    with GuardedHttpClient(scope_guard=guard, limits=net_limits) as client:
        # 1. Bounded Crawl
        print("[1/3] Crawling in-scope endpoints...")
        crawler = BoundedCrawler(client=client, scope_guard=guard, limits=crawler_limits)
        inventory, responses, summary = crawler.crawl(target.normalized_url)
        print(
            f"      Discovered {len(inventory)} endpoints (visited {summary.total_visited}, skipped {summary.skipped_binaries} binaries)."
        )

        repo.save_endpoints(eng.engagement_id, inventory)

        # 2. Security Analysis Orchestration
        print("[2/3] Executing passive and safe active security analyzers...")
        orchestrator = AnalysisOrchestrator.create_default(client=client)
        assessment_result = orchestrator.run_assessment(
            engagement_id=eng.engagement_id,
            endpoints=inventory,
            responses=responses,
        )
        repo.save_assessment_run(assessment_result)

        # 3. Finding Correlation & Risk Scoring
        print("[3/3] Correlating and scoring findings...")
        consolidated_findings = FindingCorrelator.correlate(
            engagement_id=eng.engagement_id,
            raw_findings=assessment_result.raw_findings,
        )
        repo.save_findings(consolidated_findings)

        eng.status = AssessmentStatus.COMPLETED
        repo.save_engagement(eng)

        print("-" * 60)
        print("Assessment Complete!")
        print(f"  Total Endpoints Scanned : {len(inventory)}")
        print(f"  Total Checks Executed   : {assessment_result.total_checks_executed}")
        print(f"  Unique Findings Flagged : {len(consolidated_findings)}")
        for f in consolidated_findings:
            print(f"    [{f.severity.value:<13}] {f.title} (Heuristic: {f.heuristic_score})")

    return 0


def handle_findings_list(args: argparse.Namespace, repo: Repository) -> int:
    """List findings command handler."""
    sev = Severity(args.severity) if args.severity else None
    st = FindingStatus(args.status) if args.status else None
    findings = repo.get_findings(args.engagement, severity=sev, status=st)

    if not findings:
        print(f"No findings found for engagement '{args.engagement}'.")
        return 0

    print(f"{'ID':<18} | {'SEVERITY':<13} | {'SCORE':<5} | {'STATUS':<15} | {'TITLE'}")
    print("-" * 80)
    for f in findings:
        print(
            f"{f.finding_id:<18} | {f.severity.value:<13} | {f.heuristic_score:<5.1f} | {f.status.value:<15} | {f.title}"
        )
    return 0


def handle_findings_update(args: argparse.Namespace, repo: Repository) -> int:
    """Update finding status command handler."""
    st = FindingStatus(args.status)
    repo.update_finding_status(args.id, new_status=st, notes=args.notes)
    print(f"Updated finding '{args.id}' status to '{st.value}'.")
    return 0


def handle_report(args: argparse.Namespace, repo: Repository) -> int:
    """Generate report command handler."""
    eng = repo.get_engagement(args.engagement)
    endpoints = repo.get_endpoints(eng.engagement_id)
    checks = repo.get_latest_checks(eng.engagement_id)
    findings = repo.get_findings(eng.engagement_id)

    report_data = ReportData(
        engagement=eng,
        endpoints=endpoints,
        checks=checks,
        findings=findings,
    )

    if args.format == "json":
        content = generate_json_report(report_data)
    elif args.format == "html":
        content = generate_html_report(report_data)
    else:
        content = generate_markdown_report(report_data)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"Report exported successfully to {args.output}")
    else:
        print(content)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Main CLI execution router."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command or args.command == "version":
        from bountypilot.cli.main import handle_version

        return handle_version()
    elif args.command == "config":
        from bountypilot.cli.main import handle_config

        return handle_config()

    # Operations requiring SQLite database
    db = Database(args.db)
    try:
        repo = Repository(db)

        if args.command == "engagement":
            if args.subcommand == "create":
                return handle_engagement_create(args, repo)
            elif args.subcommand == "list":
                return handle_engagement_list(repo)
            elif args.subcommand == "delete":
                return handle_engagement_delete(args, repo)
            elif args.subcommand == "authorize":
                return handle_engagement_authorize(args, repo)
            else:
                parser.print_help()
                return 0

        elif args.command == "scope":
            if args.subcommand == "validate":
                return handle_scope_validate(args)
            else:
                parser.print_help()
                return 0

        elif args.command == "scan":
            return handle_scan(args, repo)

        elif args.command == "findings":
            if args.subcommand == "list":
                return handle_findings_list(args, repo)
            elif args.subcommand == "update":
                return handle_findings_update(args, repo)
            else:
                parser.print_help()
                return 0

        elif args.command == "report":
            return handle_report(args, repo)

        elif args.command == "recon":
            return handle_recon(args, repo)

    except BountyPilotError as exc:
        print(f"BountyPilot Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unexpected Error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()

    parser.print_help()
    return 0


def handle_recon(args: argparse.Namespace, repo: Repository) -> int:
    """Execute authorized security reconnaissance for an engagement."""
    from bountypilot.recon.orchestrator import ReconOrchestrator

    engagement = repo.get_engagement(args.id)
    if not engagement.is_authorized:
        print(
            f"Error: Engagement '{args.id}' is not authorized. Run 'engagement authorize' first.",
            file=sys.stderr,
        )
        return 1

    ports = (
        [int(p.strip()) for p in args.ports.split(",") if p.strip().isdigit()]
        if args.ports
        else None
    )

    print(
        f"[*] Starting security reconnaissance for: {engagement.name} "
        f"({engagement.target_definition.normalized_url})"
    )
    orchestrator = ReconOrchestrator(engagement=engagement, repository=repo)
    summary = orchestrator.run_recon(ports_to_scan=ports)

    print("[+] Reconnaissance Complete:")
    print(f"    - DNS Records Discovered   : {len(summary.dns_records)}")
    print(f"    - DNS Security Observations: {len(summary.dns_observations)}")
    print(f"    - TLS Certificates         : {len(summary.tls_certificates)}")
    print(f"    - Discovered Assets        : {len(summary.discovered_assets)}")
    print(f"    - Port & Service Checks    : {len(summary.port_services)}")
    print(f"    - Technology Fingerprints  : {len(summary.technologies)}")

    for t in summary.technologies:
        print(
            f"      * [{t.category.upper()}] {t.tech_name} ({t.confidence.value}) via {t.evidence_source}"
        )

    return 0


def handle_version() -> int:
    """Print application version and execution mode."""
    print(f"BountyPilot v{__version__}")
    print("Mode: Defensive Web Security Testing (Offline-first, bounded network engine)")
    print("Safety Policy: Non-destructive, GET/HEAD/OPTIONS only, strict scope enforcement")
    return 0


def handle_config() -> int:
    """Print active configuration parameters and safety limits."""
    config = BountyPilotConfig()
    print("BountyPilot Active Safety Configuration:")
    print(f"  - Max Requests/Engagement : {config.network.max_requests_per_engagement}")
    print(f"  - Request Rate Target     : {config.network.requests_per_second} req/sec")
    print(f"  - Connection Timeout      : {config.network.connection_timeout_seconds}s")
    print(f"  - Read Timeout            : {config.network.read_timeout_seconds}s")
    print(f"  - Max Response Size       : {config.network.max_response_bytes} bytes")
    print(f"  - Max Redirect Hops       : {config.network.max_redirects}")
    print(f"  - Enforce TLS Verify      : {config.network.verify_tls}")
    print(f"  - Max Crawl Depth         : {config.crawler.max_depth}")
    print(f"  - Max Discovered Pages    : {config.crawler.max_pages}")
    print(f"  - Private Network Opt-in  : {config.allow_private_network}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
