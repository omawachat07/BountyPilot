"""Repository layer providing parameterized CRUD operations for all entities."""

import contextlib
import json
from datetime import UTC, datetime
from typing import Any

from bountypilot.analyzers.orchestrator import AssessmentResult, CheckExecution
from bountypilot.core.enums import (
    AssessmentStatus,
    AuditEventType,
    CheckStatus,
    Confidence,
    FindingStatus,
    Severity,
)
from bountypilot.core.exceptions import RecordNotFoundError
from bountypilot.core.models import AuditEvent, AuthorizationRecord, Program, TargetDefinition
from bountypilot.crawler.models import EndpointRecord
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.recon.models import (
    DiscoveredAsset,
    DNSObservation,
    DNSRecord,
    PortServiceInfo,
    ReconSummary,
    TechnologyFingerprint,
    TLSCertificateInfo,
)
from bountypilot.storage.database import Database


class Repository:
    """Provides strongly typed, parameterized persistence using SQLite."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.db.init_schema()

    # --- Programs ---

    def save_program(self, program: Program) -> None:
        """Insert or replace a bug bounty program."""
        with self.db.transaction() as cur:
            cur.execute(
                """
                INSERT INTO programs (
                    program_id, name, description, platform, policy_url, contact_email, created_at, owner_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(program_id) DO UPDATE SET
                    name = excluded.name,
                    description = excluded.description,
                    platform = excluded.platform,
                    policy_url = excluded.policy_url,
                    contact_email = excluded.contact_email,
                    owner_id = excluded.owner_id;
                """,
                (
                    program.program_id,
                    program.name,
                    program.description,
                    program.platform,
                    program.policy_url,
                    program.contact_email,
                    program.created_at.isoformat(),
                    program.owner_id,
                ),
            )

    def get_program(self, program_id: str, owner_id: str | None = None) -> Program:
        """Retrieve program by ID."""
        cur = self.db.conn.cursor()
        if owner_id:
            cur.execute(
                "SELECT * FROM programs WHERE program_id = ? AND owner_id = ?;",
                (program_id, owner_id),
            )
        else:
            cur.execute("SELECT * FROM programs WHERE program_id = ?;", (program_id,))
        row = cur.fetchone()
        if not row:
            raise RecordNotFoundError(f"Program '{program_id}' not found.")
        return Program(
            program_id=row["program_id"],
            name=row["name"],
            description=row["description"],
            platform=row["platform"],
            policy_url=row["policy_url"],
            contact_email=row["contact_email"],
            created_at=datetime.fromisoformat(row["created_at"]),
            owner_id=row["owner_id"],
        )

    def list_programs(self, owner_id: str | None = None) -> list[Program]:
        """List all bug bounty programs."""
        cur = self.db.conn.cursor()
        if owner_id:
            cur.execute(
                "SELECT * FROM programs WHERE owner_id = ? ORDER BY created_at DESC;",
                (owner_id,),
            )
        else:
            cur.execute("SELECT * FROM programs ORDER BY created_at DESC;")
        rows = cur.fetchall()
        return [
            Program(
                program_id=r["program_id"],
                name=r["name"],
                description=r["description"],
                platform=r["platform"],
                policy_url=r["policy_url"],
                contact_email=r["contact_email"],
                created_at=datetime.fromisoformat(r["created_at"]),
                owner_id=r["owner_id"],
            )
            for r in rows
        ]

    def delete_program(self, program_id: str, owner_id: str | None = None) -> bool:
        """Delete program."""
        with self.db.transaction() as cur:
            if owner_id:
                cur.execute(
                    "DELETE FROM programs WHERE program_id = ? AND owner_id = ?;",
                    (program_id, owner_id),
                )
            else:
                cur.execute("DELETE FROM programs WHERE program_id = ?;", (program_id,))
            if cur.rowcount == 0:
                raise RecordNotFoundError(f"Program '{program_id}' not found.")
        return True

    # --- Engagements & Targets ---

    def save_engagement(self, engagement: Engagement) -> None:
        """Insert or replace engagement and its target definition."""
        with self.db.transaction() as cur:
            cur.execute(
                """
                INSERT INTO engagements (
                    engagement_id, program_id, name, description, created_at, status, owner_id, archived
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id) DO UPDATE SET
                    program_id = excluded.program_id,
                    name = excluded.name,
                    description = excluded.description,
                    status = excluded.status,
                    owner_id = excluded.owner_id,
                    archived = excluded.archived;
                """,
                (
                    engagement.engagement_id,
                    engagement.program_id,
                    engagement.name,
                    engagement.description,
                    engagement.created_at.isoformat(),
                    engagement.status.value,
                    engagement.owner_id,
                    1 if engagement.archived else 0,
                ),
            )
            t = engagement.target_definition
            cur.execute(
                """
                INSERT INTO targets (
                    engagement_id, raw_target, normalized_url, scheme, hostname,
                    port, path, allow_subdomains, allow_private_network, allowed_ports_json,
                    additional_hostnames_json, wildcard_patterns_json, excluded_patterns_json,
                    ip_ranges_json, environment, archived
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id) DO UPDATE SET
                    raw_target = excluded.raw_target,
                    normalized_url = excluded.normalized_url,
                    scheme = excluded.scheme,
                    hostname = excluded.hostname,
                    port = excluded.port,
                    path = excluded.path,
                    allow_subdomains = excluded.allow_subdomains,
                    allow_private_network = excluded.allow_private_network,
                    allowed_ports_json = excluded.allowed_ports_json,
                    additional_hostnames_json = excluded.additional_hostnames_json,
                    wildcard_patterns_json = excluded.wildcard_patterns_json,
                    excluded_patterns_json = excluded.excluded_patterns_json,
                    ip_ranges_json = excluded.ip_ranges_json,
                    environment = excluded.environment,
                    archived = excluded.archived;
                """,
                (
                    engagement.engagement_id,
                    t.raw_target,
                    t.normalized_url,
                    t.scheme,
                    t.hostname,
                    t.port,
                    t.path,
                    1 if t.allow_subdomains else 0,
                    1 if t.allow_private_network else 0,
                    json.dumps(t.allowed_ports),
                    json.dumps(t.additional_hostnames),
                    json.dumps(t.wildcard_patterns),
                    json.dumps(t.excluded_patterns),
                    json.dumps(t.ip_ranges),
                    t.environment,
                    1 if (t.archived or engagement.archived) else 0,
                ),
            )
            if engagement.authorization:
                auth = engagement.authorization
                cur.execute(
                    """
                    INSERT INTO authorization_records (
                        record_id, engagement_id, analyst_name, target_summary, acknowledged_at, assertion_text,
                        authorization_basis, permitted_methods_json, starts_at, expires_at,
                        revoked, revoked_at, revocation_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id) DO UPDATE SET
                        analyst_name = excluded.analyst_name,
                        target_summary = excluded.target_summary,
                        acknowledged_at = excluded.acknowledged_at,
                        assertion_text = excluded.assertion_text,
                        authorization_basis = excluded.authorization_basis,
                        permitted_methods_json = excluded.permitted_methods_json,
                        starts_at = excluded.starts_at,
                        expires_at = excluded.expires_at,
                        revoked = excluded.revoked,
                        revoked_at = excluded.revoked_at,
                        revocation_reason = excluded.revocation_reason;
                    """,
                    (
                        auth.record_id,
                        engagement.engagement_id,
                        auth.analyst_name,
                        auth.target_summary,
                        auth.acknowledged_at.isoformat(),
                        auth.assertion_text,
                        auth.authorization_basis,
                        json.dumps(auth.permitted_methods),
                        auth.starts_at.isoformat() if auth.starts_at else None,
                        auth.expires_at.isoformat() if auth.expires_at else None,
                        1 if auth.revoked else 0,
                        auth.revoked_at.isoformat() if auth.revoked_at else None,
                        auth.revocation_reason,
                    ),
                )

    def get_engagement(self, engagement_id: str, owner_id: str | None = None) -> Engagement:
        """Retrieve engagement by ID with optional tenant/owner restriction."""
        cur = self.db.conn.cursor()
        if owner_id:
            cur.execute(
                "SELECT * FROM engagements WHERE engagement_id = ? AND owner_id = ?;",
                (engagement_id, owner_id),
            )
        else:
            cur.execute("SELECT * FROM engagements WHERE engagement_id = ?;", (engagement_id,))
        row = cur.fetchone()
        if not row:
            raise RecordNotFoundError(f"Engagement '{engagement_id}' not found.")

        cur.execute("SELECT * FROM targets WHERE engagement_id = ?;", (engagement_id,))
        t_row = cur.fetchone()
        if not t_row:
            raise RecordNotFoundError(
                f"Target definition missing for engagement '{engagement_id}'."
            )

        t_keys = t_row.keys()
        additional_hosts: list[str] = []
        if "additional_hostnames_json" in t_keys and t_row["additional_hostnames_json"]:
            with contextlib.suppress(Exception):
                additional_hosts = json.loads(t_row["additional_hostnames_json"])

        wildcard_patterns: list[str] = []
        if "wildcard_patterns_json" in t_keys and t_row["wildcard_patterns_json"]:
            with contextlib.suppress(Exception):
                wildcard_patterns = json.loads(t_row["wildcard_patterns_json"])

        excluded_patterns: list[str] = []
        if "excluded_patterns_json" in t_keys and t_row["excluded_patterns_json"]:
            with contextlib.suppress(Exception):
                excluded_patterns = json.loads(t_row["excluded_patterns_json"])

        ip_ranges: list[str] = []
        if "ip_ranges_json" in t_keys and t_row["ip_ranges_json"]:
            with contextlib.suppress(Exception):
                ip_ranges = json.loads(t_row["ip_ranges_json"])

        environment = t_row["environment"] if "environment" in t_keys else "production"
        is_archived = bool(t_row["archived"]) if "archived" in t_keys else False

        target_def = TargetDefinition(
            raw_target=t_row["raw_target"],
            normalized_url=t_row["normalized_url"],
            scheme=t_row["scheme"],
            hostname=t_row["hostname"],
            port=t_row["port"],
            path=t_row["path"],
            allow_subdomains=bool(t_row["allow_subdomains"]),
            allow_private_network=bool(t_row["allow_private_network"]),
            allowed_ports=json.loads(t_row["allowed_ports_json"]),
            additional_hostnames=additional_hosts,
            wildcard_patterns=wildcard_patterns,
            excluded_patterns=excluded_patterns,
            ip_ranges=ip_ranges,
            environment=environment,
            archived=is_archived,
        )

        cur.execute(
            "SELECT * FROM authorization_records WHERE engagement_id = ?;", (engagement_id,)
        )
        auth_row = cur.fetchone()
        auth: AuthorizationRecord | None = None
        if auth_row:
            a_keys = auth_row.keys()
            auth_basis = (
                auth_row["authorization_basis"]
                if "authorization_basis" in a_keys
                else "Owner Consent"
            )
            permitted_methods = ["passive_recon", "active_web", "api_probing"]
            if "permitted_methods_json" in a_keys and auth_row["permitted_methods_json"]:
                with contextlib.suppress(Exception):
                    permitted_methods = json.loads(auth_row["permitted_methods_json"])

            starts_at = (
                datetime.fromisoformat(auth_row["starts_at"])
                if "starts_at" in a_keys and auth_row["starts_at"]
                else None
            )
            expires_at = (
                datetime.fromisoformat(auth_row["expires_at"])
                if "expires_at" in a_keys and auth_row["expires_at"]
                else None
            )
            revoked = (
                bool(auth_row["revoked"]) if "revoked" in a_keys and auth_row["revoked"] else False
            )
            revoked_at = (
                datetime.fromisoformat(auth_row["revoked_at"])
                if "revoked_at" in a_keys and auth_row["revoked_at"]
                else None
            )
            revocation_reason = (
                auth_row["revocation_reason"] if "revocation_reason" in a_keys else None
            )

            auth = AuthorizationRecord(
                record_id=auth_row["record_id"],
                analyst_name=auth_row["analyst_name"],
                target_summary=auth_row["target_summary"],
                acknowledged_at=datetime.fromisoformat(auth_row["acknowledged_at"]),
                assertion_text=auth_row["assertion_text"],
                authorization_basis=auth_basis,
                permitted_methods=permitted_methods,
                starts_at=starts_at,
                expires_at=expires_at,
                revoked=revoked,
                revoked_at=revoked_at,
                revocation_reason=revocation_reason,
            )

        row_keys = row.keys()
        eng_archived = bool(row["archived"]) if "archived" in row_keys else is_archived
        program_id = row["program_id"] if "program_id" in row_keys else None

        return Engagement(
            engagement_id=row["engagement_id"],
            program_id=program_id,
            name=row["name"],
            description=row["description"],
            created_at=datetime.fromisoformat(row["created_at"]),
            status=AssessmentStatus(row["status"]),
            target_definition=target_def,
            authorization=auth,
            owner_id=row["owner_id"] if "owner_id" in row_keys else "default_analyst",
            archived=eng_archived,
        )

    def list_engagements(
        self, owner_id: str | None = None, include_archived: bool = False
    ) -> list[Engagement]:
        """List engagements, optionally filtered by tenant/owner and archive status."""
        cur = self.db.conn.cursor()
        query = "SELECT engagement_id FROM engagements WHERE 1=1"
        params: list[Any] = []
        if not include_archived:
            query += " AND (archived IS NULL OR archived = 0)"
        if owner_id:
            query += " AND owner_id = ?"
            params.append(owner_id)
        query += " ORDER BY created_at DESC;"

        cur.execute(query, params)
        rows = cur.fetchall()
        return [self.get_engagement(r["engagement_id"]) for r in rows]

    def delete_engagement(self, engagement_id: str, owner_id: str | None = None) -> bool:
        """Delete engagement and cascades to all related records."""
        with self.db.transaction() as cur:
            if owner_id:
                cur.execute(
                    "DELETE FROM engagements WHERE engagement_id = ? AND owner_id = ?;",
                    (engagement_id, owner_id),
                )
            else:
                cur.execute("DELETE FROM engagements WHERE engagement_id = ?;", (engagement_id,))
            if cur.rowcount == 0:
                raise RecordNotFoundError(f"Engagement '{engagement_id}' not found.")
        return True

    # --- Audit Events ---

    def save_audit_event(self, event: AuditEvent) -> None:
        """Persist an audit event."""
        with self.db.transaction() as cur:
            cur.execute(
                """
                INSERT INTO audit_events (
                    event_id, engagement_id, event_type, timestamp, description, details_json
                ) VALUES (?, ?, ?, ?, ?, ?);
                """,
                (
                    event.event_id,
                    event.engagement_id,
                    event.event_type.value,
                    event.timestamp.isoformat(),
                    event.description,
                    json.dumps(event.details),
                ),
            )

    def get_audit_events(self, engagement_id: str) -> list[AuditEvent]:
        """Retrieve audit history for an engagement."""
        cur = self.db.conn.cursor()
        cur.execute(
            "SELECT * FROM audit_events WHERE engagement_id = ? ORDER BY timestamp ASC;",
            (engagement_id,),
        )
        rows = cur.fetchall()
        return [
            AuditEvent(
                event_id=r["event_id"],
                engagement_id=r["engagement_id"],
                event_type=AuditEventType(r["event_type"]),
                timestamp=datetime.fromisoformat(r["timestamp"]),
                description=r["description"],
                details=json.loads(r["details_json"]),
            )
            for r in rows
        ]

    # --- Assessment Runs & Checks ---

    def save_assessment_run(self, result: AssessmentResult) -> None:
        """Persist assessment execution telemetry and check runs."""
        with self.db.transaction() as cur:
            cur.execute(
                """
                INSERT INTO assessment_runs (
                    assessment_id, engagement_id, started_at, completed_at,
                    total_endpoints, total_checks_executed
                ) VALUES (?, ?, ?, ?, ?, ?);
                """,
                (
                    result.assessment_id,
                    result.engagement_id,
                    result.started_at.isoformat(),
                    result.completed_at.isoformat(),
                    result.total_endpoints,
                    result.total_checks_executed,
                ),
            )
            for chk in result.checks:
                cur.execute(
                    """
                    INSERT INTO check_executions (
                        check_id, assessment_id, analyzer_id, analyzer_name,
                        endpoint_url, status, duration_ms, findings_count, error_message
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        chk.check_id,
                        result.assessment_id,
                        chk.analyzer_id,
                        chk.analyzer_name,
                        chk.endpoint_url,
                        chk.status.value,
                        chk.duration_ms,
                        chk.findings_count,
                        chk.error_message,
                    ),
                )

    def get_assessment_runs(self, engagement_id: str | None = None) -> list[dict[str, Any]]:
        """Retrieve assessment runs, optionally filtered by engagement_id."""
        cur = self.db.conn.cursor()
        if engagement_id:
            cur.execute(
                "SELECT * FROM assessment_runs WHERE engagement_id = ? ORDER BY started_at DESC;",
                (engagement_id,),
            )
        else:
            cur.execute("SELECT * FROM assessment_runs ORDER BY started_at DESC;")
        rows = cur.fetchall()
        return [
            {
                "assessment_id": r["assessment_id"],
                "engagement_id": r["engagement_id"],
                "started_at": datetime.fromisoformat(r["started_at"]),
                "completed_at": datetime.fromisoformat(r["completed_at"]),
                "total_endpoints": r["total_endpoints"],
                "total_checks_executed": r["total_checks_executed"],
            }
            for r in rows
        ]

    def get_latest_checks(self, engagement_id: str) -> list[CheckExecution]:
        """Retrieve check executions from the most recent assessment run."""
        cur = self.db.conn.cursor()
        cur.execute(
            """
            SELECT c.* FROM check_executions c
            JOIN assessment_runs a ON c.assessment_id = a.assessment_id
            WHERE a.engagement_id = ?
            ORDER BY a.started_at DESC, c.duration_ms DESC;
            """,
            (engagement_id,),
        )
        rows = cur.fetchall()
        return [
            CheckExecution(
                check_id=r["check_id"],
                analyzer_id=r["analyzer_id"],
                analyzer_name=r["analyzer_name"],
                endpoint_url=r["endpoint_url"],
                status=CheckStatus(r["status"]),
                duration_ms=r["duration_ms"],
                findings_count=r["findings_count"],
                error_message=r["error_message"],
            )
            for r in rows
        ]

    # --- Endpoints ---

    def save_endpoints(self, engagement_id: str, endpoints: list[EndpointRecord]) -> None:
        """Persist discovered in-scope endpoints."""
        with self.db.transaction() as cur:
            for ep in endpoints:
                cur.execute(
                    """
                    INSERT INTO endpoints (
                        endpoint_id, engagement_id, url, method, status_code,
                        content_type, byte_size, response_time_ms, headers_json,
                        depth, parent_url, discovered_links_json, discovered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(endpoint_id) DO NOTHING;
                    """,
                    (
                        ep.endpoint_id,
                        engagement_id,
                        ep.url,
                        ep.method,
                        ep.status_code,
                        ep.content_type,
                        ep.byte_size,
                        ep.response_time_ms,
                        json.dumps(ep.headers),
                        ep.depth,
                        ep.parent_url,
                        json.dumps(ep.discovered_links),
                        ep.discovered_at.isoformat(),
                    ),
                )

    def get_endpoints(self, engagement_id: str) -> list[EndpointRecord]:
        """Retrieve endpoints for an engagement."""
        cur = self.db.conn.cursor()
        cur.execute(
            "SELECT * FROM endpoints WHERE engagement_id = ? ORDER BY depth ASC, url ASC;",
            (engagement_id,),
        )
        rows = cur.fetchall()
        return [
            EndpointRecord(
                endpoint_id=r["endpoint_id"],
                url=r["url"],
                method=r["method"],
                status_code=r["status_code"],
                content_type=r["content_type"],
                byte_size=r["byte_size"],
                response_time_ms=r["response_time_ms"],
                headers=json.loads(r["headers_json"]),
                depth=r["depth"],
                parent_url=r["parent_url"],
                discovered_links=json.loads(r["discovered_links_json"]),
                discovered_at=datetime.fromisoformat(r["discovered_at"]),
            )
            for r in rows
        ]

    # --- Findings & Evidence ---

    def save_findings(self, findings: list[Finding]) -> None:
        """Persist consolidated findings and their evidence records."""
        with self.db.transaction() as cur:
            for f in findings:
                cur.execute(
                    """
                    INSERT INTO findings (
                        finding_id, engagement_id, rule_id, title, description,
                        category, severity, confidence, affected_urls_json,
                        detection_method, reproduction_steps, impact, remediation,
                        cwe_id, heuristic_score, status, first_observed, last_observed,
                        manual_review_notes, status_notes, owasp_category, wstg_id,
                        root_cause_id, root_cause_title, is_primary, correlated_finding_ids_json,
                        environmental_context
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(finding_id) DO UPDATE SET
                        title = excluded.title,
                        description = excluded.description,
                        impact = excluded.impact,
                        remediation = excluded.remediation,
                        reproduction_steps = excluded.reproduction_steps,
                        detection_method = excluded.detection_method,
                        affected_urls_json = excluded.affected_urls_json,
                        severity = excluded.severity,
                        confidence = excluded.confidence,
                        heuristic_score = excluded.heuristic_score,
                        last_observed = excluded.last_observed,
                        status = excluded.status,
                        status_notes = excluded.status_notes,
                        owasp_category = excluded.owasp_category,
                        wstg_id = excluded.wstg_id,
                        root_cause_id = excluded.root_cause_id,
                        root_cause_title = excluded.root_cause_title,
                        is_primary = excluded.is_primary,
                        correlated_finding_ids_json = excluded.correlated_finding_ids_json,
                        environmental_context = excluded.environmental_context;
                    """,
                    (
                        f.finding_id,
                        f.engagement_id,
                        f.rule_id,
                        f.title,
                        f.description,
                        f.category,
                        f.severity.value,
                        f.confidence.value,
                        json.dumps(f.affected_urls),
                        f.detection_method,
                        f.reproduction_steps,
                        f.impact,
                        f.remediation,
                        f.cwe_id,
                        f.heuristic_score,
                        f.status.value,
                        f.first_observed.isoformat(),
                        f.last_observed.isoformat(),
                        f.manual_review_notes,
                        f.status_notes,
                        f.owasp_category,
                        f.wstg_id,
                        f.root_cause_id,
                        f.root_cause_title,
                        1 if f.is_primary else 0,
                        json.dumps(f.correlated_finding_ids),
                        f.environmental_context,
                    ),
                )
                for ev in f.evidence_items:
                    cur.execute(
                        """
                        INSERT INTO evidence_items (
                            evidence_id, finding_id, url, snippet, recorded_at,
                            response_status, method, headers_snippet
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(evidence_id) DO UPDATE SET
                            response_status = excluded.response_status,
                            method = excluded.method,
                            headers_snippet = excluded.headers_snippet;
                        """,
                        (
                            ev.evidence_id,
                            f.finding_id,
                            ev.url,
                            ev.snippet,
                            ev.recorded_at.isoformat(),
                            ev.response_status,
                            ev.method,
                            ev.headers_snippet,
                        ),
                    )

    def get_findings(
        self,
        engagement_id: str,
        severity: Severity | None = None,
        status: FindingStatus | None = None,
    ) -> list[Finding]:
        """Retrieve findings for an engagement with optional severity and status filters."""
        query = "SELECT * FROM findings WHERE engagement_id = ?"
        params: list[object] = [engagement_id]
        if severity:
            query += " AND severity = ?"
            params.append(severity.value)
        if status:
            query += " AND status = ?"
            params.append(status.value)
        query += " ORDER BY heuristic_score DESC, severity ASC;"

        cur = self.db.conn.cursor()
        cur.execute(query, tuple(params))
        f_rows = cur.fetchall()

        findings: list[Finding] = []
        for r in f_rows:
            f_id = r["finding_id"]
            cur.execute("SELECT * FROM evidence_items WHERE finding_id = ?;", (f_id,))
            ev_rows = cur.fetchall()
            evidence_items = []
            for er in ev_rows:
                ev_keys = set(er.keys())
                evidence_items.append(
                    EvidenceItem(
                        evidence_id=er["evidence_id"],
                        url=er["url"],
                        snippet=er["snippet"],
                        recorded_at=datetime.fromisoformat(er["recorded_at"]),
                        response_status=er["response_status"]
                        if "response_status" in ev_keys
                        else None,
                        method=er["method"] if "method" in ev_keys and er["method"] else "GET",
                        headers_snippet=er["headers_snippet"]
                        if "headers_snippet" in ev_keys
                        else None,
                    )
                )

            row_keys = set(r.keys())
            rc_id = r["root_cause_id"] if "root_cause_id" in row_keys else None
            rc_title = r["root_cause_title"] if "root_cause_title" in row_keys else None
            is_pri = (
                bool(r["is_primary"])
                if "is_primary" in row_keys and r["is_primary"] is not None
                else True
            )
            corr_ids_raw = (
                r["correlated_finding_ids_json"]
                if "correlated_finding_ids_json" in row_keys
                else None
            )
            corr_ids = json.loads(corr_ids_raw) if corr_ids_raw else []
            env_ctx = r["environmental_context"] if "environmental_context" in row_keys else None

            findings.append(
                Finding(
                    finding_id=r["finding_id"],
                    engagement_id=r["engagement_id"],
                    rule_id=r["rule_id"],
                    title=r["title"],
                    description=r["description"],
                    category=r["category"],
                    severity=Severity(r["severity"]),
                    confidence=Confidence(r["confidence"]),
                    affected_urls=json.loads(r["affected_urls_json"]),
                    evidence_items=evidence_items,
                    detection_method=r["detection_method"],
                    reproduction_steps=r["reproduction_steps"],
                    impact=r["impact"],
                    remediation=r["remediation"],
                    cwe_id=r["cwe_id"],
                    heuristic_score=r["heuristic_score"],
                    status=FindingStatus(r["status"]),
                    first_observed=datetime.fromisoformat(r["first_observed"]),
                    last_observed=datetime.fromisoformat(r["last_observed"]),
                    manual_review_notes=r["manual_review_notes"],
                    status_notes=r["status_notes"],
                    owasp_category=r["owasp_category"],
                    wstg_id=r["wstg_id"],
                    root_cause_id=rc_id,
                    root_cause_title=rc_title,
                    is_primary=is_pri,
                    correlated_finding_ids=corr_ids,
                    environmental_context=env_ctx,
                )
            )

        return findings

    def get_finding(self, finding_id: str) -> Finding | None:
        """Retrieve a single finding by finding_id."""
        cur = self.db.conn.cursor()
        cur.execute("SELECT * FROM findings WHERE finding_id = ?;", (finding_id,))
        row = cur.fetchone()
        if not row:
            return None
        cur.execute(
            "SELECT * FROM evidence_items WHERE finding_id = ? ORDER BY recorded_at ASC;",
            (finding_id,),
        )
        ev_rows = cur.fetchall()
        evidence_items = []
        for er in ev_rows:
            ev_keys = set(er.keys())
            evidence_items.append(
                EvidenceItem(
                    evidence_id=er["evidence_id"],
                    url=er["url"],
                    snippet=er["snippet"],
                    recorded_at=datetime.fromisoformat(er["recorded_at"]),
                    response_status=er["response_status"] if "response_status" in ev_keys else None,
                    method=er["method"] if "method" in ev_keys and er["method"] else "GET",
                    headers_snippet=er["headers_snippet"] if "headers_snippet" in ev_keys else None,
                )
            )
        row_keys = set(row.keys())
        rc_id = row["root_cause_id"] if "root_cause_id" in row_keys else None
        rc_title = row["root_cause_title"] if "root_cause_title" in row_keys else None
        is_pri = (
            bool(row["is_primary"])
            if "is_primary" in row_keys and row["is_primary"] is not None
            else True
        )
        corr_ids_raw = (
            row["correlated_finding_ids_json"]
            if "correlated_finding_ids_json" in row_keys
            else None
        )
        corr_ids = json.loads(corr_ids_raw) if corr_ids_raw else []
        env_ctx = row["environmental_context"] if "environmental_context" in row_keys else None

        return Finding(
            finding_id=row["finding_id"],
            engagement_id=row["engagement_id"],
            rule_id=row["rule_id"],
            title=row["title"],
            description=row["description"],
            category=row["category"],
            severity=Severity(row["severity"]),
            confidence=Confidence(row["confidence"]),
            affected_urls=json.loads(row["affected_urls_json"]),
            evidence_items=evidence_items,
            detection_method=row["detection_method"],
            reproduction_steps=row["reproduction_steps"],
            impact=row["impact"],
            remediation=row["remediation"],
            cwe_id=row["cwe_id"],
            heuristic_score=row["heuristic_score"],
            status=FindingStatus(row["status"]),
            first_observed=datetime.fromisoformat(row["first_observed"]),
            last_observed=datetime.fromisoformat(row["last_observed"]),
            manual_review_notes=row["manual_review_notes"],
            status_notes=row["status_notes"],
            owasp_category=row["owasp_category"],
            wstg_id=row["wstg_id"],
            root_cause_id=rc_id,
            root_cause_title=rc_title,
            is_primary=is_pri,
            correlated_finding_ids=corr_ids,
            environmental_context=env_ctx,
        )

    def get_all_findings(self) -> list[Finding]:
        """Retrieve all findings across all engagements."""
        engagements = self.list_engagements()
        all_findings: list[Finding] = []
        for eng in engagements:
            all_findings.extend(self.get_findings(eng.engagement_id))
        return all_findings

    def update_finding_status(
        self,
        finding_id: str,
        new_status: FindingStatus,
        notes: str | None = None,
    ) -> bool:
        """Update finding status and audit notes."""
        with self.db.transaction() as cur:
            cur.execute(
                """
                UPDATE findings
                SET status = ?, status_notes = ?, last_observed = ?
                WHERE finding_id = ?;
                """,
                (new_status.value, notes, datetime.now(UTC).isoformat(), finding_id),
            )
            if cur.rowcount == 0:
                raise RecordNotFoundError(f"Finding '{finding_id}' not found.")
        return True

    # --- Phase 2 Reconnaissance Persistence ---

    def save_dns_records(self, records: list[DNSRecord]) -> None:
        """Persist DNS records discovered during reconnaissance."""
        if not records:
            return
        with self.db.transaction() as cur:
            for r in records:
                cur.execute(
                    """
                    INSERT INTO dns_records (
                        record_id, engagement_id, target_id, query_type, hostname,
                        record_value, ttl, provenance, queried_at, raw_response_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(record_id) DO UPDATE SET
                        record_value = excluded.record_value,
                        ttl = excluded.ttl,
                        provenance = excluded.provenance,
                        queried_at = excluded.queried_at,
                        raw_response_json = excluded.raw_response_json;
                    """,
                    (
                        r.record_id,
                        r.engagement_id,
                        r.target_id,
                        r.query_type,
                        r.hostname,
                        r.record_value,
                        r.ttl,
                        r.provenance,
                        r.queried_at.isoformat(),
                        json.dumps(r.raw_response),
                    ),
                )

    def get_dns_records(self, engagement_id: str) -> list[DNSRecord]:
        """Retrieve all DNS records recorded for an engagement."""
        cur = self.db.conn.cursor()
        cur.execute(
            """
            SELECT * FROM dns_records
            WHERE engagement_id = ?
            ORDER BY query_type, hostname;
            """,
            (engagement_id,),
        )
        return [
            DNSRecord(
                record_id=row["record_id"],
                engagement_id=row["engagement_id"],
                target_id=row["target_id"],
                query_type=row["query_type"],
                hostname=row["hostname"],
                record_value=row["record_value"],
                ttl=row["ttl"],
                provenance=row["provenance"],
                queried_at=datetime.fromisoformat(row["queried_at"]),
                raw_response=json.loads(row["raw_response_json"]),
            )
            for row in cur.fetchall()
        ]

    def save_dns_observations(self, observations: list[DNSObservation]) -> None:
        """Persist DNS security observations (SPF, DMARC, AXFR)."""
        if not observations:
            return
        with self.db.transaction() as cur:
            for obs in observations:
                cur.execute(
                    """
                    INSERT INTO dns_observations (
                        observation_id, engagement_id, domain, observation_type,
                        status, summary, details_json, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(observation_id) DO UPDATE SET
                        status = excluded.status,
                        summary = excluded.summary,
                        details_json = excluded.details_json,
                        recorded_at = excluded.recorded_at;
                    """,
                    (
                        obs.observation_id,
                        obs.engagement_id,
                        obs.domain,
                        obs.observation_type,
                        obs.status,
                        obs.summary,
                        json.dumps(obs.details),
                        obs.recorded_at.isoformat(),
                    ),
                )

    def get_dns_observations(self, engagement_id: str) -> list[DNSObservation]:
        """Retrieve DNS observations for an engagement."""
        cur = self.db.conn.cursor()
        cur.execute(
            """
            SELECT * FROM dns_observations
            WHERE engagement_id = ?
            ORDER BY recorded_at;
            """,
            (engagement_id,),
        )
        return [
            DNSObservation(
                observation_id=row["observation_id"],
                engagement_id=row["engagement_id"],
                domain=row["domain"],
                observation_type=row["observation_type"],
                status=row["status"],
                summary=row["summary"],
                details=json.loads(row["details_json"]),
                recorded_at=datetime.fromisoformat(row["recorded_at"]),
            )
            for row in cur.fetchall()
        ]

    def save_tls_certificate(self, cert: TLSCertificateInfo) -> None:
        """Persist inspected TLS certificate details."""
        with self.db.transaction() as cur:
            cur.execute(
                """
                INSERT INTO tls_certificates (
                    cert_id, engagement_id, hostname, port, subject_dn, issuer_dn,
                    sans_json, not_before, not_after, is_expired, days_until_expiration,
                    sha256_fingerprint, serial_number, signature_algorithm, version,
                    chain_verified, protocols_json, observations_json, captured_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cert_id) DO UPDATE SET
                    hostname = excluded.hostname,
                    port = excluded.port,
                    subject_dn = excluded.subject_dn,
                    issuer_dn = excluded.issuer_dn,
                    sans_json = excluded.sans_json,
                    not_before = excluded.not_before,
                    not_after = excluded.not_after,
                    is_expired = excluded.is_expired,
                    days_until_expiration = excluded.days_until_expiration,
                    sha256_fingerprint = excluded.sha256_fingerprint,
                    serial_number = excluded.serial_number,
                    signature_algorithm = excluded.signature_algorithm,
                    version = excluded.version,
                    chain_verified = excluded.chain_verified,
                    protocols_json = excluded.protocols_json,
                    observations_json = excluded.observations_json,
                    captured_at = excluded.captured_at;
                """,
                (
                    cert.cert_id,
                    cert.engagement_id,
                    cert.hostname,
                    cert.port,
                    cert.subject_dn,
                    cert.issuer_dn,
                    json.dumps(cert.sans),
                    cert.not_before.isoformat(),
                    cert.not_after.isoformat(),
                    1 if cert.is_expired else 0,
                    cert.days_until_expiration,
                    cert.sha256_fingerprint,
                    cert.serial_number,
                    cert.signature_algorithm,
                    cert.version,
                    1 if cert.chain_verified else 0,
                    json.dumps(cert.protocols),
                    json.dumps(cert.observations),
                    cert.captured_at.isoformat(),
                ),
            )

    def get_tls_certificates(self, engagement_id: str) -> list[TLSCertificateInfo]:
        """Retrieve TLS certificates inspected for an engagement."""
        cur = self.db.conn.cursor()
        cur.execute(
            """
            SELECT * FROM tls_certificates
            WHERE engagement_id = ?
            ORDER BY captured_at DESC;
            """,
            (engagement_id,),
        )
        return [
            TLSCertificateInfo(
                cert_id=row["cert_id"],
                engagement_id=row["engagement_id"],
                hostname=row["hostname"],
                port=row["port"],
                subject_dn=row["subject_dn"],
                issuer_dn=row["issuer_dn"],
                sans=json.loads(row["sans_json"]),
                not_before=datetime.fromisoformat(row["not_before"]),
                not_after=datetime.fromisoformat(row["not_after"]),
                is_expired=bool(row["is_expired"]),
                days_until_expiration=row["days_until_expiration"],
                sha256_fingerprint=row["sha256_fingerprint"],
                serial_number=row["serial_number"],
                signature_algorithm=row["signature_algorithm"],
                version=row["version"],
                chain_verified=bool(row["chain_verified"]),
                protocols=json.loads(row["protocols_json"]),
                observations=json.loads(row["observations_json"]),
                captured_at=datetime.fromisoformat(row["captured_at"]),
            )
            for row in cur.fetchall()
        ]

    def save_discovered_assets(self, assets: list[DiscoveredAsset]) -> None:
        """Persist discovered subdomains/assets."""
        if not assets:
            return
        with self.db.transaction() as cur:
            for a in assets:
                cur.execute(
                    """
                    INSERT INTO discovered_assets (
                        asset_id, engagement_id, hostname, source, verification_status,
                        resolved_ips_json, is_in_scope, scope_reason, discovered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(asset_id) DO UPDATE SET
                        verification_status = excluded.verification_status,
                        resolved_ips_json = excluded.resolved_ips_json,
                        is_in_scope = excluded.is_in_scope,
                        scope_reason = excluded.scope_reason,
                        discovered_at = excluded.discovered_at;
                    """,
                    (
                        a.asset_id,
                        a.engagement_id,
                        a.hostname,
                        a.source,
                        a.verification_status,
                        json.dumps(a.resolved_ips),
                        1 if a.is_in_scope else 0,
                        a.scope_reason,
                        a.discovered_at.isoformat(),
                    ),
                )

    def get_discovered_assets(self, engagement_id: str) -> list[DiscoveredAsset]:
        """Retrieve discovered assets for an engagement."""
        cur = self.db.conn.cursor()
        cur.execute(
            """
            SELECT * FROM discovered_assets
            WHERE engagement_id = ?
            ORDER BY hostname;
            """,
            (engagement_id,),
        )
        return [
            DiscoveredAsset(
                asset_id=row["asset_id"],
                engagement_id=row["engagement_id"],
                hostname=row["hostname"],
                source=row["source"],
                verification_status=row["verification_status"],
                resolved_ips=json.loads(row["resolved_ips_json"]),
                is_in_scope=bool(row["is_in_scope"]),
                scope_reason=row["scope_reason"],
                discovered_at=datetime.fromisoformat(row["discovered_at"]),
            )
            for row in cur.fetchall()
        ]

    def save_port_services(self, services: list[PortServiceInfo]) -> None:
        """Persist port connectivity and service discovery observations."""
        if not services:
            return
        with self.db.transaction() as cur:
            for s in services:
                cur.execute(
                    """
                    INSERT INTO port_services (
                        service_id, engagement_id, hostname, ip_address, port,
                        protocol, state, service_name, banner, probe_evidence, discovered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(service_id) DO UPDATE SET
                        state = excluded.state,
                        service_name = excluded.service_name,
                        banner = excluded.banner,
                        probe_evidence = excluded.probe_evidence,
                        discovered_at = excluded.discovered_at;
                    """,
                    (
                        s.service_id,
                        s.engagement_id,
                        s.hostname,
                        s.ip_address,
                        s.port,
                        s.protocol,
                        s.state,
                        s.service_name,
                        s.banner,
                        s.probe_evidence,
                        s.discovered_at.isoformat(),
                    ),
                )

    def get_port_services(self, engagement_id: str) -> list[PortServiceInfo]:
        """Retrieve port and service observations for an engagement."""
        cur = self.db.conn.cursor()
        cur.execute(
            """
            SELECT * FROM port_services
            WHERE engagement_id = ?
            ORDER BY port;
            """,
            (engagement_id,),
        )
        return [
            PortServiceInfo(
                service_id=row["service_id"],
                engagement_id=row["engagement_id"],
                hostname=row["hostname"],
                ip_address=row["ip_address"],
                port=row["port"],
                protocol=row["protocol"],
                state=row["state"],
                service_name=row["service_name"],
                banner=row["banner"],
                probe_evidence=row["probe_evidence"],
                discovered_at=datetime.fromisoformat(row["discovered_at"]),
            )
            for row in cur.fetchall()
        ]

    def save_technology_fingerprints(self, fingerprints: list[TechnologyFingerprint]) -> None:
        """Persist technology identification findings."""
        if not fingerprints:
            return
        with self.db.transaction() as cur:
            for f in fingerprints:
                cur.execute(
                    """
                    INSERT INTO technology_fingerprints (
                        fingerprint_id, engagement_id, url, tech_name, category,
                        version, confidence, evidence_source, evidence_snippet, discovered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(fingerprint_id) DO UPDATE SET
                        category = excluded.category,
                        version = excluded.version,
                        confidence = excluded.confidence,
                        evidence_source = excluded.evidence_source,
                        evidence_snippet = excluded.evidence_snippet,
                        discovered_at = excluded.discovered_at;
                    """,
                    (
                        f.fingerprint_id,
                        f.engagement_id,
                        f.url,
                        f.tech_name,
                        f.category,
                        f.version,
                        f.confidence.value,
                        f.evidence_source,
                        f.evidence_snippet,
                        f.discovered_at.isoformat(),
                    ),
                )

    def get_technology_fingerprints(self, engagement_id: str) -> list[TechnologyFingerprint]:
        """Retrieve technology fingerprints for an engagement."""
        cur = self.db.conn.cursor()
        cur.execute(
            """
            SELECT * FROM technology_fingerprints
            WHERE engagement_id = ?
            ORDER BY category, tech_name;
            """,
            (engagement_id,),
        )
        return [
            TechnologyFingerprint(
                fingerprint_id=row["fingerprint_id"],
                engagement_id=row["engagement_id"],
                url=row["url"],
                tech_name=row["tech_name"],
                category=row["category"],
                version=row["version"],
                confidence=Confidence(row["confidence"]),
                evidence_source=row["evidence_source"],
                evidence_snippet=row["evidence_snippet"],
                discovered_at=datetime.fromisoformat(row["discovered_at"]),
            )
            for row in cur.fetchall()
        ]

    def get_recon_summary(self, engagement_id: str) -> ReconSummary:
        """Aggregate all reconnaissance observations for an engagement."""
        return ReconSummary(
            engagement_id=engagement_id,
            dns_records=self.get_dns_records(engagement_id),
            dns_observations=self.get_dns_observations(engagement_id),
            tls_certificates=self.get_tls_certificates(engagement_id),
            discovered_assets=self.get_discovered_assets(engagement_id),
            port_services=self.get_port_services(engagement_id),
            technologies=self.get_technology_fingerprints(engagement_id),
        )
