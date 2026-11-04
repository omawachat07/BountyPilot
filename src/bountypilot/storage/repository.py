"""Repository layer providing parameterized CRUD operations for all entities."""

import json
from datetime import UTC, datetime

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
from bountypilot.core.models import AuditEvent, AuthorizationRecord, TargetDefinition
from bountypilot.crawler.models import EndpointRecord
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.storage.database import Database


class Repository:
    """Provides strongly typed, parameterized persistence using SQLite."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.db.init_schema()

    # --- Engagements & Targets ---

    def save_engagement(self, engagement: Engagement) -> None:
        """Insert or replace engagement and its target definition."""
        with self.db.transaction() as cur:
            cur.execute(
                """
                INSERT INTO engagements (engagement_id, name, description, created_at, status)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id) DO UPDATE SET
                    name = excluded.name,
                    description = excluded.description,
                    status = excluded.status;
                """,
                (
                    engagement.engagement_id,
                    engagement.name,
                    engagement.description,
                    engagement.created_at.isoformat(),
                    engagement.status.value,
                ),
            )
            t = engagement.target_definition
            cur.execute(
                """
                INSERT INTO targets (
                    engagement_id, raw_target, normalized_url, scheme, hostname,
                    port, path, allow_subdomains, allow_private_network, allowed_ports_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id) DO UPDATE SET
                    raw_target = excluded.raw_target,
                    normalized_url = excluded.normalized_url,
                    scheme = excluded.scheme,
                    hostname = excluded.hostname,
                    port = excluded.port,
                    path = excluded.path,
                    allow_subdomains = excluded.allow_subdomains,
                    allow_private_network = excluded.allow_private_network,
                    allowed_ports_json = excluded.allowed_ports_json;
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
                ),
            )
            if engagement.authorization:
                auth = engagement.authorization
                cur.execute(
                    """
                    INSERT INTO authorization_records (
                        record_id, engagement_id, analyst_name, target_summary, acknowledged_at, assertion_text
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id) DO UPDATE SET
                        analyst_name = excluded.analyst_name,
                        target_summary = excluded.target_summary,
                        acknowledged_at = excluded.acknowledged_at,
                        assertion_text = excluded.assertion_text;
                    """,
                    (
                        auth.record_id,
                        engagement.engagement_id,
                        auth.analyst_name,
                        auth.target_summary,
                        auth.acknowledged_at.isoformat(),
                        auth.assertion_text,
                    ),
                )

    def get_engagement(self, engagement_id: str) -> Engagement:
        """Retrieve engagement by ID."""
        cur = self.db.conn.cursor()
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
        )

        cur.execute(
            "SELECT * FROM authorization_records WHERE engagement_id = ?;", (engagement_id,)
        )
        auth_row = cur.fetchone()
        auth: AuthorizationRecord | None = None
        if auth_row:
            auth = AuthorizationRecord(
                record_id=auth_row["record_id"],
                analyst_name=auth_row["analyst_name"],
                target_summary=auth_row["target_summary"],
                acknowledged_at=datetime.fromisoformat(auth_row["acknowledged_at"]),
                assertion_text=auth_row["assertion_text"],
            )

        return Engagement(
            engagement_id=row["engagement_id"],
            name=row["name"],
            description=row["description"],
            created_at=datetime.fromisoformat(row["created_at"]),
            status=AssessmentStatus(row["status"]),
            target_definition=target_def,
            authorization=auth,
        )

    def list_engagements(self) -> list[Engagement]:
        """List all engagements."""
        cur = self.db.conn.cursor()
        cur.execute("SELECT engagement_id FROM engagements ORDER BY created_at DESC;")
        rows = cur.fetchall()
        return [self.get_engagement(r["engagement_id"]) for r in rows]

    def delete_engagement(self, engagement_id: str) -> bool:
        """Delete engagement and cascades to all related records."""
        with self.db.transaction() as cur:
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
                        manual_review_notes, status_notes
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(finding_id) DO UPDATE SET
                        affected_urls_json = excluded.affected_urls_json,
                        severity = excluded.severity,
                        confidence = excluded.confidence,
                        heuristic_score = excluded.heuristic_score,
                        last_observed = excluded.last_observed,
                        status = excluded.status,
                        status_notes = excluded.status_notes;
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
                    ),
                )
                for ev in f.evidence_items:
                    cur.execute(
                        """
                        INSERT INTO evidence_items (
                            evidence_id, finding_id, url, snippet, recorded_at
                        ) VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(evidence_id) DO NOTHING;
                        """,
                        (
                            ev.evidence_id,
                            f.finding_id,
                            ev.url,
                            ev.snippet,
                            ev.recorded_at.isoformat(),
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
            evidence_items = [
                EvidenceItem(
                    evidence_id=er["evidence_id"],
                    url=er["url"],
                    snippet=er["snippet"],
                    recorded_at=datetime.fromisoformat(er["recorded_at"]),
                )
                for er in ev_rows
            ]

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
                )
            )

        return findings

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
