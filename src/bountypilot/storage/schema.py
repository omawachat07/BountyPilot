"""SQLite database schema definitions and version management."""

SCHEMA_VERSION = 1

CREATE_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS engagements (
    engagement_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
    engagement_id TEXT PRIMARY KEY,
    raw_target TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    scheme TEXT NOT NULL,
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL,
    path TEXT NOT NULL DEFAULT '/',
    allow_subdomains INTEGER NOT NULL DEFAULT 0,
    allow_private_network INTEGER NOT NULL DEFAULT 0,
    allowed_ports_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS authorization_records (
    record_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL UNIQUE,
    analyst_name TEXT NOT NULL,
    target_summary TEXT NOT NULL,
    acknowledged_at TEXT NOT NULL,
    assertion_text TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    description TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS assessment_runs (
    assessment_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    total_endpoints INTEGER NOT NULL DEFAULT 0,
    total_checks_executed INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS endpoints (
    endpoint_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    url TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    status_code INTEGER NOT NULL,
    content_type TEXT NOT NULL DEFAULT '',
    byte_size INTEGER NOT NULL DEFAULT 0,
    response_time_ms REAL NOT NULL DEFAULT 0.0,
    headers_json TEXT NOT NULL DEFAULT '{}',
    depth INTEGER NOT NULL DEFAULT 0,
    parent_url TEXT,
    discovered_links_json TEXT NOT NULL DEFAULT '[]',
    discovered_at TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS check_executions (
    check_id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    analyzer_id TEXT NOT NULL,
    analyzer_name TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    status TEXT NOT NULL,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    FOREIGN KEY(assessment_id) REFERENCES assessment_runs(assessment_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    affected_urls_json TEXT NOT NULL DEFAULT '[]',
    detection_method TEXT NOT NULL,
    reproduction_steps TEXT NOT NULL,
    impact TEXT NOT NULL,
    remediation TEXT NOT NULL,
    cwe_id TEXT,
    heuristic_score REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL,
    first_observed TEXT NOT NULL,
    last_observed TEXT NOT NULL,
    manual_review_notes TEXT,
    status_notes TEXT,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evidence_items (
    evidence_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    url TEXT NOT NULL,
    snippet TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    FOREIGN KEY(finding_id) REFERENCES findings(finding_id) ON DELETE CASCADE
);
"""
