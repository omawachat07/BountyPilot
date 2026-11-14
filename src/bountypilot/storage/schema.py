"""SQLite database schema definitions and version management."""

SCHEMA_VERSION = 6

CREATE_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS programs (
    program_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    platform TEXT NOT NULL DEFAULT 'HackerOne',
    policy_url TEXT,
    contact_email TEXT,
    created_at TEXT NOT NULL,
    owner_id TEXT NOT NULL DEFAULT 'default_analyst'
);

CREATE TABLE IF NOT EXISTS engagements (
    engagement_id TEXT PRIMARY KEY,
    program_id TEXT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    status TEXT NOT NULL,
    owner_id TEXT NOT NULL DEFAULT 'default_analyst',
    archived INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(program_id) REFERENCES programs(program_id) ON DELETE SET NULL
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
    additional_hostnames_json TEXT NOT NULL DEFAULT '[]',
    wildcard_patterns_json TEXT NOT NULL DEFAULT '[]',
    excluded_patterns_json TEXT NOT NULL DEFAULT '[]',
    ip_ranges_json TEXT NOT NULL DEFAULT '[]',
    environment TEXT NOT NULL DEFAULT 'production',
    archived INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS authorization_records (
    record_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL UNIQUE,
    analyst_name TEXT NOT NULL,
    target_summary TEXT NOT NULL,
    acknowledged_at TEXT NOT NULL,
    assertion_text TEXT NOT NULL,
    authorization_basis TEXT NOT NULL DEFAULT 'Owner Consent',
    permitted_methods_json TEXT NOT NULL DEFAULT '["passive_recon", "active_web", "api_probing"]',
    starts_at TEXT,
    expires_at TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    revocation_reason TEXT,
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
    owasp_category TEXT,
    wstg_id TEXT,
    root_cause_id TEXT,
    root_cause_title TEXT,
    is_primary INTEGER NOT NULL DEFAULT 1,
    correlated_finding_ids_json TEXT NOT NULL DEFAULT '[]',
    environmental_context TEXT,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evidence_items (
    evidence_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    url TEXT NOT NULL,
    snippet TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    response_status INTEGER,
    method TEXT NOT NULL DEFAULT 'GET',
    headers_snippet TEXT,
    FOREIGN KEY(finding_id) REFERENCES findings(finding_id) ON DELETE CASCADE
);

-- Phase 2 Reconnaissance Tables
CREATE TABLE IF NOT EXISTS dns_records (
    record_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    target_id TEXT,
    query_type TEXT NOT NULL,
    hostname TEXT NOT NULL,
    record_value TEXT NOT NULL,
    ttl INTEGER NOT NULL,
    provenance TEXT NOT NULL,
    queried_at TEXT NOT NULL,
    raw_response_json TEXT,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dns_observations (
    observation_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    observation_type TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    recorded_at TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tls_certificates (
    cert_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL,
    subject_dn TEXT NOT NULL,
    issuer_dn TEXT NOT NULL,
    sans_json TEXT NOT NULL DEFAULT '[]',
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    is_expired INTEGER NOT NULL DEFAULT 0,
    days_until_expiration INTEGER NOT NULL,
    sha256_fingerprint TEXT NOT NULL,
    serial_number TEXT NOT NULL,
    signature_algorithm TEXT NOT NULL,
    version INTEGER NOT NULL,
    chain_verified INTEGER NOT NULL DEFAULT 0,
    protocols_json TEXT NOT NULL DEFAULT '[]',
    observations_json TEXT NOT NULL DEFAULT '[]',
    captured_at TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS discovered_assets (
    asset_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    source TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    resolved_ips_json TEXT NOT NULL DEFAULT '[]',
    is_in_scope INTEGER NOT NULL DEFAULT 0,
    scope_reason TEXT NOT NULL,
    discovered_at TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS port_services (
    service_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    state TEXT NOT NULL,
    service_name TEXT NOT NULL,
    banner TEXT,
    probe_evidence TEXT,
    discovered_at TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS technology_fingerprints (
    fingerprint_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    url TEXT NOT NULL,
    tech_name TEXT NOT NULL,
    category TEXT NOT NULL,
    version TEXT,
    confidence TEXT NOT NULL,
    evidence_source TEXT NOT NULL,
    evidence_snippet TEXT NOT NULL,
    discovered_at TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);
"""
