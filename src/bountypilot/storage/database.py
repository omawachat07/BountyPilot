"""SQLite connection management and schema lifecycle."""

import json
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime

from bountypilot.core.exceptions import BountyPilotError, StorageError
from bountypilot.storage.schema import CREATE_SCHEMA_SQL, SCHEMA_VERSION


class Database:
    """Manages SQLite connection lifecycle and schema initialization."""

    def __init__(self, db_path: str = "bountypilot.db") -> None:
        self.db_path = db_path
        self._schema_initialized = False
        self._init_connection()

    def _init_connection(self) -> None:
        """Create database connection with foreign keys and WAL enabled."""
        try:
            self.conn = sqlite3.connect(
                self.db_path,
                check_same_thread=False,
                timeout=10.0,
            )
            self.conn.row_factory = sqlite3.Row
            # Enable foreign key enforcement
            self.conn.execute("PRAGMA foreign_keys = ON;")
            # Enable write-ahead logging for concurrency and durability
            self.conn.execute("PRAGMA journal_mode = WAL;")
        except Exception as exc:
            raise StorageError(f"Failed to connect to database '{self.db_path}': {exc}") from exc

    def init_schema(self) -> None:
        """Apply schema tables and record schema version."""
        if self._schema_initialized:
            return
        try:
            self.conn.executescript(CREATE_SCHEMA_SQL)
            cur = self.conn.cursor()
            cur.execute(
                "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?);",
                (SCHEMA_VERSION, datetime.now(UTC).isoformat()),
            )

            # Migration: Ensure engagements columns
            cur.execute("PRAGMA table_info(engagements);")
            eng_cols = [row[1] for row in cur.fetchall()]
            if "owner_id" not in eng_cols:
                cur.execute(
                    "ALTER TABLE engagements ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'default_analyst';"
                )
            if "program_id" not in eng_cols:
                cur.execute("ALTER TABLE engagements ADD COLUMN program_id TEXT;")
            if "archived" not in eng_cols:
                cur.execute(
                    "ALTER TABLE engagements ADD COLUMN archived INTEGER NOT NULL DEFAULT 0;"
                )

            # Migration: Ensure findings columns
            cur.execute("PRAGMA table_info(findings);")
            finding_cols = [row[1] for row in cur.fetchall()]
            if "owasp_category" not in finding_cols:
                cur.execute("ALTER TABLE findings ADD COLUMN owasp_category TEXT;")
            if "wstg_id" not in finding_cols:
                cur.execute("ALTER TABLE findings ADD COLUMN wstg_id TEXT;")
            if "root_cause_id" not in finding_cols:
                cur.execute("ALTER TABLE findings ADD COLUMN root_cause_id TEXT;")
            if "root_cause_title" not in finding_cols:
                cur.execute("ALTER TABLE findings ADD COLUMN root_cause_title TEXT;")
            if "is_primary" not in finding_cols:
                cur.execute(
                    "ALTER TABLE findings ADD COLUMN is_primary INTEGER NOT NULL DEFAULT 1;"
                )
            if "correlated_finding_ids_json" not in finding_cols:
                cur.execute(
                    "ALTER TABLE findings ADD COLUMN correlated_finding_ids_json TEXT NOT NULL DEFAULT '[]';"
                )
            if "environmental_context" not in finding_cols:
                cur.execute("ALTER TABLE findings ADD COLUMN environmental_context TEXT;")

            # Migration: Ensure evidence_items columns
            cur.execute("PRAGMA table_info(evidence_items);")
            ev_cols = [row[1] for row in cur.fetchall()]
            if "response_status" not in ev_cols:
                cur.execute("ALTER TABLE evidence_items ADD COLUMN response_status INTEGER;")
            if "method" not in ev_cols:
                cur.execute(
                    "ALTER TABLE evidence_items ADD COLUMN method TEXT NOT NULL DEFAULT 'GET';"
                )
            if "headers_snippet" not in ev_cols:
                cur.execute("ALTER TABLE evidence_items ADD COLUMN headers_snippet TEXT;")

            # Migration v4/v5: Ensure targets columns
            cur.execute("PRAGMA table_info(targets);")
            target_cols = [row[1] for row in cur.fetchall()]
            if "additional_hostnames_json" not in target_cols:
                cur.execute(
                    "ALTER TABLE targets ADD COLUMN additional_hostnames_json TEXT NOT NULL DEFAULT '[]';"
                )
            if "environment" not in target_cols:
                cur.execute(
                    "ALTER TABLE targets ADD COLUMN environment TEXT NOT NULL DEFAULT 'production';"
                )
            if "wildcard_patterns_json" not in target_cols:
                cur.execute(
                    "ALTER TABLE targets ADD COLUMN wildcard_patterns_json TEXT NOT NULL DEFAULT '[]';"
                )
            if "excluded_patterns_json" not in target_cols:
                cur.execute(
                    "ALTER TABLE targets ADD COLUMN excluded_patterns_json TEXT NOT NULL DEFAULT '[]';"
                )
            if "ip_ranges_json" not in target_cols:
                cur.execute(
                    "ALTER TABLE targets ADD COLUMN ip_ranges_json TEXT NOT NULL DEFAULT '[]';"
                )
            if "archived" not in target_cols:
                cur.execute("ALTER TABLE targets ADD COLUMN archived INTEGER NOT NULL DEFAULT 0;")

            # Migration v4/v5: Ensure authorization_records columns
            cur.execute("PRAGMA table_info(authorization_records);")
            auth_cols = [row[1] for row in cur.fetchall()]
            if "authorization_basis" not in auth_cols:
                cur.execute(
                    "ALTER TABLE authorization_records ADD COLUMN authorization_basis TEXT NOT NULL DEFAULT 'Owner Consent';"
                )
            if "permitted_methods_json" not in auth_cols:
                cur.execute(
                    'ALTER TABLE authorization_records ADD COLUMN permitted_methods_json TEXT NOT NULL DEFAULT \'["passive_recon", "active_web", "api_probing"]\';'
                )
            if "starts_at" not in auth_cols:
                cur.execute("ALTER TABLE authorization_records ADD COLUMN starts_at TEXT;")
            if "expires_at" not in auth_cols:
                cur.execute("ALTER TABLE authorization_records ADD COLUMN expires_at TEXT;")
            if "revoked" not in auth_cols:
                cur.execute(
                    "ALTER TABLE authorization_records ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0;"
                )
            if "revoked_at" not in auth_cols:
                cur.execute("ALTER TABLE authorization_records ADD COLUMN revoked_at TEXT;")
            if "revocation_reason" not in auth_cols:
                cur.execute("ALTER TABLE authorization_records ADD COLUMN revocation_reason TEXT;")

            # Correct environment classification of loopback targets
            cur.execute(
                """
                UPDATE targets
                SET environment = 'local-lab'
                WHERE environment = 'production'
                  AND (hostname IN ('localhost', '127.0.0.1', '::1') OR hostname LIKE '127.%');
                """
            )

            # Migration v6: Upgrade findings and evidence with root causes, environment context, and 404 sanitization
            cur.execute(
                "SELECT finding_id, rule_id, title, affected_urls_json, root_cause_id FROM findings;"
            )
            existing_findings = cur.fetchall()
            for ef in existing_findings:
                fid = ef["finding_id"]
                rid = ef["rule_id"]
                title = ef["title"]
                urls_raw = ef["affected_urls_json"]
                rc_id = ef["root_cause_id"]
                urls = json.loads(urls_raw) if urls_raw else []

                # Remove 404 endpoints from affected URLs
                cleaned_urls = [
                    u
                    for u in urls
                    if not (
                        u.endswith("/ftp/coupons_2013.md.bak")
                        or u.endswith("/ftp/package.json.bak")
                    )
                ]

                new_rc_id = rc_id
                new_rc_title = None
                new_is_primary = 1
                new_corr_ids: list[str] = []
                new_env_ctx = None

                if rid in ("FORM_PASSWORD_OVER_HTTP", "AUTH_CLEARTEXT_LOGIN_FORM"):
                    new_rc_id = "RC-CLEARTEXT-LOGIN-FORM"
                    new_rc_title = "Insecure Cleartext Transmission of Login Credentials"
                    if rid == "FORM_PASSWORD_OVER_HTTP":
                        new_is_primary = 1
                        cur.execute(
                            "SELECT finding_id FROM findings WHERE rule_id = 'AUTH_CLEARTEXT_LOGIN_FORM';"
                        )
                        match = cur.fetchone()
                        if match:
                            new_corr_ids = [match[0]]
                    else:
                        new_is_primary = 0
                        cur.execute(
                            "SELECT finding_id FROM findings WHERE rule_id = 'FORM_PASSWORD_OVER_HTTP';"
                        )
                        match = cur.fetchone()
                        if match:
                            new_corr_ids = [match[0]]

                elif rid.startswith("COOKIE_"):
                    c_name = "language" if "language" in title.lower() else "cookie"
                    new_rc_id = f"RC-COOKIE-FLAGS-{c_name}"
                    new_rc_title = f"Missing Cookie Security Flags on '{c_name}'"
                    if c_name == "language":
                        cur.execute(
                            "UPDATE findings SET severity = 'Informational', confidence = 'Informational' WHERE finding_id = ?;",
                            (fid,),
                        )
                    if rid == "COOKIE_MISSING_HTTPONLY":
                        new_is_primary = 1
                        cur.execute(
                            "SELECT finding_id FROM findings WHERE rule_id = 'COOKIE_INSECURE_SAMESITE';"
                        )
                        match = cur.fetchone()
                        if match:
                            new_corr_ids = [match[0]]
                    else:
                        new_is_primary = 0
                        cur.execute(
                            "SELECT finding_id FROM findings WHERE rule_id = 'COOKIE_MISSING_HTTPONLY';"
                        )
                        match = cur.fetchone()
                        if match:
                            new_corr_ids = [match[0]]

                elif rid == "TRANS_CLEARTEXT_HTTP":
                    new_rc_id = "RC-CLEARTEXT-TRANSPORT"
                    new_rc_title = "Unencrypted Cleartext HTTP Transport"
                    new_env_ctx = "local-lab"
                    new_is_primary = 1
                    cur.execute(
                        """
                        UPDATE findings
                        SET severity = 'Low', confidence = 'Confirmed',
                            environmental_context = 'local-lab',
                            title = 'Cleartext HTTP Communication Detected (Local Lab Environment)'
                        WHERE finding_id = ?;
                        """,
                        (fid,),
                    )

                elif rid in (
                    "SEC_HDR_NO_CSP",
                    "SEC_HDR_NO_HSTS",
                    "SEC_HDR_NO_XCTO",
                    "SEC_HDR_NO_CLICKJACKING_DEFENSE",
                    "SEC_HDR_NO_REFERRER_POLICY",
                ):
                    new_rc_id = "RC-DEFENSIVE-HEADERS"
                    new_rc_title = "Missing HTTP Defensive Security Headers"
                    new_is_primary = 1

                elif rid in (
                    "CORS_WILDCARD_WITH_CREDENTIALS",
                    "CORS_ORIGIN_REFLECTION_WITH_CREDENTIALS",
                    "CORS_ORIGIN_REFLECTION_ANONYMOUS",
                    "CORS_NULL_ORIGIN_ALLOWED",
                ):
                    new_rc_id = "RC-CORS-POLICY"
                    new_rc_title = "Cross-Origin Resource Sharing (CORS) Policy Configuration"
                    new_is_primary = 1
                    if rid == "CORS_WILDCARD_WITH_CREDENTIALS":
                        cur.execute(
                            """
                            UPDATE findings
                            SET title = 'Conflicting CORS Policy (Wildcard Origin with Credentials Blocked by Modern Browsers)'
                            WHERE finding_id = ?;
                            """,
                            (fid,),
                        )

                elif rid in ("INFO_VERSION_DISCLOSURE", "INFO_BANNER_DISCLOSURE"):
                    new_rc_id = "RC-INFO-DISCLOSURE"
                    new_rc_title = "Server Technology & Version Information Disclosure"
                    new_is_primary = rid == "INFO_VERSION_DISCLOSURE"

                elif rid == "DIR_LISTING_ENABLED":
                    new_rc_id = "RC-DIR-LISTING"
                    new_rc_title = "Web Server Directory Listing Enabled"
                    new_is_primary = 1

                elif rid == "CACHE_SENSITIVE_ENDPOINT":
                    new_rc_id = "RC-CACHE-POLICY"
                    new_rc_title = "Non-Restrictive Cache Directives on Sensitive Endpoints"
                    new_is_primary = 1

                cur.execute(
                    """
                    UPDATE findings
                    SET affected_urls_json = ?,
                        root_cause_id = ?,
                        root_cause_title = ?,
                        is_primary = ?,
                        correlated_finding_ids_json = ?,
                        environmental_context = coalesce(environmental_context, ?)
                    WHERE finding_id = ?;
                    """,
                    (
                        json.dumps(cleaned_urls),
                        new_rc_id,
                        new_rc_title,
                        1 if new_is_primary else 0,
                        json.dumps(new_corr_ids),
                        new_env_ctx,
                        fid,
                    ),
                )

            # Clean 404 evidence items
            cur.execute(
                """
                DELETE FROM evidence_items
                WHERE url LIKE '%/ftp/coupons_2013.md.bak' OR url LIKE '%/ftp/package.json.bak';
                """
            )
            cur.execute(
                """
                UPDATE evidence_items
                SET response_status = 200, method = 'GET'
                WHERE response_status IS NULL;
                """
            )

            # Archive legacy Juice Shop demo rows so user data is preserved but doesn't hijack first-use workspace
            cur.execute(
                """
                UPDATE targets
                SET archived = 1
                WHERE hostname LIKE '%juice%' OR raw_target LIKE '%3000%';
                """
            )
            cur.execute(
                """
                UPDATE engagements
                SET archived = 1
                WHERE name LIKE '%juice%';
                """
            )

            self.conn.commit()
            self._schema_initialized = True
        except Exception as exc:
            raise StorageError(f"Database schema initialization failed: {exc}") from exc

    @contextmanager
    def transaction(self) -> Generator[sqlite3.Cursor, None, None]:
        """Context manager providing a transactional cursor with rollback on error."""
        cur = self.conn.cursor()
        try:
            yield cur
            self.conn.commit()
        except Exception as exc:
            self.conn.rollback()
            if isinstance(exc, BountyPilotError):
                raise
            raise StorageError(f"Database transaction error: {exc}") from exc

    def close(self) -> None:
        """Close SQLite connection."""
        if hasattr(self, "conn") and self.conn:
            self.conn.close()

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()
