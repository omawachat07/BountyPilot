"""SQLite connection management and schema lifecycle."""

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
            # Migration: Ensure owner_id column exists on engagements for tenant isolation
            cur.execute("PRAGMA table_info(engagements);")
            cols = [row[1] for row in cur.fetchall()]
            if "owner_id" not in cols:
                cur.execute(
                    "ALTER TABLE engagements ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'default_analyst';"
                )
            # Migration: Ensure owasp_category and wstg_id columns exist on findings
            cur.execute("PRAGMA table_info(findings);")
            finding_cols = [row[1] for row in cur.fetchall()]
            if "owasp_category" not in finding_cols:
                cur.execute("ALTER TABLE findings ADD COLUMN owasp_category TEXT;")
            if "wstg_id" not in finding_cols:
                cur.execute("ALTER TABLE findings ADD COLUMN wstg_id TEXT;")

            # Migration v4: Ensure targets table has additional_hostnames_json and environment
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

            # Migration v4: Ensure authorization_records has basis, permitted methods, and time bounds
            cur.execute("PRAGMA table_info(authorization_records);")
            auth_cols = [row[1] for row in cur.fetchall()]
            if "authorization_basis" not in auth_cols:
                cur.execute(
                    "ALTER TABLE authorization_records ADD COLUMN authorization_basis TEXT NOT NULL DEFAULT 'Owner Consent';"
                )
            if "permitted_methods_json" not in auth_cols:
                cur.execute(
                    "ALTER TABLE authorization_records ADD COLUMN permitted_methods_json TEXT NOT NULL DEFAULT '[\"passive_recon\", \"active_web\", \"api_probing\"]';"
                )
            if "starts_at" not in auth_cols:
                cur.execute("ALTER TABLE authorization_records ADD COLUMN starts_at TEXT;")
            if "expires_at" not in auth_cols:
                cur.execute("ALTER TABLE authorization_records ADD COLUMN expires_at TEXT;")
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
