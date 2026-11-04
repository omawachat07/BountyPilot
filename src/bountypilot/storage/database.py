"""SQLite connection management and schema lifecycle."""

import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime

from bountypilot.core.exceptions import StorageError
from bountypilot.storage.schema import CREATE_SCHEMA_SQL, SCHEMA_VERSION


class Database:
    """Manages SQLite connection lifecycle and schema initialization."""

    def __init__(self, db_path: str = "bountypilot.db") -> None:
        self.db_path = db_path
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
        try:
            with self.transaction():
                self.conn.executescript(CREATE_SCHEMA_SQL)
                cur = self.conn.cursor()
                cur.execute(
                    "SELECT version FROM schema_version WHERE version = ?;", (SCHEMA_VERSION,)
                )
                if not cur.fetchone():
                    cur.execute(
                        "INSERT INTO schema_version (version, applied_at) VALUES (?, ?);",
                        (SCHEMA_VERSION, datetime.now(UTC).isoformat()),
                    )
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
            raise StorageError(f"Database transaction error: {exc}") from exc

    def close(self) -> None:
        """Close SQLite connection."""
        if hasattr(self, "conn") and self.conn:
            self.conn.close()

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()
