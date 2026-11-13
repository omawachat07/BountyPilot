"""Database and Repository dependency injection for BountyPilot API."""

import os
from functools import lru_cache

from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


def get_db_path() -> str:
    """Retrieve database path from environment variable or default file."""
    return os.getenv("BOUNTYPILOT_DB", "bountypilot.db")


@lru_cache(maxsize=1)
def get_database() -> Database:
    """Get singleton Database instance with initialized schema."""
    db_path = get_db_path()
    db = Database(db_path)
    db.init_schema()
    return db


def get_repository() -> Repository:
    """FastAPI dependency to retrieve repository instance."""
    db = get_database()
    return Repository(db)
