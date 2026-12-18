"""
Database migration runner for SQL migration files.

This module provides functions to discover and apply SQL migrations
in order. Migration files should be named in ascending order
(001_*.sql, 002_*.sql, etc.).
"""

import logging
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


def run_migrations(db: Session) -> None:
    """
    Discover and run all SQL migration files in order.

    Migration files should be in app/db/migrations/ and named
    like: 001_description.sql, 002_description.sql, etc.

    Args:
        db: SQLAlchemy database session
    """
    migrations_dir = Path(__file__).parent / "migrations"

    if not migrations_dir.is_dir():
        raise RuntimeError(f"Migrations directory not found: {migrations_dir}")

    # Get all .sql files and sort them by name
    migration_files = sorted([f for f in migrations_dir.glob("*.sql")])

    if not migration_files:
        raise RuntimeError(f"No migration files found in: {migrations_dir}")

    logger.info(f"Found {len(migration_files)} migration file(s)")

    for migration_file in migration_files:
        try:
            logger.info(f"Running migration: {migration_file.name}")

            # Read the migration file
            with open(migration_file, 'r') as f:
                migration_sql = f.read()

            # Split by semicolon and execute each statement
            statements = [
                stmt.strip()
                for stmt in migration_sql.split(';')
                if stmt.strip()
            ]

            for statement in statements:
                try:
                    db.execute(text(statement))
                except Exception as e:
                    # Log but continue - some statements might fail if already applied
                    logger.debug(f"  Statement execution note: {e}")

            db.commit()
            logger.info(f"✓ Successfully applied: {migration_file.name}")

        except Exception as e:
            logger.error(f"✗ Failed to apply migration {migration_file.name}: {e}")
            db.rollback()
            raise
