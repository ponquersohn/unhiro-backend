from pathlib import Path
from unittest.mock import Mock

import pytest

from app.db import migrations


def test_missing_or_empty_migrations_fail(monkeypatch, tmp_path):
    monkeypatch.setattr(migrations, "__file__", str(tmp_path / "migrations.py"))
    with pytest.raises(RuntimeError, match="Migrations directory not found"):
        migrations.run_migrations(None)
    (tmp_path / "migrations").mkdir()
    with pytest.raises(RuntimeError, match="No migration files found"):
        migrations.run_migrations(None)


def test_source_migrations_are_present():
    directory = Path(migrations.__file__).parent / "migrations"
    assert len(list(directory.glob("*.sql"))) == 14


def test_migration_statement_failure_stops_setup(monkeypatch, tmp_path):
    directory = tmp_path / "migrations"
    directory.mkdir()
    (directory / "001_broken.sql").write_text("SELECT missing_table FROM nowhere;")
    monkeypatch.setattr(migrations, "__file__", str(tmp_path / "migrations.py"))
    db = Mock()
    db.execute.side_effect = RuntimeError("SQL statement failed")
    with pytest.raises(RuntimeError, match="SQL statement failed"):
        migrations.run_migrations(db)
    db.rollback.assert_called_once()
    db.commit.assert_not_called()


def test_no_migration_has_a_semicolon_in_a_comment():
    # The runner splits on every semicolon, so the rest of the comment would run as SQL.
    directory = Path(migrations.__file__).parent / "migrations"
    for file in directory.glob("*.sql"):
        for statement in filter(str.strip, file.read_text().split(";")[:-1]):
            assert [l for l in statement.splitlines() if l.strip() and not l.strip().startswith("--")], file.name
