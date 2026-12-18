from pathlib import Path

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
    assert len(list(directory.glob("*.sql"))) == 10
