"""Setup gives existing columns the server defaults their models declare (issue #10)."""
from contextlib import contextmanager
from unittest.mock import Mock

import sqlalchemy
from sqlalchemy import Boolean, Column, Integer, MetaData, Table, Text, text
from sqlalchemy.dialects import postgresql

from app.db.setup import sync_column_defaults


def run(columns_in_db, tables=("tasks",)):
    metadata = MetaData()
    Table("tasks", metadata, Column("id", Integer, primary_key=True),
          Column("desired_running", Boolean, nullable=False, server_default=text("false")),
          Column("kind", Text, server_default="plain 'x'"),
          Column("enabled", Boolean, server_default=text("true")))
    Table("absent", metadata, Column("flag", Boolean, server_default=text("false")))
    sent = []
    conn = Mock()
    conn.execute.side_effect = lambda statement: sent.append(str(statement))

    @contextmanager
    def begin():
        yield conn

    engine = Mock(dialect=postgresql.dialect(), begin=begin)
    inspector = Mock()
    inspector.get_table_names.return_value = list(tables)
    inspector.get_columns.return_value = [{"name": n, "default": d} for n, d in columns_in_db.items()]
    original = sqlalchemy.inspect
    sqlalchemy.inspect = lambda _: inspector
    try:
        return sync_column_defaults(engine, metadata), sent
    finally:
        sqlalchemy.inspect = original


def test_missing_defaults_are_added_and_existing_ones_kept():
    changed, sent = run({"id": None, "desired_running": None, "kind": None, "enabled": "false"})
    assert changed == ["tasks.desired_running", "tasks.kind"]
    assert sent == ['ALTER TABLE "tasks" ALTER COLUMN "desired_running" SET DEFAULT false',
                    """ALTER TABLE "tasks" ALTER COLUMN "kind" SET DEFAULT 'plain ''x'''"""]


def test_columns_and_tables_not_in_the_database_are_left_to_create_all():
    changed, sent = run({"id": None})
    assert changed == [] and sent == []
