"""Initialize the relational database before starting API or worker pods."""

import importlib


MODEL_MODULES = (
    "ai_feature",
    "audit",
    "blast_radius_rule",
    "credential",
    "permission_risk_statement",
    "platform",
    "risk_evaluation_run",
    "rule_definition",
    "savedquery",
    "tag",
    "task",
    "task_execution",
    "task_execution_log",
    "worker",
)


def sync_column_defaults(engine, metadata) -> list:
    """Give existing columns the server default their model declares.

    `create_all` adds missing tables but never changes existing columns, so a
    database created before a model gained a `server_default` keeps a NOT NULL
    column without one, and an older seed INSERT that leaves the column out fails
    (issue #10). Only columns with no default at all are changed.
    """
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    changed = []
    with engine.begin() as conn:
        for table in metadata.sorted_tables:
            if table.name not in tables:
                continue
            current = {c["name"]: c.get("default") for c in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.server_default is None or column.name not in current or current[column.name] is not None:
                    continue
                arg = getattr(column.server_default, "arg", None)
                if arg is None:
                    continue
                value = (str(arg.compile(dialect=engine.dialect)) if hasattr(arg, "compile")
                         else "'" + str(arg).replace("'", "''") + "'")
                conn.execute(text(f'ALTER TABLE "{table.name}" ALTER COLUMN "{column.name}" SET DEFAULT {value}'))
                changed.append(f"{table.name}.{column.name}")
    return changed


def setup_db() -> None:
    from app.db.migrations import run_migrations
    from app.db.postgres import Base, SessionLocal, engine
    from app.db.refresh_seeds import refresh_all

    for name in MODEL_MODULES:
        importlib.import_module(f"app.models.db.{name}")

    # SQL migrations insert into the platform and task tables. Create all
    # mapped tables first so a new database can apply those seed statements.
    Base.metadata.create_all(bind=engine)
    sync_column_defaults(engine, Base.metadata)
    with SessionLocal() as db:
        run_migrations(db)

    with SessionLocal() as db:
        try:
            refresh_all(db)
        except Exception:
            db.rollback()
            raise


def main() -> None:
    setup_db()
