"""Initialize the relational database before starting API or worker pods."""

import importlib


MODEL_MODULES = (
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


def setup_db() -> None:
    from app.db.migrations import run_migrations
    from app.db.postgres import Base, SessionLocal, engine
    from app.db.refresh_seeds import refresh_all

    for name in MODEL_MODULES:
        importlib.import_module(f"app.models.db.{name}")

    # SQL migrations insert into the platform and task tables. Create all
    # mapped tables first so a new database can apply those seed statements.
    Base.metadata.create_all(bind=engine)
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
