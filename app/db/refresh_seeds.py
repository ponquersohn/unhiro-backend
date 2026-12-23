"""Refresh built-in risk rules and example saved searches in the DB.

Reconciles the live rows with the seed files:

- Built-in rules: upsert by name, keeping the user's settings and rewritten fields; delete builtin rows whose name is no longer
  in BUILTIN_RULES (removes renamed/retired rules).
- Example queries: update the Cypher/description/category of is_example rows by
  name; insert any missing ones.

User-created rules (builtin=False) and user saved queries (is_example=False) are
never touched.
"""

import logging

from sqlalchemy.orm import Session

from app.db.seed_queries import EXAMPLE_QUERIES
from app.db.seed_rules import BUILTIN_RULES, TUNABLE
from app.models.db.rule_definition import RuleDefinition
from app.models.db.savedquery import SavedQuery

logger = logging.getLogger(__name__)


def refresh_builtin_rules(db: Session) -> None:
    by_name = {r["name"]: r for r in BUILTIN_RULES}

    existing = db.query(RuleDefinition).filter(RuleDefinition.builtin == True).all()  # noqa: E712
    existing_by_name = {r.name: r for r in existing}

    updated = inserted = deleted = 0

    # Delete builtin rows no longer defined in the seed file.
    for name, row in existing_by_name.items():
        if name not in by_name:
            db.delete(row)
            deleted += 1
            logger.info(f"Deleting retired built-in rule: {name}")

    # Upsert every seed rule.
    for name, data in by_name.items():
        row = existing_by_name.get(name)
        if row is None:
            db.add(RuleDefinition(builtin=True, **data))
            inserted += 1
        else:
            for field, value in data.items():
                if field in TUNABLE or field in (row.customized_fields or []):
                    continue
                setattr(row, field, value)
            updated += 1

    db.commit()
    logger.info(f"Built-in rules: {inserted} inserted, {updated} updated, {deleted} deleted")


def refresh_example_queries(db: Session) -> None:
    by_name = {q["name"]: q for q in EXAMPLE_QUERIES}

    existing = db.query(SavedQuery).filter(SavedQuery.is_example == True).all()  # noqa: E712
    existing_by_name = {q.name: q for q in existing}

    updated = inserted = deleted = 0

    for name, row in existing_by_name.items():
        if name not in by_name:
            db.delete(row)
            deleted += 1
            logger.info(f"Deleting retired example query: {name}")

    for name, data in by_name.items():
        row = existing_by_name.get(name)
        if row is None:
            db.add(SavedQuery(
                name=data["name"],
                description=data["description"],
                query=data["query"],
                category=data["category"],
                is_example=True,
            ))
            inserted += 1
        else:
            row.description = data["description"]
            row.query = data["query"]
            row.category = data["category"]
            updated += 1

    db.commit()
    logger.info(f"Example queries: {inserted} inserted, {updated} updated, {deleted} deleted")


def refresh_builtin_permission_statements(db: Session) -> None:
    """Reconcile built-in permission risk statements (upsert by name, delete retired).

    The user's `enabled` choice on a built-in is preserved across refreshes.
    User statements (builtin=False) are never touched.
    """
    from app.db.seed_permission_statements import BUILTIN_PERMISSION_STATEMENTS
    from app.models.db.permission_risk_statement import PermissionRiskStatement

    by_name = {s["name"]: s for s in BUILTIN_PERMISSION_STATEMENTS}
    existing = db.query(PermissionRiskStatement).filter(PermissionRiskStatement.builtin == True).all()  # noqa: E712
    existing_by_name = {s.name: s for s in existing}
    inserted = updated = deleted = 0
    for name, row in existing_by_name.items():
        if name not in by_name:
            db.delete(row)
            deleted += 1
    for name, data in by_name.items():
        row = existing_by_name.get(name)
        if row is None:
            db.add(PermissionRiskStatement(**data))
            inserted += 1
            continue
        for field, value in data.items():
            if field != "enabled" and getattr(row, field) != value:
                setattr(row, field, value)
                updated += 1
    db.commit()
    logger.info(f"Built-in permission statements: {inserted} inserted, {updated} fields updated, {deleted} deleted")


def refresh_builtin_blast_radius_rules(db: Session) -> None:
    """Upsert built-in blast radius rules by name; keep the user's `enabled` choice."""
    from app.db.seed_blast_radius_rules import BUILTIN_BLAST_RADIUS_RULES
    from app.models.db.blast_radius_rule import BlastRadiusRule

    seeds = {r["name"]: r for r in BUILTIN_BLAST_RADIUS_RULES}
    existing = {r.name: r for r in db.query(BlastRadiusRule).filter(BlastRadiusRule.builtin.is_(True))}
    for name, row in existing.items():
        if name not in seeds:
            db.delete(row)
    for name, data in seeds.items():
        row = existing.get(name)
        if row is None:
            db.add(BlastRadiusRule(**data))
            continue
        for field, value in data.items():
            if field != "enabled" and getattr(row, field) != value:
                setattr(row, field, value)
    db.commit()


def refresh_builtin_tag_rules(db: Session) -> None:
    from app.db.seed_tag_rules import BUILTIN_TAG_RULES
    from app.models.db.tag import TagRule

    by_name = {r["name"]: r for r in BUILTIN_TAG_RULES}
    existing = {r.name: r for r in db.query(TagRule).filter(TagRule.builtin.is_(True))}
    for name, row in existing.items():
        if name not in by_name:
            db.delete(row)
    for name, data in by_name.items():
        row = existing.get(name)
        if row is None:
            # Off until someone switches them on; later refreshes keep that choice.
            db.add(TagRule(builtin=True, enabled=False, **data))
            continue
        for field, value in data.items():
            if field not in (row.customized_fields or []) and getattr(row, field) != value:
                setattr(row, field, value)
    db.commit()


def refresh_all(db: Session) -> None:
    refresh_builtin_rules(db)
    refresh_builtin_tag_rules(db)
    refresh_builtin_permission_statements(db)
    refresh_builtin_blast_radius_rules(db)
    refresh_example_queries(db)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    from app.db.postgres import SessionLocal

    db = SessionLocal()
    try:
        refresh_all(db)
    finally:
        db.close()
