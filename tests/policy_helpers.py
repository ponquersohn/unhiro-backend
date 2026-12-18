"""Evaluate the built-in permission statements for a single grant (test helper)."""

from app.db.seed_permission_statements import BUILTIN_PERMISSION_STATEMENTS
from app.integrations.entraid.services.permission_risk import GRAPH_APP_ID
from app.integrations.entraid.services.permission_statement_resolver import build_facts
from app.services.permission_catalog import permission_catalog
from app.services.permission_risk.engine import CompiledStatement, StatementIndex

BUILTINS = StatementIndex([CompiledStatement.from_row(s) for s in BUILTIN_PERMISSION_STATEMENTS])


def _row(name, ptype, api=GRAPH_APP_ID, **extra):
    info = permission_catalog.lookup_by_name(name, ptype)
    return {"permission_id": info.permission_id if info else f"x-{name}", "permission_name": name,
            "api_app_id": api, "permission_type": ptype, "platform_id": 1, **extra}


def grant_level(name, ptype, kind="application", api=GRAPH_APP_ID):
    """Effective level of an application/requested grant (None when unclassified)."""
    result = BUILTINS.evaluate(build_facts(kind, _row(name, ptype, api)))
    return None if not result.statement_ids else result.level


def delegated(name, consent_type, user=None, roles=(), roles_complete=False, owned_apps=0):
    """(level, reasons) of one delegated consent."""
    result = BUILTINS.evaluate(build_facts("delegated", _row(
        name, "Delegated", consent_type=consent_type, user_exists=user is not None,
        roles=list(roles), roles_complete=roles_complete, owned_apps=owned_apps)))
    return result.level, " ".join(result.reasons)
