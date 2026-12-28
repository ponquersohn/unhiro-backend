"""Publish the result of a risk evaluation as one consistent state, and export it.

Pulls add and remove objects at any time, and an evaluation replaces findings one
rule at a time. So the graph is no source for "the risk at this moment". Every
evaluation therefore ends by copying its result here, in one transaction: readers
see the previous result until the new one is complete.

An evaluation that overlapped a pull or a link run has seen part of its changes.
It updates the graph but is not published; `evaluate_when_settled` makes sure that
a later evaluation is.
"""

import csv
import io
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, Optional

from app.models.db.risk_snapshot import RiskSnapshot, RiskSnapshotObject
from app.services.linking import LINK_TASK
from sqlalchemy import delete, func, insert, or_, select

logger = logging.getLogger(__name__)
BATCH = 2000
DETAILS = ("direct_risk_level", "inherited_risk_level", "exposure_risk_level", "hygiene_risk_level",
           "risk_coverage", "data_blast_radius_level")
OBJECTS = f"""MATCH (n:RiskObject) WHERE n.risk_level IS NOT NULL
RETURN n.source_platform_id AS platform_id,
       coalesce(head([l IN labels(n) WHERE NOT l IN
           ['RiskObject','Identity','Credential','ADObject','AzureObject','AzureRiskTarget','AWSObject','AWSResource','Scope','CloudAccount']]), head(labels(n))) AS object_type,
       coalesce(n.object_id, n.id, n.application_object_id, n.uid, n.arm_id, elementId(n)) AS object_id,
       coalesce(n.inventory_name, n.display_name, n.name) AS name, n.risk_level AS risk_level, n.risk_score AS risk_score,
       n {{{", ".join("." + name for name in DETAILS)}}} AS details,
       [(n)-[:HAS_FINDING]->(f:RiskFinding) | f {{.rule_name, .rule_display, .risk_level, .risk_category, .score,
           .coverage, .evidence}}] AS findings"""
COLUMNS = ("platform_id", "object_type", "object_id", "name", "risk_level", "risk_score")


def overlapping(db, since: datetime) -> bool:
    """Whether anything that writes to the graph ran at some point after `since`."""
    from app.models.db import Platform, Task, TaskExecution

    running = (
        db.query(TaskExecution.id)
        .join(Task, Task.id == TaskExecution.task_id)
        .join(Platform, Platform.id == Task.platform_id)
        .filter(
            TaskExecution.started_at.isnot(None),
            or_(TaskExecution.state == "STARTED", TaskExecution.completed_at > since),
            or_(Platform.platform_type != "system", Task.task_definition_name == LINK_TASK),
            func.coalesce(TaskExecution.details["trigger"].as_string(), "") != "connection_test",
        )
    )
    return running.first() is not None


def _row(record: Dict[str, Any]) -> Dict[str, Any]:
    findings = [{**f, "evidence": json.loads(f["evidence"] or "{}")} for f in record["findings"]]
    findings.sort(key=lambda f: (-(f["score"] or 0), f["rule_name"] or ""))
    return {**record, "object_id": str(record["object_id"]), "findings": findings}


def publish(session_factory, graph, run_id: str, since: datetime) -> Optional[Dict[str, int]]:
    """Replace the published state. Returns its size, or None if the graph was changing."""
    with session_factory() as db:
        if overlapping(db, since):
            return None
        db.execute(delete(RiskSnapshotObject))
        db.execute(delete(RiskSnapshot))
        objects = findings = 0
        rows = []
        for record in graph.iter_query(OBJECTS):
            rows.append(_row(record))
            objects += 1
            findings += len(rows[-1]["findings"])
            if len(rows) >= BATCH:
                db.execute(insert(RiskSnapshotObject), rows)
                rows = []
        if rows:
            db.execute(insert(RiskSnapshotObject), rows)
        db.add(RiskSnapshot(run_id=run_id, evaluated_at=since, published_at=datetime.now(timezone.utc),
                            objects=objects, findings=findings))
        db.flush()
        # A pull may have started while the graph was read.
        if overlapping(db, since):
            db.rollback()
            return None
        db.commit()
    return {"objects": objects, "findings": findings}


def published_after(db, when: datetime) -> bool:
    return db.query(RiskSnapshot).filter(RiskSnapshot.evaluated_at >= when).first() is not None


def current(db) -> Optional[RiskSnapshot]:
    return db.query(RiskSnapshot).first()


def _csv_cell(value: Any) -> Any:
    # A spreadsheet would run text that starts like a formula.
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def _lines(result, kind: str) -> Iterator[str]:
    """The export in chunks; one row at a time would be ten times slower to send."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    if kind == "csv":
        writer.writerow([*COLUMNS, *DETAILS, "findings"])
    for row in result:
        if kind == "csv":
            writer.writerow([_csv_cell(v) for v in (
                *(getattr(row, c) for c in COLUMNS), *(row.details.get(d) for d in DETAILS),
                "; ".join(f["rule_display"] or f["rule_name"] for f in row.findings))])
        else:
            json.dump({**{c: getattr(row, c) for c in COLUMNS}, **row.details, "findings": row.findings},
                      buffer, ensure_ascii=False)
            buffer.write("\n")
        if buffer.tell() > 256_000:
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate()
    yield buffer.getvalue()


def export(engine, kind: str):
    """(snapshot, text chunks), or None before the first publication.

    Both are read in one transaction, so a publication meanwhile changes nothing."""
    connection = engine.connect().execution_options(isolation_level="REPEATABLE READ")
    try:
        snapshot = connection.execute(select(RiskSnapshot.__table__)).first()
    except BaseException:
        connection.close()
        raise
    if snapshot is None:
        connection.close()
        return None

    def chunks():
        try:
            result = connection.execution_options(stream_results=True, yield_per=BATCH).execute(
                select(RiskSnapshotObject.__table__).order_by(RiskSnapshotObject.id))
            yield from _lines(result, kind)
        finally:
            connection.close()

    return snapshot, chunks()
