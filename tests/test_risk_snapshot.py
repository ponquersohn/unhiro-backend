import json
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from app.integrations.risk.tasks import risk_evaluation
from app.services import risk_snapshot
from app.services.risk_engine import RiskEngine

NOW = datetime.now(timezone.utc)


def record(**values):
    return {"platform_id": 1, "object_type": "EntraIDUser", "object_id": "u1", "name": "=Ada", "risk_level": "high",
            "risk_score": 65.0, "details": {"direct_risk_level": "high"},
            "findings": [{"rule_name": "low", "rule_display": "Low", "score": 1, "evidence": None},
                         {"rule_name": "top", "rule_display": "Top", "score": 9, "evidence": '{"a": 1}'}], **values}


class PublishTests(unittest.TestCase):
    def publish(self, *overlaps):
        db = MagicMock()
        graph = SimpleNamespace(iter_query=lambda query: iter([record(), record(object_id="u2", findings=[])]))
        factory = MagicMock()
        factory.return_value.__enter__.return_value = db
        with patch.object(risk_snapshot, "overlapping", side_effect=overlaps):
            return risk_snapshot.publish(factory, graph, "run", NOW), db

    def test_replaces_everything_in_one_transaction(self):
        result, db = self.publish(False, False)
        self.assertEqual(result, {"objects": 2, "findings": 2})
        db.commit.assert_called_once_with()

    def test_a_pull_before_or_during_the_copy_keeps_the_previous_state(self):
        for overlaps in ((True,), (False, True)):
            result, db = self.publish(*overlaps)
            self.assertIsNone(result)
            db.commit.assert_not_called()

    def test_findings_are_readable_and_worst_first(self):
        findings = risk_snapshot._row(record())["findings"]
        self.assertEqual([(f["rule_name"], f["evidence"]) for f in findings], [("top", {"a": 1}), ("low", {})])


class ExportTests(unittest.TestCase):
    def lines(self, kind):
        return "".join(risk_snapshot._lines([SimpleNamespace(**risk_snapshot._row(record()))], kind))

    def test_jsonl_has_one_object_per_line(self):
        row = json.loads(self.lines("jsonl"))
        self.assertEqual((row["object_id"], row["direct_risk_level"], len(row["findings"])), ("u1", "high", 2))

    def test_csv_text_cannot_become_a_formula(self):
        self.assertIn("'=Ada", self.lines("csv"))
        self.assertIn("Top; Low", self.lines("csv"))


class EvaluationTests(unittest.TestCase):
    def test_a_failed_publication_fails_the_run(self):
        db = MagicMock()
        engine = RiskEngine(db, MagicMock())
        engine._run_stages = MagicMock()
        run = SimpleNamespace(id="run", statistics={})
        with self.assertRaises(OSError):
            engine.execute(run, MagicMock(side_effect=OSError("disk")))
        self.assertEqual(run.status, "failed")

    def test_a_finished_run_that_is_delivered_again_is_left_alone(self):
        run = SimpleNamespace(id="run", status="success", scope="full")
        with patch("app.db.postgres.SessionLocal") as factory, patch("app.db.neo4j.get_neo4j"), \
                patch("app.services.risk_engine.RiskEngine.execute") as execute, \
                patch.object(risk_evaluation, "_evaluate_again"):
            factory.return_value.query.return_value.filter.return_value.first.return_value = run
            self.assertEqual(risk_evaluation.evaluate_risk.run("run")["status"], "success")
        execute.assert_not_called()

    def settle(self, published, busy, queued=True):
        with patch("app.db.postgres.SessionLocal"), \
                patch.object(risk_snapshot, "published_after", return_value=published), \
                patch.object(risk_snapshot, "overlapping", return_value=busy), \
                patch("app.services.risk_service.enqueue_evaluation", return_value=queued) as enqueue, \
                patch.object(risk_evaluation.evaluate_when_settled, "apply_async") as again:
            risk_evaluation.evaluate_when_settled.run((NOW - timedelta(hours=1)).isoformat())
        return enqueue.called, again.called

    def test_waits_for_a_quiet_graph_and_then_evaluates_once(self):
        self.assertEqual(self.settle(published=True, busy=False), (False, False))
        self.assertEqual(self.settle(published=False, busy=True), (False, True))
        self.assertEqual(self.settle(published=False, busy=False), (True, False))
