"""User-supplied Cypher (Workbench, risk rules) must not write or load external data."""

import os
import unittest
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from neo4j.exceptions import ClientError, Neo4jError

from app.api.common import query_error_message
from app.db.neo4j import assert_no_external_load
from app.services.risk_engine import validate_cypher

LOAD_CSV = [
    "LOAD CSV FROM 'http://169.254.169.254/' AS r RETURN r",
    "load csv with headers from 'http://x' as r return r",
    "MATCH (n) WITH n LOAD\n\tCSV FROM 'http://x' AS r RETURN r",
    "LOAD /* hidden */ CSV FROM 'http://x' AS r RETURN r",
    "LOAD // hidden\nCSV FROM 'http://x' AS r RETURN r",
    "RETURN 'http://' AS u LOAD CSV FROM u AS r RETURN r",
]


@pytest.mark.parametrize("query", LOAD_CSV)
def test_load_csv_is_refused(query):
    with pytest.raises(ValueError):
        assert_no_external_load(query)
    with pytest.raises(ValueError):
        validate_cypher(query)


@pytest.mark.parametrize("query", ["MATCH (n:Download) RETURN n.csv_path", "MATCH (n) RETURN n.upload AS csv"])
def test_ordinary_reads_pass(query):
    assert_no_external_load(query)


def _client_error(code, message):
    exc = ClientError(message)
    exc.code, exc.message = code, message
    return exc


def test_error_detail_flag():
    syntax = _client_error("Neo.ClientError.Statement.SyntaxError", "Invalid input 'X'\n  details\n  more")
    internal = RuntimeError("connection to bolt://neo4j:7687 failed: secret detail")
    with patch("app.api.common.settings.UNHIRO_DETAILED_ERRORS", False):
        assert query_error_message(syntax) == "Neo.ClientError.Statement.SyntaxError: Invalid input 'X'"
        assert query_error_message(ValueError("LOAD CSV is not allowed")) == "LOAD CSV is not allowed"
        hidden = query_error_message(internal)
        assert hidden.startswith("Query failed (request") and "secret" not in hidden
        transient = Neo4jError("server detail")
        transient.code = "Neo.TransientError.General.OutOfMemoryError"
        assert "server detail" not in query_error_message(transient)
    with patch("app.api.common.settings.UNHIRO_DETAILED_ERRORS", True):
        assert "secret detail" in query_error_message(internal)


@pytest.mark.parametrize("since,offset", [("bogus", 0), ("1 day; drop", 0), ("1h", -1)])
def test_audit_rejects_bad_input(since, offset):
    from app.security.service import events

    with pytest.raises(HTTPException) as caught:
        events(since=since, offset=offset)
    assert caught.value.status_code == 400


@unittest.skipUnless(os.getenv("RUN_NEO4J_TESTS") == "1", "Set RUN_NEO4J_TESTS=1 for graph checks")
class ReadOnlyExecutionTests(unittest.TestCase):
    def setUp(self):
        from app.db.neo4j import get_neo4j

        self.neo = get_neo4j()

    def _count(self):
        return self.neo.execute_query("MATCH (n:UnhiroReadOnlyProbe) RETURN count(n) AS c")[0]["c"]

    def test_writes_are_refused(self):
        before = self._count()
        for query in (
            "CREATE (:UnhiroReadOnlyProbe) RETURN 1",
            "CALL apoc.cypher.doIt('CREATE (:UnhiroReadOnlyProbe) RETURN 1', {}) YIELD value RETURN value",
            'CALL apoc.cypher.doIt("CRE"+"ATE (:UnhiroReadOnlyProbe) RETURN 1", {}) YIELD value RETURN value',
        ):
            with self.subTest(query=query), self.assertRaises(Neo4jError):
                self.neo.read_query(query)
        self.assertEqual(self._count(), before)

    def test_reads_work(self):
        self.assertEqual(self.neo.read_query("RETURN apoc.coll.toSet([1,1,2]) AS s")[0]["s"], [1, 2])
        self.assertEqual(len(self.neo.read_query("UNWIND range(1,50) AS i RETURN i", fetch=5)), 5)
