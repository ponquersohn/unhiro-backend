"""A Neo4j for tests that need one: set UNHIRO_TEST_NEO4J to its bolt address."""

import os
import threading
import uuid
from types import SimpleNamespace

import pytest

from app.integrations.aws.collect import AVAILABLE, RUN, Collector, CoverageStore
from app.integrations.aws.definition import AWSConfig

from .fake import FakeConnection

ADDRESS = os.environ.get("UNHIRO_TEST_NEO4J")
needs_neo4j = pytest.mark.skipif(not ADDRESS, reason="set UNHIRO_TEST_NEO4J to a disposable Neo4j")
# Test processes side by side share the database, each with its own platform.
PLATFORM = SimpleNamespace(id=os.getpid(), display_name="Test", platform_type="aws")


def wipe(conn):
    with conn.get_session() as session:
        session.run("MATCH (n:AWSObject {source_platform_id: $p}) CALL (n) { DETACH DELETE n } IN TRANSACTIONS OF 2000 ROWS",
                    p=PLATFORM.id).consume()


def connect():
    from neo4j import GraphDatabase

    from app.db.neo4j import Neo4jConnection

    conn = Neo4jConnection()
    conn._driver = GraphDatabase.driver(ADDRESS, auth=("neo4j", os.environ.get("UNHIRO_TEST_NEO4J_PASSWORD", "unhiro-test-pw")),
                                        notifications_min_severity="OFF")
    conn.init_constraints()
    return conn


class MemoryCoverage(CoverageStore):
    """Coverage without Postgres."""

    def __init__(self):
        self.rows, self.scan, self.lock, self.scans = {}, "", threading.Lock(), 0

    def begin(self, resume=True):
        if resume and self.rows.get(RUN, {}).get("state") == "Running":
            return True
        self.scans += 1
        self.scan = str(uuid.uuid4())
        self.rows[RUN] = {"state": "Running", "scan": self.scan}
        return False

    def done(self):
        return {k for k, r in self.rows.items() if r["scan"] == self.scan and r["state"] == AVAILABLE}

    def save(self, account, region, dataset, state, **facts):
        with self.lock:
            self.rows[account, region, dataset] = {"state": state, "scan": self.scan, **facts}

    def finish(self, present, known):
        self.rows[RUN]["state"] = AVAILABLE


def poll(conn, world, coverage=None, check=lambda: None, **config):
    config = AWSConfig(**{"accounts": "organization", "role_name": "UnhiroReadOnly", **config})
    collector = Collector(conn, PLATFORM, config, FakeConnection(world), coverage or MemoryCoverage(), lambda *a: None, check)
    return collector.run()
