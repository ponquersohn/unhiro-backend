"""The published risk state: what the last complete evaluation found.

The graph is changed all the time by pulls, linking and the evaluation itself.
These two tables only change as a whole, see app/services/risk_snapshot.py."""

from app.db.postgres import Base
from app.models.db.table_names import TABLE_RISK_SNAPSHOT, TABLE_RISK_SNAPSHOT_OBJECTS
from sqlalchemy import Column, DateTime, Float, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB


class RiskSnapshot(Base):
    """At most one row."""

    __tablename__ = TABLE_RISK_SNAPSHOT

    run_id = Column(String(36), primary_key=True)
    # When the evaluation started: the state of the graph this describes.
    evaluated_at = Column(DateTime(timezone=True), nullable=False)
    published_at = Column(DateTime(timezone=True), nullable=False)
    objects = Column(Integer, nullable=False)
    findings = Column(Integer, nullable=False)


class RiskSnapshotObject(Base):
    __tablename__ = TABLE_RISK_SNAPSHOT_OBJECTS

    id = Column(Integer, primary_key=True)
    platform_id = Column(Integer, nullable=True)
    object_type = Column(String(100), nullable=False)
    object_id = Column(Text, nullable=False)
    name = Column(Text, nullable=True)
    risk_level = Column(String(20), nullable=False)
    risk_score = Column(Float, nullable=True)
    # Levels per dimension, coverage and Data Blast Radius.
    details = Column(JSONB, nullable=False)
    findings = Column(JSONB, nullable=False)
