"""RiskEvaluationRun model — tracks a single risk evaluation job."""

import uuid

from app.db.postgres import Base
from app.models.db.table_names import TABLE_PLATFORMS, TABLE_RISK_EVALUATION_RUNS
from sqlalchemy import Column, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func


class RiskEvaluationRun(Base):
    """One execution of the risk engine against the full graph."""

    __tablename__ = TABLE_RISK_EVALUATION_RUNS

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))

    # Which platform's data sync triggered this run (informational only)
    triggered_by = Column(
        Integer,
        ForeignKey(f"{TABLE_PLATFORMS}.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    scope = Column(String(20), nullable=False, default="full")
    status = Column(String(20), nullable=False, default="running", index=True)

    statistics = Column(JSONB, nullable=False, default=dict)
    rules_evaluated = Column(Integer, nullable=False, default=0)
    findings_created = Column(Integer, nullable=False, default=0)
    entities_scored = Column(Integer, nullable=False, default=0)

    started_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(Text, nullable=True)

    __table_args__ = (
        Index(f"ix_{TABLE_RISK_EVALUATION_RUNS}_status_started", "status", "started_at"),
    )

    def __repr__(self):
        return f"<RiskEvaluationRun(id={self.id}, status={self.status}, scope={self.scope})>"
