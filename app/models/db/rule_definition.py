"""RuleDefinition model — configures a single risk rule evaluated by the risk engine."""

import uuid

from app.db.postgres import Base
from app.models.db.base_model import Auditable
from app.models.db.table_names import TABLE_RULE_DEFINITIONS
from sqlalchemy import Boolean, Column, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB


class RuleDefinition(Base, Auditable):
    """A single risk rule: a named Cypher query that matches risky entities."""

    __tablename__ = TABLE_RULE_DEFINITIONS

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))

    name = Column(String(200), unique=True, nullable=False, index=True)
    display_name = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)

    # Organisational only — not used by engine for query scoping
    platform_type = Column(String(100), nullable=True, index=True)
    entity_type = Column(String(100), nullable=False)

    evaluation_stage = Column(String(20), nullable=False, default="direct")
    risk_category = Column(String(20), nullable=False, default="security")
    condition_type = Column(String(50), nullable=False, default="cypher")
    condition_query = Column(Text, nullable=False)
    condition_params = Column(JSONB, nullable=False, default=dict)

    risk_level = Column(String(20), nullable=False, index=True)
    score = Column(Integer, nullable=False)

    tags_applied = Column(JSONB, nullable=False, default=list)
    requires_rule_ids = Column(JSONB, nullable=False, default=list)

    enabled = Column(Boolean, nullable=False, default=True, index=True)
    builtin = Column(Boolean, nullable=False, default=False)
    # Fields of a built-in rule the user rewrote; the startup refresh leaves them alone.
    customized_fields = Column(JSONB, nullable=False, default=list, server_default="[]")

    __table_args__ = (
        Index(f"ix_{TABLE_RULE_DEFINITIONS}_platform_entity", "platform_type", "entity_type"),
    )

    def __repr__(self):
        return f"<RuleDefinition(id={self.id}, name={self.name}, risk_level={self.risk_level})>"
