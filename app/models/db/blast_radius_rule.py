"""BlastRadiusRule — facts about an account → Data Blast Radius level.

Every matching enabled rule fires and the highest level wins.
See app/services/blast_radius/.
"""

import uuid

from app.db.postgres import Base
from app.models.db.base_model import Auditable
from app.models.db.table_names import TABLE_BLAST_RADIUS_RULES
from sqlalchemy import Boolean, Column, String, Text
from sqlalchemy.dialects.postgresql import JSONB


class BlastRadiusRule(Base, Auditable):
    __tablename__ = TABLE_BLAST_RADIUS_RULES

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(200), unique=True, nullable=False, index=True)
    display_name = Column(String(200), nullable=False)
    # Shown on the account when this rule decides the level.
    reason = Column(Text, nullable=True)
    condition = Column(JSONB, nullable=False, default=dict)
    level = Column(String(20), nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    builtin = Column(Boolean, nullable=False, default=False)

    def __repr__(self):
        return f"<BlastRadiusRule(name={self.name}, level={self.level})>"
