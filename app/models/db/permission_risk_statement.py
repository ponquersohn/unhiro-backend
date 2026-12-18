"""PermissionRiskStatement — one piece of permission risk logic.

matcher (which permissions) + condition (over per-grant facts) → level/score/reason.
Evaluated per grant edge by the integration's resolver; all matching statements
fire and the highest level wins. See app/services/permission_risk/.
"""

import uuid

from app.db.postgres import Base
from app.models.db.base_model import Auditable
from app.models.db.table_names import TABLE_PERMISSION_RISK_STATEMENTS
from sqlalchemy import Boolean, Column, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB


class PermissionRiskStatement(Base, Auditable):
    __tablename__ = TABLE_PERMISSION_RISK_STATEMENTS

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(300), unique=True, nullable=False, index=True)
    display_name = Column(String(300), nullable=False)
    # Shown on the grant / app as the explanation when this statement wins.
    reason = Column(Text, nullable=True)

    # Matcher — all set fields must match (unset = any).
    platform_type = Column(String(100), nullable=True, index=True)
    platform_id = Column(Integer, nullable=True)
    api_app_id = Column(String(100), nullable=True, index=True)
    permission_id = Column(String(100), nullable=True, index=True)
    permission_name_pattern = Column(String(300), nullable=True)
    permission_type = Column(String(50), nullable=True)

    condition = Column(JSONB, nullable=False, default=dict)
    risk_level = Column(String(20), nullable=False, index=True)
    score = Column(Integer, nullable=True)

    enabled = Column(Boolean, nullable=False, default=True, index=True)
    builtin = Column(Boolean, nullable=False, default=False, index=True)

    __table_args__ = (
        Index(f"ix_{TABLE_PERMISSION_RISK_STATEMENTS}_matcher", "platform_type", "api_app_id", "permission_type"),
    )

    def __repr__(self):
        return f"<PermissionRiskStatement(name={self.name}, risk_level={self.risk_level})>"
