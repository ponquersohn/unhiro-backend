"""
AuditLog model for tracking important system events.
"""

from app.db.postgres import Base
from app.models.db.table_names import TABLE_AUDIT_LOGS
from sqlalchemy import JSON, Column, DateTime, Integer, String
from sqlalchemy.sql import func


class AuditLog(Base):
    """Model for audit logging of important events."""

    __tablename__ = TABLE_AUDIT_LOGS

    id = Column(Integer, primary_key=True, index=True)
    actor_id = Column(Integer)
    authentication_method = Column(String)
    capability = Column(String)
    outcome = Column(String)
    request_id = Column(String)
    event_type = Column(String(50), nullable=False, index=True)
    entity_type = Column(String(50), nullable=True)  # AppRegistration, Permission, etc.
    entity_id = Column(String(100), nullable=True)
    action = Column(String(50), nullable=False)  # created, updated, deleted
    details = Column(JSON, nullable=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    def __repr__(self):
        return f"<AuditLog(event_type={self.event_type}, action={self.action})>"
