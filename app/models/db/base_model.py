from app.core.auth import get_current_user_id
from sqlalchemy import Column, DateTime, Integer
from sqlalchemy.sql import func


class Auditable:
    # Lifecycle
    created_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=None, nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
    created_by = Column(Integer, nullable=False, default=get_current_user_id, onupdate=None)
    updated_by = Column(Integer, nullable=False, default=get_current_user_id, onupdate=get_current_user_id)
