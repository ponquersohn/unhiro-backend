"""Platform model - user-configured platform instance."""

from app.db.postgres import Base
from app.models.db.base_model import Auditable
from app.models.db.table_names import TABLE_PLATFORMS
from sqlalchemy import JSON, Boolean, Column, Index, Integer, String
from sqlalchemy.orm import relationship


class Platform(Base, Auditable):
    """User-configured instance of a PlatformDefinition."""

    __tablename__ = TABLE_PLATFORMS

    id = Column(Integer, primary_key=True, index=True)

    # Identification
    name = Column(String(100), unique=True, nullable=False, index=True)
    display_name = Column(String(200), nullable=False)

    # Platform type (references PlatformDefinition in code)
    platform_type = Column(String(50), nullable=False, index=True)

    # Configuration
    config = Column(JSON, nullable=False, default={})

    # Credential mode: 'basic' (all tasks use same) or 'advanced' (per-task)
    credential_assignment_mode = Column(String(20), nullable=False, default="basic", index=True)

    # Platform-specific internal data (tenant_id, tenant_name, org_id, etc)
    connection_details = Column(JSON, nullable=True)

    # Status
    enabled = Column(Boolean, default=True, nullable=False, index=True)
    is_system = Column(Boolean, default=False, nullable=False, index=True)

    # Relationships
    tasks = relationship("Task", back_populates="platform", cascade="all, delete-orphan")

    # Indexes
    __table_args__ = (
        Index(f"ix_{TABLE_PLATFORMS}_platform_enabled", "platform_type", "enabled"),
    )

    def __repr__(self):
        return f"<Platform(id={self.id}, name={self.name}, platform_type={self.platform_type})>"
