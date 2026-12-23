"""Tags on inventory objects: rules that set them, and the ones set by hand."""

import uuid

from app.db.postgres import Base
from app.models.db.base_model import Auditable
from app.models.db.table_names import TABLE_ENTITY_TAGS, TABLE_TAG_RULES
from sqlalchemy import Boolean, Column, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB


class TagRule(Base, Auditable):
    """Tags every object of one kind that matches a condition."""

    __tablename__ = TABLE_TAG_RULES

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(200), unique=True, nullable=False, index=True)
    display_name = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    entity_kind = Column(String(40), nullable=False, index=True)
    # "match": `conditions` (the builder); "cypher": `condition_query`.
    condition_type = Column(String(20), nullable=False, default="match")
    conditions = Column(JSONB, nullable=False, default=list)
    condition_query = Column(Text, nullable=True)
    tag_template = Column(String(200), nullable=False)
    enabled = Column(Boolean, nullable=False, default=True, index=True)
    builtin = Column(Boolean, nullable=False, default=False)
    # Fields of a built-in rule the user rewrote; the startup refresh leaves them alone.
    customized_fields = Column(JSONB, nullable=False, default=list)


class EntityTag(Base, Auditable):
    """A tag set by hand. Kept here because a pull may recreate the graph node."""

    __tablename__ = TABLE_ENTITY_TAGS
    __table_args__ = (
        UniqueConstraint("entity_kind", "platform_id", "entity_id", "tag", name="uq_entity_tags"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    entity_kind = Column(String(40), nullable=False)
    # 0 for kinds that span platforms (personas): NULL would defeat the unique constraint.
    platform_id = Column(Integer, nullable=False, default=0)
    entity_id = Column(String(500), nullable=False, index=True)
    tag = Column(String(100), nullable=False, index=True)
