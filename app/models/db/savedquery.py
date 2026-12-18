from app.db.postgres import Base
from app.models.db.base_model import Auditable
from app.models.db.table_names import TABLE_SAVED_QUERIES
from sqlalchemy import Boolean, Column, Integer, String, Text


class SavedQuery(Base, Auditable):
    """Model for storing saved Cypher queries."""

    __tablename__ = TABLE_SAVED_QUERIES

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    query = Column(Text, nullable=False)
    category = Column(String(50), nullable=False, index=True)
    is_example = Column(Boolean, default=False, nullable=False, index=True)

    def __repr__(self):
        return f"<SavedQuery(id={self.id}, name={self.name}, category={self.category}, is_example={self.is_example})>"
