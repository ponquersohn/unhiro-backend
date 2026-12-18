from sqlalchemy import Column, DateTime, ForeignKey, Integer, Text

from app.db.postgres import Base


class Coverage(Base):
    __tablename__ = "azure_coverage"
    platform_id = Column(
        Integer, ForeignKey("platforms.id", ondelete="CASCADE"), primary_key=True
    )
    subscription = Column(Text, primary_key=True)
    dataset = Column(Text, primary_key=True)
    scan = Column(Text, nullable=False)
    state = Column(Text, nullable=False)
    last_success = Column(DateTime(timezone=True))
    item_count = Column(Integer)
