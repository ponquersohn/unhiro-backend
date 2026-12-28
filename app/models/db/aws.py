from sqlalchemy import Column, DateTime, ForeignKey, Integer, Text
from sqlalchemy.dialects.postgresql import JSONB

from app.db.postgres import Base


class AWSCoverage(Base):
    """What was read of one account, region and dataset, and what stood in the way."""

    __tablename__ = "aws_coverage"
    platform_id = Column(Integer, ForeignKey("platforms.id", ondelete="CASCADE"), primary_key=True)
    account_id = Column(Text, primary_key=True)
    region = Column(Text, primary_key=True)
    dataset = Column(Text, primary_key=True)
    scan = Column(Text, nullable=False)
    state = Column(Text, nullable=False)
    missing = Column(Text)
    issues = Column(JSONB)
    item_count = Column(Integer)
    updated_at = Column(DateTime(timezone=True))
    last_success = Column(DateTime(timezone=True))
