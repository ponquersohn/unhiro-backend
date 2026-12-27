from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.postgres import Base
from app.models.db.table_names import TABLE_PLATFORMS


class AIFeature(Base):
    __tablename__ = "ai_features"

    feature: Mapped[str] = mapped_column(String(50), primary_key=True)
    platform_id: Mapped[int] = mapped_column(ForeignKey(f"{TABLE_PLATFORMS}.id", ondelete="CASCADE"))
    model_id: Mapped[str] = mapped_column(String(200))
