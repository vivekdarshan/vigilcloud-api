"""Tables in the organization schema."""

from datetime import datetime
from uuid import UUID

from sqlalchemy.orm import Mapped

from app.core.orm import Base, db_now, new_id


class Tenant(Base):
    __tablename__ = "tenants"
    __table_args__ = {"schema": "organization"}
    id: Mapped[UUID] = new_id()
    name: Mapped[str]
    require_second_approver: Mapped[bool]
    created_at: Mapped[datetime] = db_now()


class Subscription(Base):
    __tablename__ = "subscriptions"
    __table_args__ = {"schema": "organization"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    plan: Mapped[str]
    status: Mapped[str]
    max_cloud_accounts: Mapped[int | None]
    trial_ends_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = db_now()
