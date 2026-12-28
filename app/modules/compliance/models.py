"""Tables in the compliance schema."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Mapped, mapped_column

from app.core.orm import Base, db_now, new_id


class Framework(Base):
    __tablename__ = "frameworks"
    __table_args__ = {"schema": "compliance"}
    id: Mapped[str] = mapped_column(primary_key=True)
    provider: Mapped[str]
    name: Mapped[str]
    version: Mapped[str]
    sections: Mapped[list[dict[str, Any]]]


class Control(Base):
    __tablename__ = "controls"
    __table_args__ = {"schema": "compliance"}
    framework_id: Mapped[str] = mapped_column(primary_key=True)
    control_id: Mapped[str] = mapped_column(primary_key=True)
    position: Mapped[int]
    section_id: Mapped[str]
    title: Mapped[str]
    description: Mapped[str]
    level: Mapped[int]
    assessment: Mapped[str]


class PolicyControl(Base):
    __tablename__ = "policy_controls"
    __table_args__ = {"schema": "compliance"}
    policy_id: Mapped[str] = mapped_column(primary_key=True)
    framework_id: Mapped[str] = mapped_column(primary_key=True)
    control_id: Mapped[str] = mapped_column(primary_key=True)


class Assessment(Base):
    """Phase 2: nothing writes these yet."""

    __tablename__ = "assessments"
    __table_args__ = {"schema": "compliance"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID]
    framework_id: Mapped[str]
    control_id: Mapped[str]
    status: Mapped[str]
    assessed_at: Mapped[datetime] = db_now()
