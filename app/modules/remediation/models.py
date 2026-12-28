"""Tables in the remediation schema."""

from datetime import datetime
from uuid import UUID

from sqlalchemy.orm import Mapped

from app.core.orm import Base, db_now, new_id


class RemediationPlan(Base):
    __tablename__ = "remediation_plans"
    __table_args__ = {"schema": "remediation"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    finding_id: Mapped[UUID]
    status: Mapped[str]
    source: Mapped[str]
    summary: Mapped[str]
    requested_by: Mapped[UUID]
    requested_by_name: Mapped[str]
    requested_at: Mapped[datetime] = db_now()
    finished_at: Mapped[datetime | None]


class RemediationTask(Base):
    __tablename__ = "remediation_tasks"
    __table_args__ = {"schema": "remediation"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    plan_id: Mapped[UUID]
    position: Mapped[int]
    kind: Mapped[str]
    title: Mapped[str]
    content: Mapped[str | None]
    status: Mapped[str]
    result: Mapped[str | None]
    finished_at: Mapped[datetime | None]


class RemediationApproval(Base):
    __tablename__ = "remediation_approvals"
    __table_args__ = {"schema": "remediation"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    plan_id: Mapped[UUID]
    decision: Mapped[str]
    decided_by: Mapped[UUID]
    decided_by_name: Mapped[str]
    comment: Mapped[str | None]
    decided_at: Mapped[datetime] = db_now()
