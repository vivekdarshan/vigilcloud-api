"""Tables in the operations schema."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Mapped, mapped_column

from app.core.orm import Base, db_now, new_id


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    __table_args__ = {"schema": "operations"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID]
    trigger: Mapped[str]
    status: Mapped[str] = mapped_column(default="queued")
    requested_by: Mapped[UUID | None]
    queued_at: Mapped[datetime] = db_now()
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    resources_scanned: Mapped[int | None]
    findings_found: Mapped[int | None]
    error: Mapped[str | None]
    attempts: Mapped[int] = mapped_column(default=0)
    locked_by: Mapped[str | None]
    lease_expires_at: Mapped[datetime | None]
    progress: Mapped[dict[str, Any] | None]
    progress_updated_at: Mapped[datetime | None]


class Notification(Base):
    __tablename__ = "notifications"
    __table_args__ = {"schema": "operations"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    type: Mapped[str]
    severity: Mapped[str | None]
    title: Mapped[str]
    message: Mapped[str]
    finding_id: Mapped[UUID | None]
    cloud_account_id: Mapped[UUID | None]
    created_at: Mapped[datetime] = db_now()


class NotificationRead(Base):
    __tablename__ = "notification_reads"
    __table_args__ = {"schema": "operations"}
    tenant_id: Mapped[UUID]
    notification_id: Mapped[UUID] = mapped_column(primary_key=True)
    user_id: Mapped[UUID] = mapped_column(primary_key=True)
    read_at: Mapped[datetime] = db_now()


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = {"schema": "operations"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    actor_id: Mapped[UUID | None]
    actor_name: Mapped[str]
    action: Mapped[str]
    target_type: Mapped[str | None]
    target_id: Mapped[str | None]
    ip: Mapped[str | None]
    details: Mapped[dict[str, Any]]
    created_at: Mapped[datetime] = db_now()
