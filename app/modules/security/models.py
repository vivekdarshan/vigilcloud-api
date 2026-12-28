"""Tables in the security schema."""

from datetime import date, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Mapped, mapped_column

from app.core.orm import Base, db_now, new_id


class CheckResult(Base):
    __tablename__ = "check_results"
    __table_args__ = {"schema": "security"}
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID]
    resource_id: Mapped[UUID] = mapped_column(primary_key=True)
    policy_id: Mapped[str] = mapped_column(primary_key=True)
    status: Mapped[str]
    reason: Mapped[str]
    evidence: Mapped[dict[str, Any]]
    controls: Mapped[dict[str, Any]]
    evaluated_at: Mapped[datetime]


class SecurityFinding(Base):
    __tablename__ = "security_findings"
    __table_args__ = {"schema": "security"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID]
    resource_id: Mapped[UUID]
    policy_id: Mapped[str]
    title: Mapped[str]
    description: Mapped[str]
    severity: Mapped[str]
    status: Mapped[str]
    category: Mapped[str]
    exposure: Mapped[str]
    evidence: Mapped[dict[str, Any]]
    compliance_refs: Mapped[list[str]]
    cli_command: Mapped[str | None]
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    resolved_at: Mapped[datetime | None]


class FindingEvent(Base):
    __tablename__ = "finding_events"
    __table_args__ = {"schema": "security"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    finding_id: Mapped[UUID]
    type: Mapped[str]
    actor_id: Mapped[UUID | None]
    actor_name: Mapped[str]
    status: Mapped[str | None]
    reason: Mapped[str | None]
    note: Mapped[str | None]
    created_at: Mapped[datetime] = db_now()


class PostureSnapshot(Base):
    __tablename__ = "posture_snapshots"
    __table_args__ = {"schema": "security"}
    tenant_id: Mapped[UUID] = mapped_column(primary_key=True)
    day: Mapped[date] = mapped_column(primary_key=True)
    score: Mapped[int]
    critical: Mapped[int]
    high: Mapped[int]
    medium: Mapped[int]
    low: Mapped[int]
    informational: Mapped[int]


class SecurityPolicy(Base):
    __tablename__ = "security_policies"
    __table_args__ = {"schema": "security"}
    id: Mapped[str] = mapped_column(primary_key=True)
    provider: Mapped[str]
    title: Mapped[str]
    category: Mapped[str]
    resource_type: Mapped[str]
    enabled: Mapped[bool]
    current_version: Mapped[int]
    created_at: Mapped[datetime] = db_now()
    updated_at: Mapped[datetime] = db_now()


class PolicyVersion(Base):
    __tablename__ = "policy_versions"
    __table_args__ = {"schema": "security"}
    policy_id: Mapped[str] = mapped_column(primary_key=True)
    version: Mapped[int] = mapped_column(primary_key=True)
    content: Mapped[dict[str, Any]]
    content_hash: Mapped[str]
    created_at: Mapped[datetime] = db_now()


class FindingEvidence(Base):
    """The evidence for a finding, added each time it changes."""

    __tablename__ = "finding_evidence"
    __table_args__ = {"schema": "security"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    finding_id: Mapped[UUID]
    scan_job_id: Mapped[UUID | None]
    evidence: Mapped[dict[str, Any]]
    observed_at: Mapped[datetime]


class RiskAssessment(Base):
    """Phase 2: nothing writes these yet."""

    __tablename__ = "risk_assessments"
    __table_args__ = {"schema": "security"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    finding_id: Mapped[UUID]
    score: Mapped[Decimal]
    factors: Mapped[dict[str, Any]]
    model_version: Mapped[str]
    assessed_at: Mapped[datetime] = db_now()


class ResourceRelationship(Base):
    """Phase 2: nothing writes these yet."""

    __tablename__ = "resource_relationships"
    __table_args__ = {"schema": "security"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    source_resource_id: Mapped[UUID]
    target_resource_id: Mapped[UUID]
    type: Mapped[str]
    attributes: Mapped[dict[str, Any]]
    first_seen_at: Mapped[datetime] = db_now()
    last_seen_at: Mapped[datetime] = db_now()
