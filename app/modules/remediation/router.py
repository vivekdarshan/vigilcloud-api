"""Remediation plans. Read-only until Phase 4."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import Field
from sqlalchemy import func, select

from app.core.context import RequestContext, require
from app.core.schemas import (
    ApiModel,
    Page,
    Paging,
    Severity,
)
from app.models import (
    CloudResource,
    RemediationPlan,
    SecurityFinding,
    Tenant,
)

router = APIRouter(tags=["Remediation"])


class RemediationOut(ApiModel):
    id: UUID
    finding_id: UUID
    finding_title: str
    severity: Severity
    rule_id: str
    asset_id: UUID
    resource_name: str
    resource_type: str
    account_id: UUID
    region: str
    status: Literal[
        "pending_approval",
        "running",
        "verifying",
        "completed",
        "failed",
        "rejected",
        "cancelled",
        "rolled_back",
    ]
    requested_by: str
    requested_at: datetime


class RemediationSettings(ApiModel):
    require_second_approver: bool
    execution_available: bool = Field(
        description="False: the platform has read-only access and can't apply fixes"
    )


@router.get("/remediations")
def list_remediations(
    ctx: Annotated[RequestContext, Depends(require("remediations:read"))], page: Paging
) -> Page[RemediationOut]:
    """Always empty for now: automatic fixes need write access, which isn't requested yet."""
    query = (
        select(RemediationPlan, SecurityFinding, CloudResource)
        .join(SecurityFinding, SecurityFinding.id == RemediationPlan.finding_id)
        .join(CloudResource, CloudResource.id == SecurityFinding.resource_id)
    )
    rows = ctx.db.execute(
        query.order_by(RemediationPlan.requested_at.desc(), RemediationPlan.id)
        .limit(page.limit)
        .offset(page.offset)
    )
    items = [
        RemediationOut(
            id=r.id,
            finding_id=f.id,
            finding_title=f.title,
            severity=f.severity,
            rule_id=f.policy_id,
            asset_id=a.id,
            resource_name=a.name,
            resource_type=a.resource_type,
            account_id=f.cloud_account_id,
            region=a.region,
            status=r.status,
            requested_by=r.requested_by_name,
            requested_at=r.requested_at,
        )
        for r, f, a in rows
    ]
    total = ctx.db.scalar(select(func.count()).select_from(RemediationPlan)) or 0
    return Page(items=items, total=total, limit=page.limit, offset=page.offset)


@router.get("/remediations/settings")
def get_remediation_settings(
    ctx: Annotated[RequestContext, Depends(require("remediations:read"))],
) -> RemediationSettings:
    required = ctx.db.scalar(
        select(Tenant.require_second_approver).where(Tenant.id == ctx.tenant_id)
    )
    return RemediationSettings(require_second_approver=bool(required), execution_available=False)
