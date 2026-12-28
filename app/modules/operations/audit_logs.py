"""The audit log."""

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import func, select

from app.core.context import RequestContext, require
from app.core.schemas import (
    ApiModel,
    Page,
    PageParams,
)
from app.models import (
    AuditLog,
)

router = APIRouter(tags=["Audit log"])


class AuditLogOut(ApiModel):
    id: UUID
    actor_name: str
    action: str
    target_type: str | None
    target_id: str | None
    ip: str | None
    details: dict[str, Any]
    created_at: datetime


@router.get("/audit-logs")
def list_audit_logs(
    ctx: Annotated[RequestContext, Depends(require("audit:read"))],
    page: Annotated[PageParams, Depends()],
) -> Page[AuditLogOut]:
    total = ctx.db.scalar(select(func.count()).select_from(AuditLog))
    rows = ctx.db.scalars(
        select(AuditLog)
        .order_by(AuditLog.created_at.desc(), AuditLog.id)
        .limit(page.limit)
        .offset(page.offset)
    )
    return Page(
        items=[AuditLogOut.model_validate(r) for r in rows],
        total=total,
        limit=page.limit,
        offset=page.offset,
    )
