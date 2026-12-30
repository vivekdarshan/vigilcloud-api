"""Alerts for people, with a read state for each person."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import Field
from sqlalchemy import and_, func, select
from sqlalchemy.dialects.postgresql import insert as upsert

from app.core.context import RequestContext, require
from app.core.schemas import (
    ApiInput,
    ApiModel,
    Page,
    Paging,
    Severity,
)
from app.models import (
    Notification,
    NotificationRead,
)

router = APIRouter(tags=["Alerts"])


class AlertOut(ApiModel):
    id: UUID
    type: Literal[
        "new_finding",
        "connection_failed",
        "scan_failed",
        "finding_resolved",
        "remediation_failed",
        "remediation_pending",
    ]
    severity: Severity | None
    title: str
    message: str
    created_at: datetime
    read: bool
    finding_id: UUID | None
    account_id: UUID | None


class MarkAlertsReadInput(ApiInput):
    ids: Annotated[list[UUID], Field(max_length=500)] | Literal["all"]


@router.get("/alerts")
def list_alerts(
    ctx: Annotated[RequestContext, Depends(require("alerts:read"))],
    page: Paging,
    unread: Annotated[bool, Query(description="Only alerts you haven't read")] = False,
) -> Page[AlertOut]:
    """Newest first. With `unread`, `total` is your number of unread alerts."""
    query = select(Notification, NotificationRead.notification_id.is_not(None)).outerjoin(
        NotificationRead,
        and_(
            NotificationRead.notification_id == Notification.id,
            NotificationRead.user_id == ctx.user_id,
        ),
    )
    if unread:
        query = query.where(NotificationRead.notification_id.is_(None))
    total = ctx.db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = ctx.db.execute(
        query.order_by(Notification.created_at.desc(), Notification.id)
        .limit(page.limit)
        .offset(page.offset)
    )
    items = [
        AlertOut(
            id=a.id,
            type=a.type,
            severity=a.severity,
            title=a.title,
            message=a.message,
            created_at=a.created_at,
            read=read,
            finding_id=a.finding_id,
            account_id=a.cloud_account_id,
        )
        for a, read in rows
    ]
    return Page(items=items, total=total, limit=page.limit, offset=page.offset)


@router.post("/alerts/read", status_code=204)
def mark_alerts_read(
    body: MarkAlertsReadInput, ctx: Annotated[RequestContext, Depends(require("alerts:read"))]
) -> None:
    """Mark alerts as read for you. It doesn't change them for your colleagues."""
    query = select(Notification.id)
    if body.ids != "all":
        query = query.where(Notification.id.in_(body.ids))
    ids = ctx.db.scalars(query).all()
    if ids:
        ctx.db.execute(
            upsert(NotificationRead.__table__).on_conflict_do_nothing(),
            [
                {"tenant_id": ctx.tenant_id, "notification_id": i, "user_id": ctx.user_id}
                for i in ids
            ],
        )
        ctx.db.commit()
