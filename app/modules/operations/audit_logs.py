"""The audit log."""

from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select

from app.core.context import RequestContext, require
from app.core.db import count_rows
from app.core.schemas import ApiModel, Page, Paging
from app.models import AuditLog, CloudAccount, SecurityFinding, User

router = APIRouter(tags=["Audit log"])

AuditCategory = Literal["sign_in", "members", "accounts", "scans", "findings", "reports"]

# What the actions in each category start with
CATEGORIES: dict[AuditCategory, tuple[str, ...]] = {
    "sign_in": ("auth.",),
    "members": ("member.", "invitation.", "organization."),
    "accounts": ("cloud_account.", "aws."),
    "scans": ("scan.",),
    "findings": ("finding.",),
    "reports": ("report.",),
}

# Where to look up the current name of a target
NAMES = {
    "cloud_account": (CloudAccount.id, CloudAccount.name),
    "finding": (SecurityFinding.id, SecurityFinding.title),
    "member": (User.id, User.full_name),
}


class AuditLogOut(ApiModel):
    id: UUID
    actor_name: str
    action: str
    target_type: str | None
    target_id: str | None
    target_name: str | None
    # False once the target is gone, so there is nothing to link to
    target_exists: bool
    ip: str | None
    details: dict[str, Any]
    created_at: datetime


def _current_names(ctx: RequestContext, rows: Sequence[AuditLog]) -> dict[tuple[str, str], str]:
    wanted: dict[str, set[UUID]] = defaultdict(set)
    for row in rows:
        if row.target_type in NAMES and row.target_id:
            wanted[row.target_type].add(UUID(row.target_id))
    names = {}
    for target_type, ids in wanted.items():
        id_column, name_column = NAMES[target_type]
        for target_id, name in ctx.db.execute(
            select(id_column, name_column).where(id_column.in_(ids))
        ):
            names[target_type, str(target_id)] = name
    return names


def _recorded_name(row: AuditLog) -> str | None:
    """The name kept in the entry itself, for targets that are gone."""
    for key in ("name", "email", "awsAccountId"):
        if row.details.get(key):
            return str(row.details[key])
    return row.target_id if row.target_type == "aws_account" else None


@router.get("/audit-logs")
def list_audit_logs(
    ctx: Annotated[RequestContext, Depends(require("audit:read"))],
    page: Paging,
    category: AuditCategory | None = None,
    actor: Annotated[
        str | None, Query(max_length=200, description="Part of the name of who did it")
    ] = None,
    days: Annotated[int | None, Query(ge=1, le=3650, description="Only the last N days")] = None,
) -> Page[AuditLogOut]:
    """Newest first."""
    query = select(AuditLog)
    if category:
        query = query.where(
            or_(*(AuditLog.action.startswith(p, autoescape=True) for p in CATEGORIES[category]))
        )
    if actor and actor.strip():
        query = query.where(AuditLog.actor_name.icontains(actor.strip(), autoescape=True))
    if days:
        query = query.where(AuditLog.created_at >= func.now() - timedelta(days=days))
    rows = ctx.db.scalars(
        query.order_by(AuditLog.created_at.desc(), AuditLog.id)
        .limit(page.limit)
        .offset(page.offset)
    ).all()
    names = _current_names(ctx, rows)
    return Page(
        items=[
            AuditLogOut(
                id=r.id,
                actor_name=r.actor_name,
                action=r.action,
                target_type=r.target_type,
                target_id=r.target_id,
                target_name=names.get((r.target_type or "", r.target_id or ""))
                or _recorded_name(r),
                target_exists=(r.target_type, r.target_id) in names,
                ip=r.ip,
                details=r.details,
                created_at=r.created_at,
            )
            for r in rows
        ],
        total=count_rows(ctx.db, query.with_only_columns(AuditLog.id)),
        limit=page.limit,
        offset=page.offset,
    )
