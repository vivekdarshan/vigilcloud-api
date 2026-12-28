"""The security dashboard: posture score, totals and trend."""

from datetime import UTC, date, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import Field
from sqlalchemy import func, select

from app.core.context import RequestContext, require
from app.core.schemas import (
    ApiModel,
    SeverityCounts,
)
from app.models import (
    CloudAccount,
    CloudResource,
    PostureSnapshot,
)
from app.modules.security.posture import PUBLIC, open_counts, score

router = APIRouter(tags=["Dashboard"])

TREND_DAYS = 30


class DashboardSummary(ApiModel):
    score: int | None = Field(description="0-100. Null until the first scan finishes.")
    score_delta: int = Field(description="Change over up to 30 days")
    open_findings: SeverityCounts
    total_assets: int
    exposed_assets: int
    connected_accounts: int
    total_accounts: int
    last_scan_at: datetime | None


class TrendPoint(ApiModel):
    date: date
    critical: int
    high: int
    medium: int
    low: int


@router.get("/dashboard/summary")
def dashboard_summary(
    ctx: Annotated[RequestContext, Depends(require("dashboard:read"))],
) -> DashboardSummary:
    total, connected, last_scan = ctx.db.execute(
        select(
            func.count(),
            func.count().filter(CloudAccount.status == "connected"),
            func.max(CloudAccount.last_scan_at),
        ).select_from(CloudAccount)
    ).one()
    assets, exposed = ctx.db.execute(
        select(func.count(), func.count().filter(CloudResource.exposure.in_(PUBLIC)))
        .select_from(CloudResource)
        .where(CloudResource.lifecycle == "active")
    ).one()
    counts = open_counts(ctx.db)
    # With nothing scanned, 100 would look like a clean bill of health
    current = score(counts) if last_scan else None
    earlier = ctx.db.scalar(
        select(PostureSnapshot.score)
        .where(PostureSnapshot.day >= datetime.now(UTC).date() - timedelta(days=TREND_DAYS))
        .order_by(PostureSnapshot.day)
        .limit(1)
    )
    return DashboardSummary(
        score=current,
        score_delta=0 if current is None or earlier is None else current - earlier,
        open_findings=counts,
        total_assets=assets,
        exposed_assets=exposed,
        connected_accounts=connected,
        total_accounts=total,
        last_scan_at=last_scan,
    )


@router.get("/dashboard/trend")
def dashboard_trend(
    ctx: Annotated[RequestContext, Depends(require("dashboard:read"))],
) -> list[TrendPoint]:
    """Open findings per day, starting from the first scan. Up to 30 days."""
    today = datetime.now(UTC).date()
    start = today - timedelta(days=TREND_DAYS - 1)
    snapshots = {
        s.day: s
        for s in ctx.db.scalars(select(PostureSnapshot).where(PostureSnapshot.day >= start))
    }
    # Counts as they were when the chart starts
    latest = ctx.db.scalar(
        select(PostureSnapshot)
        .where(PostureSnapshot.day < start)
        .order_by(PostureSnapshot.day.desc())
        .limit(1)
    )
    points = []
    for offset in range(TREND_DAYS):
        day = start + timedelta(days=offset)
        latest = snapshots.get(day, latest)
        if latest is None:
            continue  # don't draw zeros for days before the first scan
        values = open_counts(ctx.db) if day == today else latest
        points.append(
            TrendPoint(
                date=day,
                critical=values.critical,
                high=values.high,
                medium=values.medium,
                low=values.low,
            )
        )
    return points
