"""Scan jobs: starting them and following their progress."""

from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as upsert

from app.core.audit import audit
from app.core.context import RequestContext, require
from app.core.errors import ApiError, not_found
from app.core.schemas import (
    ApiModel,
    Page,
    PageParams,
)
from app.models import (
    CloudAccount,
    ScanJob,
)
from app.scanning.progress import percent

router = APIRouter(tags=["Scans"])


CanRead = Annotated[RequestContext, Depends(require("accounts:read"))]
CanScan = Annotated[RequestContext, Depends(require("scans:run"))]


class ScanProgress(ApiModel):
    """Estimated from finished steps, not from time. Counts are null until known."""

    phase: Literal["queued", "connecting", "discovering", "evaluating", "saving", "finished"]
    percent: int = Field(ge=0, le=100)
    scopes_done: int | None = Field(description="Service and region lists read")
    scopes_total: int | None
    resources_discovered: int | None
    checks_evaluated: int | None
    checks_total: int | None
    findings_detected: int | None = Field(description="Checks that failed in this scan")
    updated_at: datetime | None
    stalled: bool = Field(
        description="The worker stopped reporting. Another one resumes it when its lease ends."
    )


class ScanRunOut(ApiModel):
    id: UUID
    account_id: UUID
    trigger: Literal["scheduled", "manual"]
    status: Literal["queued", "running", "succeeded", "partial", "failed"]
    started_at: datetime = Field(description="When it was queued, until a worker starts it")
    finished_at: datetime | None
    assets_scanned: int | None
    findings_found: int | None
    error: str | None
    progress: ScanProgress


def _progress(run: ScanJob) -> ScanProgress:
    state = dict(run.progress or {})
    finished = run.status not in ("queued", "running")
    if run.status == "queued":
        state = {"phase": "queued"}
    elif finished:
        state["phase"] = "finished"
        if run.resources_scanned is not None:
            state["resources"] = run.resources_scanned
    stalled = (
        run.status == "running"
        and run.lease_expires_at is not None
        and run.lease_expires_at < datetime.now(UTC)
    )
    return ScanProgress(
        phase=state.get("phase", "connecting"),
        percent=100 if finished else percent(state),
        scopes_done=state.get("scopesDone"),
        scopes_total=state.get("scopesTotal"),
        resources_discovered=state.get("resources"),
        checks_evaluated=state.get("checksDone"),
        checks_total=state.get("checksTotal"),
        findings_detected=state.get("findings"),
        updated_at=run.progress_updated_at,
        stalled=stalled,
    )


def _scan_out(run: ScanJob) -> ScanRunOut:
    return ScanRunOut(
        id=run.id,
        account_id=run.cloud_account_id,
        trigger=run.trigger,
        status=run.status,
        started_at=run.started_at or run.queued_at,
        finished_at=run.finished_at,
        assets_scanned=run.resources_scanned,
        findings_found=run.findings_found,
        error=run.error,
        progress=_progress(run),
    )


def _queue_scan(ctx: RequestContext, account_id: UUID) -> ScanJob:
    """Queue a scan, or return the one already in progress."""
    for _ in range(3):
        new_id = ctx.db.scalar(
            upsert(ScanJob)
            .values(
                tenant_id=ctx.tenant_id,
                cloud_account_id=account_id,
                trigger="manual",
                requested_by=ctx.user_id,
            )
            .on_conflict_do_nothing()
            .returning(ScanJob.id)
        )
        if new_id:
            audit(ctx, "scan.requested", "cloud_account", account_id, scanId=str(new_id))
            return ctx.db.get_one(ScanJob, new_id)
        active = ctx.db.scalar(
            select(ScanJob).where(
                ScanJob.cloud_account_id == account_id,
                ScanJob.status.in_(("queued", "running")),
            )
        )
        if active:
            return active
        # It finished between the two queries, so try again
    raise ApiError(409, "scan_conflict", "Couldn't start the scan. Try again.")


@router.get("/cloud-accounts/{account_id}/scans")
def list_account_scans(
    account_id: UUID, ctx: CanRead, page: Annotated[PageParams, Depends()]
) -> Page[ScanRunOut]:
    if ctx.db.get(CloudAccount, account_id) is None:
        raise not_found("Account")
    where = ScanJob.cloud_account_id == account_id
    total = ctx.db.scalar(select(func.count()).select_from(ScanJob).where(where))
    rows = ctx.db.scalars(
        select(ScanJob)
        .where(where)
        .order_by(ScanJob.queued_at.desc(), ScanJob.id)
        .limit(page.limit)
        .offset(page.offset)
    )
    return Page(
        items=[_scan_out(r) for r in rows], total=total, limit=page.limit, offset=page.offset
    )


@router.post("/cloud-accounts/{account_id}/scans", status_code=202)
def start_account_scan(account_id: UUID, ctx: CanScan) -> ScanRunOut:
    """Queue a scan. A background worker runs it."""
    account = ctx.db.get(CloudAccount, account_id)
    if account is None:
        raise not_found("Account")
    if account.status != "connected":
        raise ApiError(409, "not_connected", "Fix the account's connection before scanning it.")
    run = _queue_scan(ctx, account_id)
    ctx.db.commit()
    return _scan_out(run)


@router.get("/scans")
def list_scans(
    ctx: CanRead,
    page: Annotated[PageParams, Depends()],
    active: Annotated[bool, Query(description="Only queued and running scans")] = False,
) -> Page[ScanRunOut]:
    """Scans across every account, newest first. Poll this for progress."""
    query = select(ScanJob)
    if active:
        query = query.where(ScanJob.status.in_(("queued", "running")))
    total = ctx.db.scalar(select(func.count()).select_from(query.subquery()))
    rows = ctx.db.scalars(
        query.order_by(ScanJob.queued_at.desc(), ScanJob.id).limit(page.limit).offset(page.offset)
    )
    return Page(
        items=[_scan_out(r) for r in rows], total=total, limit=page.limit, offset=page.offset
    )


@router.get("/scans/{scan_id}")
def get_scan(scan_id: UUID, ctx: CanRead) -> ScanRunOut:
    """The job-status API: a scan's state and live progress."""
    run = ctx.db.get(ScanJob, scan_id)
    if run is None:
        raise not_found("Scan")
    return _scan_out(run)


@router.post("/scans", status_code=202)
def start_all_scans(ctx: CanScan) -> list[ScanRunOut]:
    """Queue a scan of every connected account."""
    ids = ctx.db.scalars(
        select(CloudAccount.id).where(CloudAccount.status == "connected").order_by(CloudAccount.id)
    ).all()
    runs = [_queue_scan(ctx, account_id) for account_id in ids]
    ctx.db.commit()
    return [_scan_out(r) for r in runs]
