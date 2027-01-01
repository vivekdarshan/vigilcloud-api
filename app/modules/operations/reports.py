"""Reports for people outside the security team, and spreadsheet downloads."""

import csv
import io
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Response
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on

from app.core.audit import audit
from app.core.context import RequestContext, require
from app.core.schemas import AccountEnvironment, ApiModel, Severity, SeverityCounts
from app.models import CloudAccount, CloudResource, ScanJob, SecurityFinding, Tenant
from app.modules.compliance.router import ComplianceControl, get_compliance
from app.modules.security.dashboard import (
    DashboardSummary,
    TrendPoint,
    dashboard_summary,
    dashboard_trend,
)
from app.modules.security.findings import SEVERITY_RANK
from app.modules.security.posture import OPEN_STATUSES
from app.scanning.rules import RULES_BY_ID

router = APIRouter(tags=["Reports"])

PERIOD_DAYS = 30
TOP_ISSUES = 10
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "informational")


class ReportIssue(ApiModel):
    """Open findings of the same kind, which usually share one fix."""

    rule_id: str
    title: str
    severity: Severity = Field(description="The worst among them")
    findings: int
    findings_at_severity: int = Field(description="How many are as bad as the worst")
    accounts: int
    why_it_matters: str
    fix_summary: str
    effort: Literal["minutes", "hours", "days"] | None


class ReportAccount(ApiModel):
    id: UUID
    name: str
    provider_account_id: str
    environment: AccountEnvironment
    open_findings: SeverityCounts
    last_scan_at: datetime | None
    # Anything but "complete" means the report may be missing something
    coverage: Literal["complete", "partial", "failed", "not_scanned", "connection_lost"]


class ReportCompliance(ApiModel):
    framework: str
    passed: int
    failed: int
    not_assessed: int
    manual: int


class SummaryReport(ApiModel):
    organization: str
    generated_at: datetime
    generated_by: str
    period_days: int
    overview: DashboardSummary
    trend: list[TrendPoint]
    new_findings: int = Field(description="First seen in the period, fixed since or not")
    closed_findings: int = Field(
        description="Closed in the period: fixed, or the resource was removed"
    )
    suppressed_findings: int = Field(description="Accepted by your team, so not counted as open")
    top_issues: list[ReportIssue] = Field(description="Worst first, then the most findings")
    total_issues: int
    accounts: list[ReportAccount]
    compliance: ReportCompliance


def _issues(ctx: RequestContext) -> list[ReportIssue]:
    worst = func.min(SEVERITY_RANK)
    count = func.count()
    rows = ctx.db.execute(
        select(
            SecurityFinding.policy_id,
            worst,
            count,
            func.count(SecurityFinding.cloud_account_id.distinct()),
            func.min(SecurityFinding.title),
            *(count.filter(SEVERITY_RANK == rank) for rank in range(len(SEVERITIES))),
        )
        .where(SecurityFinding.status.in_(OPEN_STATUSES))
        .group_by(SecurityFinding.policy_id)
        .order_by(worst, count.desc(), SecurityFinding.policy_id)
    )
    issues = []
    for policy_id, rank, findings, accounts, title, *by_severity in rows:
        rule = RULES_BY_ID.get(policy_id)
        issues.append(
            ReportIssue(
                rule_id=policy_id,
                title=rule.title if rule else title,
                severity=SEVERITIES[rank],
                findings=findings,
                findings_at_severity=by_severity[rank],
                accounts=accounts,
                why_it_matters=rule.why_it_matters if rule else "",
                fix_summary=rule.fix_summary if rule else "This check has been retired.",
                effort=rule.effort if rule else None,
            )
        )
    return issues


def _coverage(account: CloudAccount, last_scan: str | None) -> str:
    if account.status == "error":
        return "connection_lost"
    if last_scan == "failed":
        return "failed"
    if account.last_scan_at is None:
        return "not_scanned"
    return "partial" if last_scan == "partial" else "complete"


def _accounts(ctx: RequestContext) -> list[ReportAccount]:
    counts: dict[UUID, dict[str, int]] = {}
    for account_id, severity, count in ctx.db.execute(
        select(SecurityFinding.cloud_account_id, SecurityFinding.severity, func.count())
        .where(SecurityFinding.status.in_(OPEN_STATUSES))
        .group_by(SecurityFinding.cloud_account_id, SecurityFinding.severity)
    ):
        counts.setdefault(account_id, {})[severity] = count
    # The latest finished scan of each account
    last_scans: dict[UUID, str] = {
        account_id: status
        for account_id, status in ctx.db.execute(
            select(ScanJob.cloud_account_id, ScanJob.status)
            .ext(distinct_on(ScanJob.cloud_account_id))
            .where(ScanJob.status.in_(("succeeded", "partial", "failed")))
            .order_by(ScanJob.cloud_account_id, ScanJob.finished_at.desc())
        )
    }
    return [
        ReportAccount(
            id=a.id,
            name=a.name,
            provider_account_id=a.provider_account_id,
            environment=a.environment,
            open_findings=SeverityCounts(**counts.get(a.id, {})),
            last_scan_at=a.last_scan_at,
            coverage=_coverage(a, last_scans.get(a.id)),
        )
        for a in ctx.db.scalars(select(CloudAccount).order_by(CloudAccount.name, CloudAccount.id))
    ]


@router.get("/reports/summary")
def get_summary_report(
    ctx: Annotated[RequestContext, Depends(require("dashboard:read"))],
) -> SummaryReport:
    """Where things stand now, and what changed in the last 30 days."""
    now = datetime.now(UTC)
    since = now - timedelta(days=PERIOD_DAYS)
    new, closed, suppressed = ctx.db.execute(
        select(
            func.count().filter(SecurityFinding.first_seen_at >= since),
            func.count().filter(
                SecurityFinding.status == "resolved", SecurityFinding.resolved_at >= since
            ),
            func.count().filter(SecurityFinding.status == "suppressed"),
        ).select_from(SecurityFinding)
    ).one()
    framework = get_compliance(ctx)
    statuses = [c.status for c in framework.controls]
    issues = _issues(ctx)
    return SummaryReport(
        organization=ctx.db.get_one(Tenant, ctx.tenant_id).name,
        generated_at=now,
        generated_by=ctx.user_name,
        period_days=PERIOD_DAYS,
        overview=dashboard_summary(ctx),
        trend=dashboard_trend(ctx),
        new_findings=new,
        closed_findings=closed,
        suppressed_findings=suppressed,
        top_issues=issues[:TOP_ISSUES],
        total_issues=len(issues),
        accounts=_accounts(ctx),
        compliance=ReportCompliance(
            framework=f"{framework.name} {framework.version}",
            passed=statuses.count("pass"),
            failed=statuses.count("fail"),
            not_assessed=statuses.count("not_assessed"),
            manual=statuses.count("manual"),
        ),
    )


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    # A spreadsheet would run a resource called =HYPERLINK(...) as a formula
    return f"'{text}" if text.lstrip().startswith(("=", "+", "-", "@")) else text


def _time(value: datetime | None) -> str:
    return f"{value.astimezone(UTC):%Y-%m-%d %H:%M}" if value else ""


def _csv(
    ctx: RequestContext, name: str, header: Sequence[str], rows: Iterable[Sequence[object]]
) -> Response:
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(header)
    writer.writerows([_cell(v) for v in row] for row in rows)
    audit(ctx, "report.downloaded", "report", name=name)
    ctx.db.commit()
    # Without the byte order mark, Excel misreads names that aren't plain English
    return Response(out.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8")


CSV_RESPONSE = {200: {"content": {"text/csv": {"schema": {"type": "string"}}}}}


@router.get("/reports/findings.csv", response_class=Response, responses=CSV_RESPONSE)
def download_findings(
    ctx: Annotated[RequestContext, Depends(require("findings:read"))],
) -> Response:
    """Every finding that isn't resolved, worst first. Suppressed ones are included."""
    rows = ctx.db.execute(
        select(
            SecurityFinding,
            CloudResource.name,
            CloudResource.provider_resource_id,
            CloudResource.resource_type,
            CloudResource.region,
            CloudAccount.name,
            CloudAccount.provider_account_id,
        )
        .join(CloudResource, CloudResource.id == SecurityFinding.resource_id)
        .join(CloudAccount, CloudAccount.id == SecurityFinding.cloud_account_id)
        .where(SecurityFinding.status != "resolved")
        .order_by(SEVERITY_RANK, SecurityFinding.first_seen_at.desc(), SecurityFinding.id)
    )

    def lines():
        for f, resource, resource_id, resource_type, region, account, account_number in rows:
            rule = RULES_BY_ID.get(f.policy_id)
            yield (
                f.severity.capitalize(),
                f.status.replace("_", " ").capitalize(),
                f.title,
                f.description,
                resource,
                resource_id,
                resource_type,
                region,
                # Alone, Excel would turn the number into 1.23457E+11
                f"{account} ({account_number})",
                ", ".join(f.compliance_refs),
                rule.fix_summary if rule else "",
                _time(f.first_seen_at),
                _time(f.last_seen_at),
                f.id,
            )

    header = (
        *("Severity", "Status", "Title", "Description", "Resource", "Resource ID"),
        *("Resource type", "Region", "Account", "Controls", "How to fix"),
        *("First seen (UTC)", "Last seen (UTC)", "Finding ID"),
    )
    return _csv(ctx, "Findings", header, lines())


CONTROL_STATUS = {
    "pass": "Passed",
    "fail": "Failed",
    "manual": "Manual review",
    "not_assessed": "Not assessed",
}


@router.get("/reports/compliance.csv", response_class=Response, responses=CSV_RESPONSE)
def download_compliance(
    ctx: Annotated[RequestContext, Depends(require("compliance:read"))],
) -> Response:
    """One row for each CIS AWS control."""
    framework = get_compliance(ctx)
    sections = {s.id: f"{s.id}. {s.title}" for s in framework.sections}
    total = ctx.db.scalar(select(func.count()).select_from(CloudAccount))

    def line(c: ComplianceControl) -> tuple[object, ...]:
        return (
            f"CIS AWS {c.control_id}",  # Excel would read 1.10 as 1.1
            c.title,
            sections[c.section_id],
            c.level,
            CONTROL_STATUS[c.status],
            len(c.failing_finding_ids),
            len(c.exception_finding_ids),
            "" if c.assessment == "manual" else f"{len(c.assessed_account_ids)} of {total}",
            _time(framework.evaluated_at),
        )

    header = (
        *("Control", "Title", "Section", "Level", "Result", "Open findings"),
        *("Suppressed findings", "Accounts fully checked", "Last scan (UTC)"),
    )
    return _csv(ctx, "CIS compliance", header, (line(c) for c in framework.controls))
