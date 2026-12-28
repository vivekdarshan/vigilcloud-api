"""Security findings and their triage."""

from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import Field, StringConstraints, model_validator
from sqlalchemy import Select, any_, case, literal, select

from app.core.audit import audit
from app.core.context import RequestContext, require
from app.core.db import count_rows
from app.core.errors import ApiError, not_found
from app.core.schemas import (
    ApiInput,
    ApiModel,
    CloudProvider,
    Exposure,
    Page,
    Paging,
    Severity,
)
from app.models import (
    CloudAccount,
    CloudResource,
    FindingEvent,
    SecurityFinding,
)
from app.scanning.rules import RULES_BY_ID

router = APIRouter(tags=["Findings"])

FindingStatus = Literal["open", "in_progress", "resolved", "suppressed"]
# Worst first
SEVERITY_RANK = case(
    {"critical": 0, "high": 1, "medium": 2, "low": 3}, value=SecurityFinding.severity, else_=4
)
SuppressionReason = Literal["intentional", "accepted_risk", "false_positive"]


class RemediationGuidance(ApiModel):
    summary: str
    steps: list[str]
    automatable: bool = Field(description="Always false: the platform only has read access")
    effort: Literal["minutes", "hours", "days"] | None
    cli_command: str | None


class FindingRisk(ApiModel):
    why_it_matters: str
    attack_scenario: str
    impacts: list[
        Literal[
            "data_exposure",
            "account_takeover",
            "service_disruption",
            "data_loss",
            "lateral_movement",
            "audit_gap",
        ]
    ]
    exploitability: Literal["easy", "moderate", "hard"]


class FindingEventOut(ApiModel):
    at: datetime
    by: str
    # resolved_by_scan: the problem is gone. resource_removed: the resource is.
    type: Literal["detected", "status_changed", "resolved_by_scan", "resource_removed"]
    status: FindingStatus | None
    reason: SuppressionReason | None
    note: str | None


class FindingOut(ApiModel):
    id: UUID
    rule_id: str
    title: str
    description: str
    severity: Severity
    status: FindingStatus
    category: Literal["misconfiguration", "exposure", "identity", "encryption", "logging"]
    exposure: Exposure
    evidence: dict[str, Any] = Field(description="The settings this result is based on")
    provider: CloudProvider
    account_id: UUID
    asset_id: UUID
    resource_name: str
    resource_type: str
    region: str
    compliance_refs: list[str]
    first_seen_at: datetime
    last_seen_at: datetime
    remediation: RemediationGuidance
    risk: FindingRisk
    history: list[FindingEventOut] = Field(description="Oldest first")


class UpdateFindingStatusInput(ApiInput):
    status: Literal["open", "in_progress", "suppressed"]
    reason: SuppressionReason | None = None
    note: Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000)] | None = None

    @model_validator(mode="after")
    def check_reason(self):
        if self.status == "suppressed" and self.reason is None:
            raise ValueError("Choose a reason for suppressing this finding.")
        if self.status != "suppressed":
            self.reason = None
        return self


def _findings_query() -> Select:
    return (
        select(SecurityFinding, CloudResource, CloudAccount.provider)
        .join(CloudResource, CloudResource.id == SecurityFinding.resource_id)
        .join(CloudAccount, CloudAccount.id == SecurityFinding.cloud_account_id)
    )


def _findings_out(ctx: RequestContext, rows: list) -> list[FindingOut]:
    history: dict[UUID, list[FindingEventOut]] = {}
    events = ctx.db.scalars(
        select(FindingEvent)
        .where(FindingEvent.finding_id.in_([f.id for f, _, _ in rows]))
        .order_by(FindingEvent.created_at, FindingEvent.id)
    )
    for e in events:
        history.setdefault(e.finding_id, []).append(
            FindingEventOut(
                at=e.created_at,
                by=e.actor_name,
                type=e.type,
                status=e.status,
                reason=e.reason,
                note=e.note,
            )
        )
    out = []
    for finding, asset, provider in rows:
        rule = RULES_BY_ID.get(finding.policy_id)
        out.append(
            FindingOut(
                id=finding.id,
                rule_id=finding.policy_id,
                title=finding.title,
                description=finding.description,
                severity=finding.severity,
                status=finding.status,
                category=finding.category,
                exposure=finding.exposure,
                evidence=finding.evidence,
                provider=provider,
                account_id=finding.cloud_account_id,
                asset_id=finding.resource_id,
                resource_name=asset.name,
                resource_type=asset.resource_type,
                region=asset.region,
                compliance_refs=finding.compliance_refs,
                first_seen_at=finding.first_seen_at,
                last_seen_at=finding.last_seen_at,
                remediation=RemediationGuidance(
                    summary=rule.fix_summary if rule else "This check has been retired.",
                    steps=list(rule.fix_steps) if rule else [],
                    automatable=False,
                    effort=rule.effort if rule else None,
                    cli_command=finding.cli_command,
                ),
                risk=FindingRisk(
                    why_it_matters=rule.why_it_matters if rule else "",
                    attack_scenario=rule.attack_scenario if rule else "",
                    impacts=list(rule.impacts) if rule else [],
                    exploitability=rule.exploitability if rule else "hard",
                ),
                history=history.get(finding.id, []),
            )
        )
    return out


@router.get("/findings")
def list_findings(
    ctx: Annotated[RequestContext, Depends(require("findings:read"))],
    page: Paging,
    account_id: Annotated[UUID | None, Query(alias="accountId")] = None,
    asset_id: Annotated[UUID | None, Query(alias="assetId")] = None,
    severity: Severity | None = None,
    status: Annotated[list[FindingStatus] | None, Query(description="Any of these")] = None,
    search: Annotated[
        str | None, Query(max_length=200, description="Part of a title, or a resource name or ID")
    ] = None,
    control: Annotated[
        str | None,
        Query(pattern=r"^\d+(\.\d+)+$", max_length=20, description="A CIS AWS control, like 5.2"),
    ] = None,
) -> Page[FindingOut]:
    """Worst first, then newest."""
    query = _findings_query()
    if account_id:
        query = query.where(SecurityFinding.cloud_account_id == account_id)
    if asset_id:
        query = query.where(SecurityFinding.resource_id == asset_id)
    if severity:
        query = query.where(SecurityFinding.severity == severity)
    if status:
        query = query.where(SecurityFinding.status.in_(status))
    if control:
        query = query.where(literal(f"CIS AWS {control}") == any_(SecurityFinding.compliance_refs))
    if search and search.strip():
        term = search.strip()
        query = query.where(
            SecurityFinding.title.icontains(term, autoescape=True)
            | CloudResource.name.icontains(term, autoescape=True)
            | CloudResource.provider_resource_id.icontains(term, autoescape=True)
        )
    rows = ctx.db.execute(
        query.order_by(SEVERITY_RANK, SecurityFinding.first_seen_at.desc(), SecurityFinding.id)
        .limit(page.limit)
        .offset(page.offset)
    ).all()
    return Page(
        items=_findings_out(ctx, rows),
        total=count_rows(ctx.db, query.with_only_columns(SecurityFinding.id)),
        limit=page.limit,
        offset=page.offset,
    )


def _load_finding(ctx: RequestContext, finding_id: UUID) -> FindingOut:
    row = ctx.db.execute(_findings_query().where(SecurityFinding.id == finding_id)).one_or_none()
    if row is None:
        raise not_found("Finding")
    return _findings_out(ctx, [row])[0]


@router.get("/findings/{finding_id}")
def get_finding(
    finding_id: UUID, ctx: Annotated[RequestContext, Depends(require("findings:read"))]
) -> FindingOut:
    return _load_finding(ctx, finding_id)


@router.patch("/findings/{finding_id}/status")
def update_finding_status(
    finding_id: UUID,
    body: UpdateFindingStatusInput,
    ctx: Annotated[RequestContext, Depends(require("findings:manage"))],
) -> FindingOut:
    """Only a scan can resolve a finding, once it sees the problem is gone."""
    finding = ctx.db.scalar(
        select(SecurityFinding).where(SecurityFinding.id == finding_id).with_for_update()
    )
    if finding is None:
        raise not_found("Finding")
    if finding.status == "resolved":
        raise ApiError(
            409,
            "already_resolved",
            "This finding is resolved. It reopens automatically if a scan sees it again.",
        )
    before, finding.status = finding.status, body.status
    ctx.db.add(
        FindingEvent(
            tenant_id=ctx.tenant_id,
            finding_id=finding_id,
            type="status_changed",
            actor_id=ctx.user_id,
            actor_name=ctx.user_name,
            status=body.status,
            reason=body.reason,
            note=body.note or None,
            created_at=datetime.now(UTC),
        )
    )
    audit(
        ctx,
        "finding.status_changed",
        "finding",
        finding_id,
        before=before,
        after=body.status,
        reason=body.reason,
    )
    ctx.db.commit()
    return _load_finding(ctx, finding_id)
