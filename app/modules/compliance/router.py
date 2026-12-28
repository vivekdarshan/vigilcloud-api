"""Compliance results, worked out from the latest scans."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import Field
from sqlalchemy import select

from app.core.context import RequestContext, require
from app.core.schemas import (
    ApiModel,
)
from app.models import (
    CheckResult,
    CloudAccount,
    CloudResource,
    Control,
    DiscoveryScope,
    Framework,
    PolicyControl,
    SecurityFinding,
)
from app.scanning.rules import RULE_DEPENDENCIES, RULES_BY_ID

router = APIRouter(tags=["Compliance"])

# The only framework so far. The API takes a choice once there is a second.
FRAMEWORK_ID = "cis-aws-3.0.0"


class ComplianceSection(ApiModel):
    id: str
    title: str


class ComplianceControl(ApiModel):
    control_id: str
    title: str
    description: str
    section_id: str
    level: Literal[1, 2]
    assessment: Literal["automated", "manual"]
    # not_assessed: no check covers it yet, or its data couldn't be read in
    # every account. It is never counted as a pass.
    status: Literal["pass", "fail", "manual", "not_assessed"]
    failing_finding_ids: list[UUID]
    exception_finding_ids: list[UUID]
    assessed_account_ids: list[UUID] = Field(
        description="Accounts where every check for this control had the data it needed"
    )


class ComplianceFramework(ApiModel):
    id: str
    name: str
    version: str
    sections: list[ComplianceSection]
    controls: list[ComplianceControl]
    evaluated_at: datetime | None = Field(description="Null until the first scan finishes")


@router.get("/compliance")
def get_compliance(
    ctx: Annotated[RequestContext, Depends(require("compliance:read"))],
) -> ComplianceFramework:
    """CIS AWS Foundations Benchmark results, from the latest scan of each account."""
    accounts = ctx.db.execute(select(CloudAccount.id, CloudAccount.last_scan_at)).all()

    scopes: dict[tuple[UUID, str], bool] = {}
    for s in ctx.db.scalars(select(DiscoveryScope)):
        key = (s.cloud_account_id, s.resource_type)
        scopes[key] = scopes.get(key, True) and s.complete

    # (account, control) pairs where a check couldn't decide
    uncertain: set[tuple[UUID, str]] = set()
    for account_id, controls in ctx.db.execute(
        select(CheckResult.cloud_account_id, CheckResult.controls)
        .join(CloudResource, CloudResource.id == CheckResult.resource_id)
        .where(CloudResource.lifecycle == "active", CheckResult.status != "not_applicable")
    ):
        uncertain.update((account_id, c) for c, status in controls.items() if status == "unknown")

    failing: dict[str, list[UUID]] = {}
    exceptions: dict[str, list[UUID]] = {}
    for finding_id, status, refs in ctx.db.execute(
        select(SecurityFinding.id, SecurityFinding.status, SecurityFinding.compliance_refs)
        .where(SecurityFinding.status != "resolved")
        .order_by(SecurityFinding.id)
    ):
        target = exceptions if status == "suppressed" else failing
        for ref in refs:
            target.setdefault(ref.removeprefix("CIS AWS "), []).append(finding_id)

    framework = ctx.db.get_one(Framework, FRAMEWORK_ID)
    policies: dict[str, list[str]] = {}
    for control_id, policy_id in ctx.db.execute(
        select(PolicyControl.control_id, PolicyControl.policy_id).where(
            PolicyControl.framework_id == FRAMEWORK_ID
        )
    ):
        policies.setdefault(control_id, []).append(policy_id)

    controls = []
    for control in ctx.db.scalars(
        select(Control).where(Control.framework_id == FRAMEWORK_ID).order_by(Control.position)
    ):
        control_id = control.control_id
        rules = [RULES_BY_ID[p] for p in policies.get(control_id, []) if p in RULES_BY_ID]
        types = {t for r in rules for t in RULE_DEPENDENCIES[r.id]}
        assessed = [
            account_id
            for account_id, last_scan in accounts
            if rules
            and last_scan
            and all(scopes.get((account_id, t), False) for t in types)
            and (account_id, control_id) not in uncertain
        ]
        if control.assessment == "manual":
            status = "manual"
        elif control_id in failing:
            status = "fail"
        elif accounts and len(assessed) == len(accounts):
            status = "pass"
        else:
            status = "not_assessed"
        controls.append(
            ComplianceControl(
                control_id=control_id,
                title=control.title,
                description=control.description,
                section_id=control.section_id,
                level=control.level,
                assessment=control.assessment,
                status=status,
                failing_finding_ids=failing.get(control_id, []),
                exception_finding_ids=exceptions.get(control_id, []),
                assessed_account_ids=assessed,
            )
        )
    return ComplianceFramework(
        id=framework.id,
        name=framework.name,
        version=framework.version,
        sections=[ComplianceSection(**s) for s in framework.sections],
        controls=controls,
        evaluated_at=max((t for _, t in accounts if t), default=None),
    )
