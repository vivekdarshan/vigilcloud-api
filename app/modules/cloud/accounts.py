"""Connecting cloud accounts, testing and changing them."""

import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from pydantic import Field, StringConstraints, model_validator
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.connectors.aws.connection import ConnectionTest, check_connection
from app.connectors.aws.permissions import PERMISSIONS_POLICY, ROLE_NAME, cloudformation_template
from app.connectors.aws.sessions import ROLE_ARN, PlatformAwsError
from app.core.audit import audit
from app.core.context import RequestContext, require
from app.core.errors import ApiError, not_found
from app.core.schemas import (
    AccountEnvironment,
    ApiInput,
    ApiModel,
    CloudProvider,
    Page,
    PageParams,
)
from app.models import (
    CloudAccount,
    CloudConnection,
    CloudResource,
    ConnectionSetup,
    Notification,
    SecurityFinding,
)
from app.modules.security.posture import OPEN_STATUSES

router = APIRouter(tags=["Cloud accounts"])

SETUP_HOURS = 24
TEMPLATE_PATH = "/cloud-accounts/aws/template"

CanRead = Annotated[RequestContext, Depends(require("accounts:read"))]
CanManage = Annotated[RequestContext, Depends(require("accounts:manage"))]
CanScan = Annotated[RequestContext, Depends(require("scans:run"))]

AccountName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=40)]
Region = Annotated[str, Field(pattern=r"^[a-z]{2}(-[a-z]+)+-\d$")]


class ConnectionCheck(ApiModel):
    id: str
    label: str
    status: Literal["pass", "fail", "warn", "skipped"]
    detail: str


class AwsConnection(ApiModel):
    role_arn: str
    trust_external_id: str
    last_checked_at: datetime
    checks: list[ConnectionCheck]


class CloudAccountOut(ApiModel):
    id: UUID
    provider: CloudProvider
    name: str
    external_id: str = Field(description="AWS account ID")
    environment: AccountEnvironment
    scan_all_regions: bool
    regions: list[str]
    status: Literal["connected", "pending", "error", "disconnected"]
    status_message: str | None
    connected_at: datetime
    last_scan_at: datetime | None
    last_discovery_at: datetime | None = Field(
        description="Last time every service and region was listed successfully"
    )
    asset_count: int
    open_finding_count: int
    connection: AwsConnection


class AwsOnboardingSetup(ApiModel):
    setup_id: UUID
    principal_account_id: str
    trust_external_id: str
    role_name: str
    template_path: str
    permissions_policy: str = Field(description="IAM policy for setting the role up by hand")
    expires_at: datetime


class RegionsInput(ApiInput):
    scan_all_regions: bool = True
    regions: list[Region] = Field(default=[], max_length=50)

    @model_validator(mode="after")
    def check_regions(self):
        if not self.scan_all_regions and not self.regions:
            raise ValueError("Select at least one region.")
        self.regions = list(dict.fromkeys(self.regions))
        return self


class ConnectAwsAccountInput(RegionsInput):
    setup_id: UUID
    name: AccountName
    account_id: Annotated[str, Field(pattern=r"^\d{12}$")]
    environment: AccountEnvironment
    role_arn: Annotated[str, Field(max_length=600)]


class UpdateAccountInput(RegionsInput):
    name: AccountName
    environment: AccountEnvironment


class ConnectionTestResult(ApiModel):
    ok: bool
    checked_at: datetime
    checks: list[ConnectionCheck]


class ConnectAwsAccountResult(ConnectionTestResult):
    # Set only when the test passed and the account was saved
    account: CloudAccountOut | None = None


def _accounts_query():
    assets = (
        select(func.count())
        .select_from(CloudResource)
        .where(
            CloudResource.cloud_account_id == CloudAccount.id, CloudResource.lifecycle == "active"
        )
        .correlate(CloudAccount)
        .scalar_subquery()
    )
    findings = (
        select(func.count())
        .select_from(SecurityFinding)
        .where(
            SecurityFinding.cloud_account_id == CloudAccount.id,
            SecurityFinding.status.in_(OPEN_STATUSES),
        )
        .correlate(CloudAccount)
        .scalar_subquery()
    )
    return select(CloudAccount, CloudConnection, assets, findings).join(
        CloudConnection, CloudConnection.cloud_account_id == CloudAccount.id
    )


def _account_out(
    account: CloudAccount, connection: CloudConnection, assets: int, findings: int
) -> CloudAccountOut:
    return CloudAccountOut(
        id=account.id,
        provider=account.provider,
        name=account.name,
        external_id=account.provider_account_id,
        environment=account.environment,
        scan_all_regions=account.scan_all_regions,
        regions=account.regions,
        status=account.status,
        status_message=account.status_message,
        connected_at=account.connected_at,
        last_scan_at=account.last_scan_at,
        last_discovery_at=account.last_discovery_at,
        asset_count=assets,
        open_finding_count=findings,
        connection=AwsConnection(
            role_arn=connection.principal,
            trust_external_id=connection.external_id,
            last_checked_at=connection.checked_at,
            checks=[ConnectionCheck(**c) for c in connection.checks],
        ),
    )


def _load_account(ctx: RequestContext, account_id: UUID) -> CloudAccountOut:
    row = ctx.db.execute(_accounts_query().where(CloudAccount.id == account_id)).one_or_none()
    if row is None:
        raise not_found("Account")
    return _account_out(*row)


def _require_platform_account() -> str:
    account_id = get_settings().aws_principal_account_id
    if not account_id:
        raise ApiError(
            503,
            "aws_not_configured",
            "Connecting AWS accounts isn't set up on this server. Set AWS_PRINCIPAL_ACCOUNT_ID.",
        )
    return account_id


def _run_check(
    ctx: RequestContext,
    account_id: str,
    role_arn: str,
    external_id: str,
    selected: list[str] | None,
) -> ConnectionTest:
    # Don't hold a database transaction open while waiting for AWS
    ctx.db.rollback()
    try:
        return check_connection(account_id, role_arn, external_id, selected)
    except PlatformAwsError as e:
        audit(ctx, "aws.platform_credentials_failed", "aws_account", account_id)
        ctx.db.commit()
        raise ApiError(
            503,
            "aws_unavailable",
            "We couldn't sign in to AWS. This is a problem on our side, not with your role.",
        ) from e


@router.get("/cloud-accounts")
def list_accounts(ctx: CanRead, page: Annotated[PageParams, Depends()]) -> Page[CloudAccountOut]:
    total = ctx.db.scalar(select(func.count()).select_from(CloudAccount))
    rows = ctx.db.execute(
        _accounts_query()
        .order_by(CloudAccount.name, CloudAccount.id)
        .limit(page.limit)
        .offset(page.offset)
    )
    return Page(
        items=[_account_out(*r) for r in rows], total=total, limit=page.limit, offset=page.offset
    )


# Not secret: it holds no customer values, and a download link can't send a token
@router.get(TEMPLATE_PATH, response_class=Response)
def download_template() -> Response:
    """CloudFormation template for the read-only role."""
    return Response(
        cloudformation_template(),
        media_type="application/yaml",
        headers={"Content-Disposition": 'attachment; filename="vigil-read-only-role.yaml"'},
    )


@router.post("/cloud-accounts/aws/setup", status_code=201)
def create_setup(ctx: CanManage) -> AwsOnboardingSetup:
    """Issue a new external ID. It works for one connection, within 24 hours."""
    principal = _require_platform_account()
    setup = ConnectionSetup(
        tenant_id=ctx.tenant_id,
        provider="aws",
        external_id=f"vigil-{secrets.token_hex(16)}",
        created_by=ctx.user_id,
        expires_at=datetime.now(UTC) + timedelta(hours=SETUP_HOURS),
    )
    ctx.db.add(setup)
    ctx.db.flush()
    audit(ctx, "cloud_account.setup_started", "aws_connection_setup", setup.id)
    ctx.db.commit()
    return AwsOnboardingSetup(
        setup_id=setup.id,
        principal_account_id=principal,
        trust_external_id=setup.external_id,
        role_name=ROLE_NAME,
        template_path=f"{get_settings().public_api_url.rstrip('/')}/api/v1{TEMPLATE_PATH}",
        permissions_policy=PERMISSIONS_POLICY,
        expires_at=setup.expires_at,
    )


@router.post("/cloud-accounts/aws")
def connect_aws(body: ConnectAwsAccountInput, ctx: CanManage) -> ConnectAwsAccountResult:
    """Test the role. If every check passes, save the account as connected."""
    _require_platform_account()
    match = ROLE_ARN.match(body.role_arn.strip())
    if not match:
        raise ApiError(
            422, "invalid_role_arn", "Enter a valid role ARN from a standard AWS region."
        )
    role_arn = match.group(0)
    if match.group(1) != body.account_id:
        raise ApiError(422, "account_mismatch", "The role belongs to a different AWS account.")

    # The external ID is looked up, never taken from the request. A caller
    # can't make us use one that was issued to someone else.
    setup = ctx.db.get(ConnectionSetup, body.setup_id)
    if setup is None or setup.used_at or setup.expires_at <= datetime.now(UTC):
        raise ApiError(
            409,
            "setup_expired",
            "This setup has expired or was already used. Start again to get a new external ID.",
        )
    external_id = setup.external_id
    already = ctx.db.scalar(
        select(CloudAccount.name).where(
            CloudAccount.provider == "aws", CloudAccount.provider_account_id == body.account_id
        )
    )
    if already:
        raise ApiError(
            409, "already_connected", f'This AWS account is already connected as "{already}".'
        )

    test = _run_check(
        ctx,
        body.account_id,
        role_arn,
        external_id,
        None if body.scan_all_regions else body.regions,
    )
    now = datetime.now(UTC)
    audit(
        ctx,
        "cloud_account.connection_tested",
        "aws_account",
        body.account_id,
        ok=test.ok,
        roleArn=role_arn,
        failure=test.failure,
    )
    if not test.ok:
        ctx.db.commit()
        return ConnectAwsAccountResult(ok=False, checked_at=now, checks=test.checks)

    claimed = ctx.db.execute(
        update(ConnectionSetup)
        .where(ConnectionSetup.id == body.setup_id, ConnectionSetup.used_at.is_(None))
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        raise ApiError(409, "setup_expired", "This setup was already used. Start again.")
    account = CloudAccount(
        tenant_id=ctx.tenant_id,
        provider="aws",
        name=body.name,
        provider_account_id=body.account_id,
        environment=body.environment,
        scan_all_regions=body.scan_all_regions,
        # What the person chose, even if some aren't enabled yet
        regions=test.regions if body.scan_all_regions else body.regions,
        status="connected",
    )
    ctx.db.add(account)
    try:
        ctx.db.flush()
    except IntegrityError as e:
        raise ApiError(409, "already_connected", "This AWS account is already connected.") from e
    ctx.db.add(
        CloudConnection(
            tenant_id=ctx.tenant_id,
            cloud_account_id=account.id,
            method="aws_assume_role",
            principal=role_arn,
            external_id=external_id,
            checks=test.checks,
            checked_at=now,
        )
    )
    audit(
        ctx,
        "cloud_account.connected",
        "cloud_account",
        account.id,
        awsAccountId=body.account_id,
        roleArn=role_arn,
    )
    ctx.db.commit()
    return ConnectAwsAccountResult(
        ok=True, checked_at=now, checks=test.checks, account=_load_account(ctx, account.id)
    )


@router.get("/cloud-accounts/{account_id}")
def get_account(account_id: UUID, ctx: CanRead) -> CloudAccountOut:
    return _load_account(ctx, account_id)


@router.patch("/cloud-accounts/{account_id}")
def update_account(account_id: UUID, body: UpdateAccountInput, ctx: CanManage) -> CloudAccountOut:
    account = ctx.db.scalar(
        select(CloudAccount).where(CloudAccount.id == account_id).with_for_update()
    )
    if account is None:
        raise not_found("Account")
    changes: dict[str, Any] = body.model_dump()
    if body.scan_all_regions:
        changes.pop("regions")  # the next scan fills these in
    before = {k: getattr(account, k) for k in changes}
    for name, value in changes.items():
        setattr(account, name, value)
    audit(ctx, "cloud_account.updated", "cloud_account", account_id, before=before, after=changes)
    ctx.db.commit()
    return _load_account(ctx, account_id)


@router.delete("/cloud-accounts/{account_id}", status_code=204)
def disconnect_account(account_id: UUID, ctx: CanManage) -> None:
    """Delete the account with its assets, findings and scans. Audit entries stay."""
    account = ctx.db.get(CloudAccount, account_id)
    if account is None:
        raise not_found("Account")
    audit(
        ctx,
        "cloud_account.disconnected",
        "cloud_account",
        account_id,
        name=account.name,
        awsAccountId=account.provider_account_id,
    )
    ctx.db.delete(account)
    ctx.db.commit()


def _account_and_connection(
    ctx: RequestContext, account_id: UUID, *, lock: bool = False
) -> tuple[CloudAccount, CloudConnection]:
    query = (
        select(CloudAccount, CloudConnection)
        .join(CloudConnection, CloudConnection.cloud_account_id == CloudAccount.id)
        .where(CloudAccount.id == account_id)
    )
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    row = ctx.db.execute(query).one_or_none()
    if row is None:
        raise not_found("Account")
    account, connection = row
    return account, connection


@router.post("/cloud-accounts/{account_id}/test-connection")
def test_connection(account_id: UUID, ctx: CanManage) -> ConnectionTestResult:
    account, connection = _account_and_connection(ctx, account_id)
    test = _run_check(
        ctx,
        account.provider_account_id,
        connection.principal,
        connection.external_id,
        None if account.scan_all_regions else list(account.regions),
    )
    now = datetime.now(UTC)
    # Read again: it may have been disconnected while we waited for AWS
    account, connection = _account_and_connection(ctx, account_id, lock=True)
    if not test.ok and account.status != "error":
        ctx.db.add(
            Notification(
                tenant_id=ctx.tenant_id,
                cloud_account_id=account_id,
                type="connection_failed",
                title=f"Connection lost: {account.name}",
                message=test.failure or "The connection test failed.",
            )
        )
    account.status = "connected" if test.ok else "error"
    account.status_message = test.failure
    connection.checks = test.checks
    connection.checked_at = now
    audit(
        ctx,
        "cloud_account.connection_tested",
        "cloud_account",
        account_id,
        ok=test.ok,
        roleArn=connection.principal,
        failure=test.failure,
    )
    ctx.db.commit()
    return ConnectionTestResult(ok=test.ok, checked_at=now, checks=test.checks)
