"""The asset inventory: every discovered resource, in one shape."""

from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import Field
from sqlalchemy import Select, func, select

from app.core.context import RequestContext, require
from app.core.db import count_rows
from app.core.errors import not_found
from app.core.schemas import (
    ApiModel,
    CloudProvider,
    Exposure,
    Page,
    Paging,
)
from app.models import (
    CloudAccount,
    CloudResource,
    ResourceSnapshot,
    SecurityFinding,
)
from app.modules.security.posture import OPEN_STATUSES, PUBLIC

router = APIRouter(tags=["Assets"])

AssetCategory = Literal["compute", "storage", "database", "identity", "network", "logging"]


class AssetOut(ApiModel):
    id: UUID
    account_id: UUID
    provider: CloudProvider
    category: AssetCategory
    resource_type: str = Field(description="The provider's own type")
    normalized_type: str = Field(description="The same for every provider, e.g. storage.bucket")
    name: str
    resource_id: str
    region: str
    tags: dict[str, str]
    publicly_exposed: bool = Field(description="True when exposure is confirmed or likely")
    exposure: Exposure
    lifecycle: Literal["active", "deleted", "not_visible"]
    lifecycle_changed_at: datetime | None
    open_finding_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    configuration: dict[str, Any] = Field(description='Shape depends on "kind"')


def _assets_query() -> Select:
    findings = (
        select(func.count())
        .select_from(SecurityFinding)
        .where(
            SecurityFinding.resource_id == CloudResource.id,
            SecurityFinding.status.in_(OPEN_STATUSES),
        )
        .correlate(CloudResource)
        .scalar_subquery()
    )
    return select(CloudResource, CloudAccount.provider, findings).join(
        CloudAccount, CloudAccount.id == CloudResource.cloud_account_id
    )


def _asset_out(asset: CloudResource, provider: str, findings: int) -> AssetOut:
    return AssetOut(
        id=asset.id,
        account_id=asset.cloud_account_id,
        provider=provider,
        category=asset.category,
        resource_type=asset.resource_type,
        normalized_type=asset.normalized_type,
        name=asset.name,
        resource_id=asset.provider_resource_id,
        region=asset.region,
        tags=asset.tags,
        publicly_exposed=asset.exposure in PUBLIC,
        exposure=asset.exposure,
        lifecycle=asset.lifecycle,
        lifecycle_changed_at=asset.lifecycle_changed_at,
        open_finding_count=findings,
        first_seen_at=asset.first_seen_at,
        last_seen_at=asset.last_seen_at,
        configuration=asset.configuration,
    )


@router.get("/assets")
def list_assets(
    ctx: Annotated[RequestContext, Depends(require("assets:read"))],
    page: Paging,
    account_id: Annotated[UUID | None, Query(alias="accountId")] = None,
    resource_type: Annotated[str | None, Query(alias="resourceType", max_length=100)] = None,
    region: Annotated[str | None, Query(max_length=50)] = None,
    category: AssetCategory | None = None,
    normalized_type: Annotated[str | None, Query(alias="type", max_length=100)] = None,
    exposed: Annotated[bool, Query(description="Only confirmed or likely public")] = False,
    search: Annotated[
        str | None, Query(max_length=200, description="Part of a name or provider ID")
    ] = None,
    lifecycle: Literal["active", "deleted", "not_visible", "all"] = "active",
) -> Page[AssetOut]:
    query = _assets_query()
    if account_id:
        query = query.where(CloudResource.cloud_account_id == account_id)
    if resource_type:
        query = query.where(CloudResource.resource_type == resource_type)
    if region:
        query = query.where(CloudResource.region == region)
    if category:
        query = query.where(CloudResource.category == category)
    if normalized_type:
        query = query.where(CloudResource.normalized_type == normalized_type)
    if exposed:
        query = query.where(CloudResource.exposure.in_(PUBLIC))
    if search and search.strip():
        # autoescape: % and _ in what people type are matched literally
        term = search.strip()
        query = query.where(
            CloudResource.name.icontains(term, autoescape=True)
            | CloudResource.provider_resource_id.icontains(term, autoescape=True)
        )
    if lifecycle != "all":
        query = query.where(CloudResource.lifecycle == lifecycle)
    rows = ctx.db.execute(
        query.order_by(CloudResource.name, CloudResource.id).limit(page.limit).offset(page.offset)
    )
    return Page(
        items=[_asset_out(*r) for r in rows],
        total=count_rows(ctx.db, query.with_only_columns(CloudResource.id)),
        limit=page.limit,
        offset=page.offset,
    )


class AssetTypeCount(ApiModel):
    category: AssetCategory
    normalized_type: str
    count: int
    exposed: int


class AssetSummary(ApiModel):
    total: int
    exposed: int
    types: list[AssetTypeCount] = Field(description="Most common first")
    regions: list[str]


@router.get("/assets/summary")
def asset_summary(
    ctx: Annotated[RequestContext, Depends(require("assets:read"))],
) -> AssetSummary:
    """Totals for active assets, and the values the inventory can be filtered by."""
    active = CloudResource.lifecycle == "active"
    count = func.count()
    rows = ctx.db.execute(
        select(
            CloudResource.category,
            CloudResource.normalized_type,
            count,
            func.count().filter(CloudResource.exposure.in_(PUBLIC)),
        )
        .where(active)
        .group_by(CloudResource.category, CloudResource.normalized_type)
        .order_by(count.desc(), CloudResource.normalized_type)
    ).all()
    regions = ctx.db.scalars(
        select(CloudResource.region).where(active).distinct().order_by(CloudResource.region)
    )
    return AssetSummary(
        total=sum(r[2] for r in rows),
        exposed=sum(r[3] for r in rows),
        types=[
            AssetTypeCount(category=c, normalized_type=t, count=n, exposed=e) for c, t, n, e in rows
        ],
        regions=list(regions),
    )


@router.get("/assets/{asset_id}")
def get_asset(
    asset_id: UUID, ctx: Annotated[RequestContext, Depends(require("assets:read"))]
) -> AssetOut:
    row = ctx.db.execute(_assets_query().where(CloudResource.id == asset_id)).one_or_none()
    if row is None:
        raise not_found("Asset")
    return _asset_out(*row)


class AssetSnapshot(ApiModel):
    id: UUID
    captured_at: datetime
    configuration: dict[str, Any]
    tags: dict[str, str]


@router.get("/assets/{asset_id}/history")
def asset_history(
    asset_id: UUID,
    ctx: Annotated[RequestContext, Depends(require("assets:read"))],
    page: Paging,
) -> Page[AssetSnapshot]:
    """Each different configuration a scan has seen, newest first."""
    if ctx.db.get(CloudResource, asset_id) is None:
        raise not_found("Asset")
    query = select(ResourceSnapshot).where(ResourceSnapshot.resource_id == asset_id)
    rows = ctx.db.scalars(
        query.order_by(ResourceSnapshot.captured_at.desc(), ResourceSnapshot.id)
        .limit(page.limit)
        .offset(page.offset)
    )
    return Page(
        items=[AssetSnapshot.model_validate(r) for r in rows],
        total=count_rows(ctx.db, query),
        limit=page.limit,
        offset=page.offset,
    )
