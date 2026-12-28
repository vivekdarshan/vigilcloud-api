"""Tables in the cloud schema."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Mapped, mapped_column

from app.core.orm import Base, db_now, new_id


class CloudAccount(Base):
    __tablename__ = "cloud_accounts"
    __table_args__ = {"schema": "cloud"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    provider: Mapped[str]
    name: Mapped[str]
    provider_account_id: Mapped[str]
    environment: Mapped[str]
    scan_all_regions: Mapped[bool]
    regions: Mapped[list[str]]
    status: Mapped[str]
    status_message: Mapped[str | None]
    connected_at: Mapped[datetime] = db_now()
    last_scan_at: Mapped[datetime | None]
    last_discovery_at: Mapped[datetime | None]


class CloudConnection(Base):
    """How the platform gets into one account. Never holds a credential."""

    __tablename__ = "cloud_connections"
    __table_args__ = {"schema": "cloud"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID]
    method: Mapped[str]
    principal: Mapped[str]
    external_id: Mapped[str | None]
    config: Mapped[dict[str, Any]] = mapped_column(default=dict)
    checks: Mapped[list[dict[str, Any]]]
    checked_at: Mapped[datetime]
    created_at: Mapped[datetime] = db_now()


class ConnectionSetup(Base):
    __tablename__ = "connection_setups"
    __table_args__ = {"schema": "cloud"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    provider: Mapped[str]
    external_id: Mapped[str]
    created_by: Mapped[UUID]
    created_at: Mapped[datetime] = db_now()
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]


class CloudResource(Base):
    __tablename__ = "cloud_resources"
    __table_args__ = {"schema": "cloud"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID]
    category: Mapped[str]
    resource_type: Mapped[str]
    normalized_type: Mapped[str]
    provider_resource_id: Mapped[str]
    name: Mapped[str]
    region: Mapped[str]
    scope_region: Mapped[str]
    tags: Mapped[dict[str, Any]]
    configuration: Mapped[dict[str, Any]]
    configuration_hash: Mapped[str]
    exposure: Mapped[str]
    lifecycle: Mapped[str]
    lifecycle_changed_at: Mapped[datetime | None]
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]


class DiscoveryScope(Base):
    __tablename__ = "discovery_scopes"
    __table_args__ = {"schema": "cloud"}
    tenant_id: Mapped[UUID]
    cloud_account_id: Mapped[UUID] = mapped_column(primary_key=True)
    resource_type: Mapped[str] = mapped_column(primary_key=True)
    region: Mapped[str] = mapped_column(primary_key=True)
    complete: Mapped[bool]
    error: Mapped[str | None]
    last_attempt_at: Mapped[datetime]
    last_success_at: Mapped[datetime | None]


class ResourceSnapshot(Base):
    """A resource's configuration from one change until the next."""

    __tablename__ = "resource_snapshots"
    __table_args__ = {"schema": "cloud"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    resource_id: Mapped[UUID]
    scan_job_id: Mapped[UUID | None]
    configuration: Mapped[dict[str, Any]]
    tags: Mapped[dict[str, Any]]
    configuration_hash: Mapped[str]
    captured_at: Mapped[datetime]
