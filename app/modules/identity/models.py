"""Tables in the identity schema."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Mapped, column_property, mapped_column

from app.core.orm import Base, db_now, new_id


class Permission(Base):
    __tablename__ = "permissions"
    __table_args__ = {"schema": "identity"}
    key: Mapped[str] = mapped_column(primary_key=True)
    description: Mapped[str]


class RolePermission(Base):
    __tablename__ = "role_permissions"
    __table_args__ = {"schema": "identity"}
    role_key: Mapped[str] = mapped_column(primary_key=True)
    permission_key: Mapped[str] = mapped_column(primary_key=True)


class Role(Base):
    __tablename__ = "roles"
    __table_args__ = {"schema": "identity"}
    key: Mapped[str] = mapped_column(primary_key=True)
    name: Mapped[str]
    description: Mapped[str]


# Every permission key of a role, read with the role itself
Role.permissions = column_property(
    select(func.array_agg(RolePermission.permission_key))
    .where(RolePermission.role_key == Role.key)
    .correlate_except(RolePermission)
    .scalar_subquery()
)


class User(Base):
    """password_hash is left out on purpose: the API login cannot read it."""

    __tablename__ = "users"
    __table_args__ = {"schema": "identity"}
    id: Mapped[UUID] = new_id()
    email: Mapped[str]
    full_name: Mapped[str]
    is_active: Mapped[bool]
    created_at: Mapped[datetime] = db_now()


class TenantMember(Base):
    __tablename__ = "tenant_members"
    __table_args__ = {"schema": "identity"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    user_id: Mapped[UUID]
    role_key: Mapped[str]
    created_at: Mapped[datetime] = db_now()


class Invitation(Base):
    __tablename__ = "invitations"
    __table_args__ = {"schema": "identity"}
    id: Mapped[UUID] = new_id()
    tenant_id: Mapped[UUID]
    email: Mapped[str]
    role_key: Mapped[str]
    token_hash: Mapped[bytes]
    invited_by: Mapped[UUID]
    created_at: Mapped[datetime] = db_now()
    expires_at: Mapped[datetime]
    accepted_at: Mapped[datetime | None]
