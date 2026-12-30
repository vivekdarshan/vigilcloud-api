"""Members, roles and invitations."""

from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import EmailStr
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError

from app.core.audit import audit
from app.core.context import RequestContext, require
from app.core.errors import ApiError, not_found
from app.core.schemas import ApiInput, ApiModel, Page, PageParams, RoleKey
from app.core.security import new_token
from app.models import Invitation, Role, TenantMember, User

router = APIRouter(tags=["Organisation"])

INVITATION_DAYS = 7


class RoleOut(ApiModel):
    key: RoleKey
    name: str
    description: str
    permissions: list[str]


class MemberOut(ApiModel):
    id: UUID
    user_id: UUID
    name: str
    email: str
    role: RoleKey
    joined_at: datetime


class RoleInput(ApiInput):
    role: RoleKey


class InviteInput(ApiInput):
    email: EmailStr
    role: RoleKey


class InvitationOut(ApiModel):
    id: UUID
    email: str
    role: RoleKey
    expires_at: datetime


class InvitationCreated(InvitationOut):
    # Shown once. Share it with the person privately: only its hash is stored.
    token: str


def _check_can_grant(ctx: RequestContext, role: str) -> None:
    if role == "owner" and "owners:manage" not in ctx.permissions:
        raise ApiError(403, "forbidden", "Only an owner can add, change or remove owners.")


def _get_member(ctx: RequestContext, member_id: UUID) -> TenantMember:
    # The explicit tenant filter matters here: your own memberships of other
    # organisations are readable too
    member = ctx.db.scalar(
        select(TenantMember)
        .where(TenantMember.id == member_id, TenantMember.tenant_id == ctx.tenant_id)
        .with_for_update()
    )
    if member is None:
        raise not_found("Member")
    _check_can_grant(ctx, member.role_key)
    return member


def _name(ctx: RequestContext, member: TenantMember) -> str:
    return ctx.db.scalars(select(User.full_name).where(User.id == member.user_id)).one()


def _flush_member_change(ctx: RequestContext) -> None:
    try:
        ctx.db.flush()
    except IntegrityError as e:
        raise ApiError(409, "last_owner", "An organisation must have at least one owner.") from e


@router.get("/roles")
def list_roles(ctx: Annotated[RequestContext, Depends(require("members:read"))]) -> list[RoleOut]:
    return [RoleOut.model_validate(r) for r in ctx.db.scalars(select(Role).order_by(Role.name))]


@router.get("/members")
def list_members(
    ctx: Annotated[RequestContext, Depends(require("members:read"))],
    page: Annotated[PageParams, Depends()],
) -> Page[MemberOut]:
    where = TenantMember.tenant_id == ctx.tenant_id
    total = ctx.db.scalar(select(func.count()).select_from(TenantMember).where(where))
    rows = ctx.db.execute(
        select(TenantMember, User)
        .join(User, User.id == TenantMember.user_id)
        .where(where)
        .order_by(User.full_name, TenantMember.id)
        .limit(page.limit)
        .offset(page.offset)
    )
    items = [
        MemberOut(
            id=m.id,
            user_id=u.id,
            name=u.full_name,
            email=u.email,
            role=m.role_key,
            joined_at=m.created_at,
        )
        for m, u in rows
    ]
    return Page(items=items, total=total, limit=page.limit, offset=page.offset)


@router.patch("/members/{member_id}", status_code=204)
def change_role(
    member_id: UUID,
    body: RoleInput,
    ctx: Annotated[RequestContext, Depends(require("members:manage"))],
) -> None:
    member = _get_member(ctx, member_id)
    _check_can_grant(ctx, body.role)
    before, member.role_key = member.role_key, body.role
    _flush_member_change(ctx)
    audit(
        ctx,
        "member.role_changed",
        "member",
        member.user_id,
        name=_name(ctx, member),
        before=before,
        after=body.role,
    )
    ctx.db.commit()


@router.delete("/members/{member_id}", status_code=204)
def remove_member(
    member_id: UUID, ctx: Annotated[RequestContext, Depends(require("members:manage"))]
) -> None:
    member = _get_member(ctx, member_id)
    name = _name(ctx, member)  # not readable once they've left
    ctx.db.delete(member)
    _flush_member_change(ctx)
    audit(ctx, "member.removed", "member", member.user_id, name=name, role=member.role_key)
    ctx.db.commit()


@router.get("/invitations")
def list_invitations(
    ctx: Annotated[RequestContext, Depends(require("members:manage"))],
) -> list[InvitationOut]:
    rows = ctx.db.scalars(
        select(Invitation)
        .where(Invitation.accepted_at.is_(None), Invitation.expires_at > func.now())
        .order_by(Invitation.created_at.desc())
        .limit(500)
    )
    return [
        InvitationOut(id=i.id, email=i.email, role=i.role_key, expires_at=i.expires_at)
        for i in rows
    ]


@router.post("/invitations", status_code=201)
def invite(
    body: InviteInput, ctx: Annotated[RequestContext, Depends(require("members:manage"))]
) -> InvitationCreated:
    """Returns a one-time token to share with the person. No email is sent yet.

    It replaces any earlier invitation for the same email address.
    """
    _check_can_grant(ctx, body.role)
    email = body.email.lower()
    joined = ctx.db.scalar(
        select(TenantMember.id)
        .join(User, User.id == TenantMember.user_id)
        .where(TenantMember.tenant_id == ctx.tenant_id, User.email == email)
    )
    if joined:
        raise ApiError(409, "already_member", "This person is already a member.")
    # Otherwise an old link would keep working, perhaps with a different role
    ctx.db.execute(
        delete(Invitation).where(Invitation.email == email, Invitation.accepted_at.is_(None))
    )
    token, token_hash = new_token()
    invitation = Invitation(
        tenant_id=ctx.tenant_id,
        email=email,
        role_key=body.role,
        token_hash=token_hash,
        invited_by=ctx.user_id,
        expires_at=datetime.now(UTC) + timedelta(days=INVITATION_DAYS),
    )
    ctx.db.add(invitation)
    ctx.db.flush()
    audit(
        ctx, "member.invited", "invitation", invitation.id, email=invitation.email, role=body.role
    )
    ctx.db.commit()
    return InvitationCreated(
        id=invitation.id,
        email=invitation.email,
        role=body.role,
        expires_at=invitation.expires_at,
        token=token,
    )


@router.delete("/invitations/{invitation_id}", status_code=204)
def cancel_invitation(
    invitation_id: UUID, ctx: Annotated[RequestContext, Depends(require("members:manage"))]
) -> None:
    invitation = ctx.db.get(Invitation, invitation_id)
    if invitation is None:
        raise not_found("Invitation")
    audit(ctx, "invitation.cancelled", "invitation", invitation_id, email=invitation.email)
    ctx.db.delete(invitation)
    ctx.db.commit()
