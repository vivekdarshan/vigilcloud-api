"""The audit log: filters, and naming what each entry is about."""

import re
from pathlib import Path

import pytest
from sqlalchemy import text

from app.modules.operations.audit_logs import CATEGORIES
from tests.conftest import add_account, join
from tests.helpers import OFF, bucket, discovery, scan


def entries(member, **params):
    response = member.get("/audit-logs", params=params)
    assert response.status_code == 200, response.text
    return response.json()["items"]


def entry(member, action):
    return next(e for e in entries(member) if e["action"] == action)


def _member_id(owner, person):
    members = owner.get("/members").json()["items"]
    return next(m["id"] for m in members if m["userId"] == str(person.user_id))


def test_entries_name_what_they_are_about(owner):
    account_id = add_account(owner)
    public = bucket(publicPolicy=True, effectiveBlock=OFF, bucketBlock=OFF)
    scan(owner.tenant_id, account_id, discovery(public))
    finding = owner.get("/findings").json()["items"][0]
    owner.request(
        "PATCH", f"/findings/{finding['id']}/status", json={"status": "in_progress"}
    ).raise_for_status()

    changed = entry(owner, "finding.status_changed")
    assert (changed["targetName"], changed["targetExists"]) == (finding["title"], True)
    scanned = entry(owner, "scan.succeeded")
    name = owner.get(f"/cloud-accounts/{account_id}").json()["name"]
    assert (scanned["targetName"], scanned["targetExists"]) == (name, True)

    owner.request("DELETE", f"/cloud-accounts/{account_id}").raise_for_status()
    gone = entry(owner, "cloud_account.disconnected")
    assert (gone["targetName"], gone["targetExists"]) == (name, False)
    assert entry(owner, "finding.status_changed")["targetExists"] is False


def test_a_removed_person_can_still_be_named(owner):
    person = join(owner, "analyst")
    path = f"/members/{_member_id(owner, person)}"
    owner.request("PATCH", path, json={"role": "viewer"}).raise_for_status()
    assert entry(owner, "member.role_changed")["targetExists"] is True
    owner.request("DELETE", path).raise_for_status()
    for action in ("member.role_changed", "member.removed"):
        found = entry(owner, action)
        assert (found["targetName"], found["targetExists"]) == ("Test analyst", False)


def test_filters(owner):
    join(owner, "admin")
    actions = {e["action"] for e in entries(owner, category="members")}
    assert "member.invited" in actions
    assert all(a.startswith(CATEGORIES["members"]) for a in actions)
    assert {e["actorName"] for e in entries(owner, actor="test ADM")} == {"Test admin"}
    assert entries(owner, actor="%") == []
    assert entries(owner, days=1) == entries(owner)
    assert owner.get("/audit-logs", params={"category": "other"}).status_code == 422
    page = owner.get("/audit-logs", params={"category": "members", "limit": 1}).json()
    assert len(page["items"]) == 1
    assert page["total"] == len(entries(owner, category="members"))


def test_old_entries_are_left_out_by_days(owner, database):
    with database.connect() as db:
        db.execute(
            text(
                "INSERT INTO operations.audit_logs (id, tenant_id, actor_name, action, details,"
                " created_at) VALUES (gen_random_uuid(), :tenant, 'Old', 'auth.signed_in', '{}',"
                " now() - interval '10 days')"
            ),
            {"tenant": owner.tenant_id},
        )
    assert "Old" in {e["actorName"] for e in entries(owner, days=11)}
    assert "Old" not in {e["actorName"] for e in entries(owner, days=9)}


@pytest.mark.parametrize("category", CATEGORIES)
def test_another_tenants_entries_never_show(owner, other_owner, category):
    join(owner, "viewer")
    mine = {e["id"] for e in entries(owner, category=category)}
    assert not mine & {e["id"] for e in entries(other_owner, category=category)}


def test_every_action_has_one_category():
    written = set()
    for path in Path("app").rglob("*.py"):
        code = path.read_text(encoding="utf8")
        if "audit(" in code or "_start_session(" in code:
            written |= set(re.findall(r'"([a-z_]+\.[a-z_]+)"', code))
    assert {"auth.signed_in", "member.joined", "scan.requested"} <= written
    for action in written - {"vigilcloud.worker"}:  # a logger
        assert sum(action.startswith(p) for p in CATEGORIES.values()) == 1, action
