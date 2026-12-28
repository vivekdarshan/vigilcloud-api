"""Normalized resources, configuration history and the policy catalogue."""

import json

import pytest
from seed import SEEDS, _seed_policies
from sqlalchemy import select, text

from app.connectors.base import ConnectorError
from app.connectors.normalization import NORMALIZED_TYPES
from app.connectors.registry import get_connector
from app.core.db import api_engine, tenant_transaction
from app.models import FindingEvidence
from tests.conftest import add_account
from tests.helpers import OFF, bucket, discovery, group, rule, scan, user, volume
from tests.helpers import database as rds


@pytest.fixture
def env(owner):
    account_id = add_account(owner)
    return lambda *assets: scan(owner.tenant_id, account_id, discovery(*assets)), owner


def names(member, **params):
    return [a["name"] for a in member.get("/assets", params=params).json()["items"]]


def test_every_collected_type_has_a_common_name():
    from app.connectors.aws.discovery import ACCOUNT, GLOBAL, REGIONAL, TRAIL

    assert {*GLOBAL, *REGIONAL, ACCOUNT, TRAIL} == set(NORMALIZED_TYPES)


def test_assets_can_be_filtered_and_searched(env):
    run, owner = env
    run(
        bucket("logs_a"),
        bucket("logsXa", publicPolicy=True, effectiveBlock=OFF),
        user(),
        volume(True),
    )
    assert set(names(owner, type="storage.bucket")) == {"logsXa", "logs_a"}
    assert names(owner, search="LOGS_A") == ["logs_a"]  # _ isn't a wildcard
    assert names(owner, search="%") == []
    assert names(owner, exposed="true") == ["logsXa"]
    assert owner.get("/assets", params={"category": "nonsense"}).status_code == 422
    first = owner.get("/assets", params={"type": "storage.volume"}).json()["items"][0]
    assert (first["resourceType"], first["resourceId"]) == ("AWS::EC2::Volume", "vol-1")


def test_the_summary_counts_active_assets(env, other_owner):
    run, owner = env
    run(bucket("one", publicPolicy=True, effectiveBlock=OFF), bucket("two"), rds())
    run(bucket("one", publicPolicy=True, effectiveBlock=OFF), bucket("two"))
    summary = owner.get("/assets/summary").json()
    assert (summary["total"], summary["exposed"]) == (2, 1)
    assert summary["types"] == [
        {"category": "storage", "normalizedType": "storage.bucket", "count": 2, "exposed": 1}
    ]
    assert summary["regions"] == ["us-east-1"]
    assert other_owner.get("/assets/summary").json()["total"] == 0


def test_history_keeps_one_snapshot_per_change(env, other_owner):
    run, owner = env
    run(bucket(versioning=False))
    run(bucket(versioning=False))
    run(bucket(versioning=True))
    asset_id = owner.get("/assets").json()["items"][0]["id"]
    history = owner.get(f"/assets/{asset_id}/history").json()
    assert [h["configuration"]["versioning"] for h in history["items"]] == [True, False]
    assert history["total"] == 2
    assert other_owner.get(f"/assets/{asset_id}/history").status_code == 404


def test_evidence_is_added_only_when_it_changes(env):
    run, owner = env
    run(group(rule("0.0.0.0/0", 22), public=1))
    run(group(rule("0.0.0.0/0", 22), public=1))
    run(group(rule("0.0.0.0/0", 22), public=2))
    with tenant_transaction(api_engine(), owner.tenant_id) as db:
        rows = db.scalars(select(FindingEvidence).order_by(FindingEvidence.observed_at)).all()
    assert [r.evidence["publicResources"] for r in rows] == [1, 2]
    assert all(r.scan_job_id for r in rows)


def test_a_new_organisation_starts_on_a_trial(owner, database):
    with database.connect() as db:
        row = db.execute(
            text("SELECT plan, status FROM organization.subscriptions WHERE tenant_id = :id"),
            {"id": owner.tenant_id},
        ).one()
    assert tuple(row) == ("trial", "active")


def test_providers_without_a_connector_are_refused():
    assert get_connector("aws").provider == "aws"
    for provider in ("azure", "gcp"):
        with pytest.raises(ConnectorError, match="isn't supported yet"):
            get_connector(provider)


def test_seeding_again_adds_a_version_only_for_a_changed_policy(database):
    policies = json.loads((SEEDS / "security_policies.json").read_text(encoding="utf-8"))
    policies[0]["fixSummary"] = "Changed"
    versions = text("SELECT policy_id, version FROM security.policy_versions WHERE version > 1")
    with database.connect().execution_options(isolation_level="REPEATABLE READ") as db:
        _seed_policies(db, policies)
        _seed_policies(db, policies)
        assert [tuple(r) for r in db.execute(versions)] == [(policies[0]["id"], 2)]
        db.rollback()
