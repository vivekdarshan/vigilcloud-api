"""Reports: the numbers match the rest of the product, and downloads are safe to open."""

import csv
import io
from uuid import uuid4

import pytest
from sqlalchemy import text

from app.modules.operations.reports import _cell
from tests.conftest import add_account, join
from tests.helpers import (
    BUCKET,
    OFF,
    account,
    bucket,
    discovery,
    group,
    rule,
    scan,
    start,
    trail,
    volume,
)

PUBLIC = {"publicPolicy": True, "effectiveBlock": OFF, "bucketBlock": OFF}


def report(member):
    response = member.get("/reports/summary")
    assert response.status_code == 200, response.text
    return response.json()


def rows(member, name):
    response = member.get(f"/reports/{name}.csv")
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "text/csv; charset=utf-8"
    assert response.content.startswith(b"\xef\xbb\xbf")
    return list(csv.DictReader(io.StringIO(response.content.decode("utf-8-sig"), newline="")))


def test_a_new_organisation_gets_an_empty_report(owner):
    body = report(owner)
    assert (body["organization"], body["generatedBy"]) == ("Acme", "Test Owner")
    assert body["overview"]["score"] is None
    assert (body["topIssues"], body["accounts"], body["trend"]) == ([], [], [])
    assert body["compliance"]["passed"] == 0
    assert rows(owner, "findings") == []


def test_the_summary_matches_the_rest_of_the_product(owner):
    first, second = add_account(owner), add_account(owner, "210987654321", name="Staging")
    add_account(owner, "333333333333", name="Unused")
    found = (bucket("a", **PUBLIC), bucket("b", **PUBLIC), bucket(), account(), trail())
    scan(owner.tenant_id, first, discovery(*found, group(rule("0.0.0.0/0", 22))))
    scan(owner.tenant_id, second, discovery(bucket("c", **PUBLIC), bucket(), account(), trail()))

    body = report(owner)
    assert body["overview"] == owner.get("/dashboard/summary").json()
    assert body["trend"] == owner.get("/dashboard/trend").json()
    findings = owner.get("/findings").json()
    assert body["newFindings"] == findings["total"]
    assert sum(i["findings"] for i in body["topIssues"]) == findings["total"]
    public = next(i for i in body["topIssues"] if i["ruleId"] == findings["items"][0]["ruleId"])
    assert body["topIssues"][0]["severity"] == findings["items"][0]["severity"]
    assert public["fixSummary"] and public["whyItMatters"]
    assert {(i["findings"], i["accounts"]) for i in body["topIssues"]} >= {(3, 2), (1, 1)}

    for issue in body["topIssues"]:
        same = [f["severity"] for f in findings["items"] if f["ruleId"] == issue["ruleId"]]
        assert issue["findingsAtSeverity"] == same.count(issue["severity"]) >= 1

    controls = [c["status"] for c in owner.get("/compliance").json()["controls"]]
    assert body["compliance"]["failed"] == controls.count("fail")
    assert body["compliance"]["notAssessed"] == controls.count("not_assessed")

    coverage = {a["name"]: a["coverage"] for a in body["accounts"]}
    assert coverage == {
        "Production": "complete",
        "Staging": "complete",
        "Unused": "not_scanned",
    }
    total = sum(sum(a["openFindings"].values()) for a in body["accounts"])
    assert total == findings["total"]


def test_changes_in_the_period(owner, database):
    account_id = add_account(owner)
    scan(owner.tenant_id, account_id, discovery(bucket(**PUBLIC), volume(False)))
    before = report(owner)
    # Fixing the bucket closes its finding
    scan(owner.tenant_id, account_id, discovery(bucket(), volume(False)))
    after = report(owner)
    assert after["newFindings"] == before["newFindings"]
    assert after["closedFindings"] >= 1

    finding = owner.get("/findings", params={"status": "open"}).json()["items"][0]
    owner.request(
        "PATCH",
        f"/findings/{finding['id']}/status",
        json={"status": "suppressed", "reason": "accepted_risk"},
    ).raise_for_status()
    body = report(owner)
    assert body["suppressedFindings"] == 1
    assert finding["ruleId"] not in {i["ruleId"] for i in body["topIssues"]}

    with database.connect() as db:
        db.execute(
            text(
                "UPDATE security.security_findings SET first_seen_at = now() - interval '40 days',"
                " last_seen_at = now() - interval '35 days',"
                " resolved_at = resolved_at - interval '35 days' WHERE tenant_id = :t"
            ),
            {"t": owner.tenant_id},
        )
    body = report(owner)
    assert (body["newFindings"], body["closedFindings"]) == (0, 0)


def test_accounts_with_missing_data_are_marked(owner, database):
    partial, failed, lost = (
        add_account(owner, f"{n}" * 12, name=name)
        for n, name in enumerate(("Partial", "Failed", "Lost"), 1)
    )
    scan(owner.tenant_id, partial, discovery(bucket(), failed=((BUCKET, "global"),)))
    for account_id in (failed, lost):
        scan(owner.tenant_id, account_id, discovery(bucket()))
    job = start(owner.tenant_id, failed)
    with database.connect() as db:
        db.execute(
            text(
                "UPDATE operations.scan_jobs SET status = 'failed', finished_at = now(),"
                " locked_by = NULL, lease_expires_at = NULL WHERE id = :id"
            ),
            {"id": job.scan_id},
        )
        db.execute(
            text("UPDATE cloud.cloud_accounts SET status = 'error' WHERE id = :id"), {"id": lost}
        )
    coverage = {a["name"]: a["coverage"] for a in report(owner)["accounts"]}
    assert coverage == {"Partial": "partial", "Failed": "failed", "Lost": "connection_lost"}


def test_the_findings_download(owner):
    account_id = add_account(owner, "012345678901", name="Büro, 東京")
    scan(owner.tenant_id, account_id, discovery(bucket("=cmd|' /C calc'!A0", **PUBLIC)))
    found = rows(owner, "findings")
    listed = owner.get("/findings").json()["items"]
    assert [r["Finding ID"] for r in found] == [f["id"] for f in listed]
    assert found[0]["Resource"] == "'=cmd|' /C calc'!A0"
    assert found[0]["Account"] == "Büro, 東京 (012345678901)"
    assert found[0]["Severity"] == listed[0]["severity"].capitalize()


@pytest.mark.parametrize("value", ["=1+1", "+1", "-1", "@SUM(1)", " =1", "\t=1", "\n=1"])
def test_cells_never_become_formulas(value):
    assert _cell(value) == f"'{value}"


def test_the_compliance_download(owner):
    scan(owner.tenant_id, add_account(owner), discovery(bucket(**PUBLIC), account(), trail()))
    found = rows(owner, "compliance")
    controls = owner.get("/compliance").json()["controls"]
    assert [r["Control"] for r in found] == [f"CIS AWS {c['controlId']}" for c in controls]
    results = {"pass": "Passed", "fail": "Failed", "manual": "Manual review"}
    for row, control in zip(found, controls, strict=True):
        assert row["Result"] == results.get(control["status"], "Not assessed")
        assert row["Open findings"] == str(len(control["failingFindingIds"]))


def test_downloads_are_in_the_audit_log(owner):
    viewer = join(owner, "viewer")
    rows(viewer, "findings")
    rows(viewer, "compliance")
    found = owner.get("/audit-logs", params={"category": "reports"}).json()["items"]
    assert [(e["actorName"], e["targetName"]) for e in found] == [
        ("Test viewer", "CIS compliance"),
        ("Test viewer", "Findings"),
    ]


def test_reports_only_cover_your_own_organisation(owner, other_owner):
    name = f"secret-{uuid4().hex}"
    scan(owner.tenant_id, add_account(owner), discovery(bucket(name, **PUBLIC)))
    assert any(r["Resource"] == name for r in rows(owner, "findings"))
    assert rows(other_owner, "findings") == []
    body = report(other_owner)
    assert (body["organization"], body["accounts"], body["newFindings"]) == ("Globex", [], 0)
