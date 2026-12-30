"""Each check, including the difference between exposed and possibly exposed."""

import json

import pytest

from app.connectors.aws.collectors.other import (
    allows_everything,
    management_events,
    s3_object_events,
)
from app.connectors.aws.collectors.s3 import denies_http
from app.scanning.engine import asset_exposure, evaluate
from app.scanning.rules import RULES
from app.scanning.rules import evaluate as ev
from app.scanning.types import TRAIL, Result
from tests.helpers import (
    OFF,
    ON,
    access_key,
    account,
    acl_rule,
    bucket,
    database,
    days_ago,
    discovery,
    file_system,
    group,
    instance,
    kms_key,
    network_acl,
    policy,
    rule,
    trail,
    user,
    volume,
    vpc,
)

NO_ORG = {"member": False, "blockPublicAccess": False, "errors": []}
IN_ORG = {"member": True, "blockPublicAccess": False, "errors": []}
ORG_UNREADABLE = {"member": None, "blockPublicAccess": None, "errors": ["x: AccessDenied"]}
EMPTY = discovery()


def outcome(result: Result):
    return (result.status, result.severity if result.status == "fail" else None, result.exposure)


def test_every_check_has_an_id_and_guidance():
    assert len(RULES) == 42
    assert len({r.id for r in RULES}) == len(RULES)
    assert all(r.fix_steps and r.fix_summary and r.why_it_matters for r in RULES)


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        # Really public, with nothing in the way
        (
            {"publicPolicy": True, "effectiveBlock": OFF, "organization": NO_ORG},
            ("fail", "critical", "confirmed"),
        ),
        (
            {
                "publicAcl": True,
                "aclsDisabled": False,
                "effectiveBlock": OFF,
                "organization": NO_ORG,
            },
            ("fail", "critical", "confirmed"),
        ),
        # Public as far as we can read, but the organisation might block it
        (
            {"publicPolicy": True, "effectiveBlock": OFF, "organization": IN_ORG},
            ("fail", "critical", "likely"),
        ),
        (
            {"publicPolicy": True, "effectiveBlock": OFF, "organization": ORG_UNREADABLE},
            ("fail", "critical", "likely"),
        ),
        # A public policy that Block Public Access stops
        (
            {"publicPolicy": True, "effectiveBlock": {**OFF, "RestrictPublicBuckets": True}},
            ("fail", "medium", "potential"),
        ),
        # BlockPublicPolicy only stops NEW policies, so this one still works
        (
            {"publicPolicy": True, "effectiveBlock": {**OFF, "BlockPublicPolicy": True}},
            ("fail", "critical", "confirmed"),
        ),
        # A public ACL that has no effect, because ACLs are disabled or ignored
        (
            {"publicAcl": True, "aclsDisabled": True, "effectiveBlock": OFF},
            ("fail", "medium", "potential"),
        ),
        (
            {
                "publicAcl": True,
                "aclsDisabled": False,
                "effectiveBlock": {**OFF, "IgnorePublicAcls": True},
            },
            ("fail", "medium", "potential"),
        ),
        # Not public, but nothing would stop it becoming public
        ({"effectiveBlock": OFF}, ("fail", "low", "potential")),
        # Fully blocked, whatever the policy says
        ({"effectiveBlock": ON, "publicPolicy": True}, ("pass", None, "none")),
        ({"effectiveBlock": ON, "publicPolicy": None}, ("pass", None, "none")),
        # Something that matters couldn't be read
        ({"effectiveBlock": OFF, "publicPolicy": None}, ("unknown", None, "unknown")),
        (
            {
                "publicPolicy": True,
                "effectiveBlock": {**ON, "RestrictPublicBuckets": None},
            },
            ("unknown", None, "unknown"),
        ),
        # One way in is definitely open, so the unreadable one doesn't matter
        (
            {
                "publicPolicy": True,
                "publicAcl": None,
                "aclsDisabled": None,
                "effectiveBlock": OFF,
            },
            ("fail", "critical", "confirmed"),
        ),
    ],
)
def test_s3_public_access(config, expected):
    result = ev.s3_public_access(bucket(**config), EMPTY)
    assert outcome(result) == expected
    expected_control = {"pass": "pass", "fail": "fail", "unknown": "unknown"}[expected[0]]
    assert result.controls == {"2.1.4": expected_control}


@pytest.mark.parametrize(
    ("rules", "status", "controls"),
    [
        ([rule("0.0.0.0/0", 22)], "fail", {"5.2": "fail", "5.3": "pass"}),
        ([rule("::/0", 22)], "fail", {"5.2": "pass", "5.3": "fail"}),
        ([rule("0.0.0.0/0", 0, 65535)], "fail", {"5.2": "fail", "5.3": "pass"}),
        ([rule("0.0.0.0/0", None, protocol="all")], "fail", {"5.2": "fail", "5.3": "pass"}),
        # The internet split in half
        (
            [rule("0.0.0.0/1", 22), rule("128.0.0.0/1", 22)],
            "fail",
            {"5.2": "fail", "5.3": "pass"},
        ),
        # A prefix list that contains the whole internet
        (
            [rule("pl-1", 22, cidrs=["0.0.0.0/0"])],
            "fail",
            {"5.2": "fail", "5.3": "pass"},
        ),
        ([rule("pl-1", 22, cidrs=None)], "unknown", {"5.2": "unknown", "5.3": "unknown"}),
        ([rule("0.0.0.0/1", 22)], "pass", {"5.2": "pass", "5.3": "pass"}),
        ([rule("10.0.0.0/8", 22)], "pass", {"5.2": "pass", "5.3": "pass"}),
        ([rule("sg-2", 22, cidrs=[])], "pass", {"5.2": "pass", "5.3": "pass"}),
        ([rule("0.0.0.0/0", 443)], "pass", {"5.2": "pass", "5.3": "pass"}),
        ([rule("0.0.0.0/0", 22, protocol="udp")], "pass", {"5.2": "pass", "5.3": "pass"}),
        ([], "pass", {"5.2": "pass", "5.3": "pass"}),
    ],
)
def test_ssh_rules(rules, status, controls):
    result = ev.sg_ssh(group(*rules), EMPTY)
    assert (result.status, result.controls) == (status, controls)


@pytest.mark.parametrize(
    ("attached", "public", "severity", "exposure"),
    [
        (3, 1, "high", "likely"),
        (3, 0, "medium", "potential"),
        (0, 0, "low", "potential"),
        (None, None, "high", "unknown"),
    ],
)
def test_an_open_port_is_rated_by_what_uses_it(attached, public, severity, exposure):
    open_group = group(rule("0.0.0.0/0", 3389), attached=attached, public=public)
    result = ev.sg_rdp(open_group, EMPTY)
    assert outcome(result) == ("fail", severity, exposure)


def test_rdp_also_uses_udp():
    assert ev.sg_rdp(group(rule("0.0.0.0/0", 3389, protocol="udp")), EMPTY).status == "fail"


def test_a_fix_command_is_only_given_when_it_matches_exactly():
    exact = ev.sg_ssh(group(rule("0.0.0.0/0", 22)), EMPTY)
    assert "--port 22 --cidr 0.0.0.0/0" in exact.cli
    # Removing port 22 from a range isn't possible, so AWS would reject it
    assert ev.sg_ssh(group(rule("0.0.0.0/0", 0, 65535)), EMPTY).cli is None
    two = group(rule("0.0.0.0/0", 22), rule("::/0", 22))
    assert ev.sg_ssh(two, EMPTY).cli is None


@pytest.mark.parametrize(
    ("config", "groups", "expected"),
    [
        ({}, [group(rule("0.0.0.0/0", 5432))], ("fail", "critical", "likely")),
        ({}, [group(rule("10.0.0.0/8", 5432))], ("fail", "medium", "potential")),
        ({}, [group(rule("0.0.0.0/0", 443))], ("fail", "medium", "potential")),
        ({}, [], ("fail", "high", "unknown")),
        ({"port": None}, [group()], ("fail", "high", "unknown")),
        (
            {"publiclyAccessible": False},
            [group(rule("0.0.0.0/0", 5432))],
            ("pass", None, "none"),
        ),
        ({"publiclyAccessible": None}, [], ("unknown", None, "unknown")),
    ],
)
def test_rds_public_access_considers_security_groups(config, groups, expected):
    db = database(**config)
    assert outcome(ev.rds_public(db, discovery(db, *groups))) == expected


@pytest.mark.parametrize(
    ("config", "status"),
    [
        ({"consoleAccess": True, "mfaEnabled": False}, "fail"),
        ({"consoleAccess": True, "mfaEnabled": True}, "pass"),
        # Only has access keys, so there's no sign-in for MFA to protect
        ({"consoleAccess": False, "mfaEnabled": False}, "not_applicable"),
        ({"consoleAccess": None, "mfaEnabled": False}, "unknown"),
        ({"consoleAccess": True, "mfaEnabled": None}, "unknown"),
        ({"consoleAccess": None, "mfaEnabled": True}, "pass"),
    ],
)
def test_mfa_only_matters_for_people_who_can_sign_in(config, status):
    assert ev.iam_user_mfa(user(**config), EMPTY).status == status


@pytest.mark.parametrize("value", [True, False, None])
def test_simple_settings(value):
    status = {True: "pass", False: "fail", None: "unknown"}[value]
    assert ev.s3_versioning(bucket(versioning=value), EMPTY).status == status
    assert ev.ebs_encryption(volume(value), EMPTY).status == status
    assert ev.rds_encryption(database(storageEncrypted=value), EMPTY).status == status


@pytest.mark.parametrize(
    ("value", "status"),
    [("SSE-S3", "pass"), ("SSE-KMS", "pass"), ("none", "fail"), (None, "unknown")],
)
def test_s3_encryption(value, status):
    assert ev.s3_encryption(bucket(encryption=value), EMPTY).status == status


@pytest.mark.parametrize(
    ("trails", "failed", "status"),
    [
        ([trail()], (), "pass"),
        ([trail("bad", isLogging=False), trail("good")], (), "pass"),
        ([], (), "fail"),
        ([trail(multiRegion=False)], (), "fail"),
        ([trail(isLogging=False)], (), "fail"),
        ([trail(deliveryError="AccessDenied")], (), "fail"),
        ([trail(managementEvents="write_only")], (), "fail"),
        ([trail(isLogging=None)], (), "unknown"),
        # Unreadable, but a single-region trail can't pass anyway
        ([trail(isLogging=None, multiRegion=False)], (), "fail"),
        # Trails couldn't be listed, so none found doesn't mean none exist
        ([], ((TRAIL, "global"),), "unknown"),
        ([trail()], ((TRAIL, "global"),), "pass"),
    ],
)
def test_cloudtrail(trails, failed, status):
    result = ev.cloudtrail_logging(account(), discovery(account(), *trails, failed=failed))
    assert result.status == status
    assert result.controls == {"3.1": status}


def _advanced(*fields):
    return {"AdvancedEventSelectors": [{"FieldSelectors": list(fields)}]}


MANAGEMENT = {"Field": "eventCategory", "Equals": ["Management"]}


@pytest.mark.parametrize(
    ("selectors", "expected"),
    [
        ({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]}, "all"),
        (
            {"EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}]},
            "write_only",
        ),
        ({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": False}]}, "none"),
        (_advanced(MANAGEMENT), "all"),
        (_advanced(MANAGEMENT, {"Field": "readOnly", "Equals": ["false"]}), "write_only"),
        (
            _advanced(MANAGEMENT, {"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]}),
            "all",
        ),
        (
            _advanced(MANAGEMENT, {"Field": "eventSource", "Equals": ["kms.amazonaws.com"]}),
            "none",
        ),
        (_advanced({"Field": "eventCategory", "Equals": ["Data"]}), "none"),
    ],
)
def test_management_event_selectors(selectors, expected):
    assert management_events(selectors) == expected


GOOD_CERT = {"name": "good", "expiresAt": days_ago(-30)}
OLD_CERT = {"name": "old", "expiresAt": days_ago(1)}


def unread(*names):
    return {"readErrors": [f"{name}: AccessDenied" for name in names]}


OPEN_DB = rule("0.0.0.0/0", 5432)
OLD_KEY = access_key(created=100, used=1)
UNUSED_KEY = access_key(created=60, used=None)


@pytest.mark.parametrize(
    ("check", "found", "status", "severity"),
    [
        (ev.sg_database, group(OPEN_DB, public=1), "fail", "high"),
        (ev.sg_database, group(OPEN_DB, public=0), "fail", "medium"),
        (ev.sg_database, group(OPEN_DB, attached=0), "fail", "low"),
        (ev.sg_database, group(rule("::/0", None, protocol="all"), public=1), "fail", "high"),
        (ev.sg_database, group(rule("10.0.0.0/8", 5432)), "pass", None),
        (ev.sg_database, group(rule("0.0.0.0/0", 443), public=1), "pass", None),
        (ev.sg_database, group(rule("pl-1", 3306, cidrs=None)), "unknown", None),
        (ev.sg_default, group(group_id="web"), "not_applicable", None),
        (ev.sg_default, group(group_id="default", attached=2), "fail", "medium"),
        (ev.sg_default, group(group_id="default", attached=0), "fail", "informational"),
        # Not knowing what uses it must not play it down
        (ev.sg_default, group(group_id="default", attached=None), "fail", "medium"),
        (ev.ec2_imdsv2, instance(), "pass", None),
        (ev.ec2_imdsv2, instance(imdsV2Required=False), "fail", "low"),
        (ev.ec2_imdsv2, instance(imdsV2Required=False, iamRole="app"), "fail", "medium"),
        (ev.ec2_imdsv2, instance(imdsV2Required=False, imdsEnabled=False), "pass", None),
        (ev.ec2_imdsv2, instance(imdsV2Required=None), "unknown", None),
        (ev.rds_minor_upgrades, database(), "pass", None),
        (ev.rds_minor_upgrades, database(autoMinorVersionUpgrade=False), "fail", "low"),
        (ev.rds_minor_upgrades, database(autoMinorVersionUpgrade=None), "unknown", None),
        (ev.rds_backups, database(), "pass", None),
        (ev.rds_backups, database(backupRetentionDays=0), "fail", "medium"),
        (ev.rds_backups, database(backupRetentionDays=None), "unknown", None),
        (ev.rds_backups, database(backupRetentionDays=0, replicaOf="db"), "not_applicable", None),
        (ev.rds_deletion_protection, database(), "pass", None),
        (ev.rds_deletion_protection, database(deletionProtection=False), "fail", "low"),
        (
            ev.rds_deletion_protection,
            database(deletionProtection=False, cluster="c"),
            "not_applicable",
            None,
        ),
        (ev.root_mfa, account(), "pass", None),
        (ev.root_mfa, account(rootMfa=False), "fail", "critical"),
        # An older response doesn't say whether there is a password
        (ev.root_mfa, account(rootMfa=False, rootPassword=None), "fail", "critical"),
        (ev.root_mfa, account(rootMfa=False, rootPassword=False), "not_applicable", None),
        (ev.root_mfa, account(rootMfa=None, rootPassword=None), "unknown", None),
        (ev.root_access_key, account(), "pass", None),
        (ev.root_access_key, account(rootAccessKeys=True), "fail", "critical"),
        (ev.root_access_key, account(rootAccessKeys=None), "unknown", None),
        (ev.password_length, account(), "pass", None),
        (ev.password_length, account(passwordMinLength=13), "fail", "medium"),
        (ev.password_length, account(passwordMinLength=None), "unknown", None),
        (ev.password_reuse, account(), "pass", None),
        (ev.password_reuse, account(passwordReusePrevention=0), "fail", "low"),
        (ev.password_reuse, account(passwordReusePrevention=23), "fail", "low"),
        (ev.password_reuse, account(passwordReusePrevention=None), "unknown", None),
        (ev.ebs_default_encryption, account(), "pass", None),
        (
            ev.ebs_default_encryption,
            account(ebsEncryptionByDefault={"a": True, "b": False, "c": None}),
            "fail",
            "medium",
        ),
        (
            ev.ebs_default_encryption,
            account(ebsEncryptionByDefault={"a": True, "c": None}),
            "unknown",
            None,
        ),
        (ev.iam_unused_credentials, user(), "pass", None),
        (ev.iam_unused_credentials, user(consoleAccess=False), "not_applicable", None),
        (ev.iam_unused_credentials, user(passwordLastUsedAt=days_ago(46)), "fail", "medium"),
        # Never used: counts from the day it was created
        (
            ev.iam_unused_credentials,
            user(passwordLastUsedAt=None, passwordCreatedAt=days_ago(46)),
            "fail",
            "medium",
        ),
        (
            ev.iam_unused_credentials,
            user(passwordLastUsedAt=None, passwordCreatedAt=days_ago(3)),
            "pass",
            None,
        ),
        (ev.iam_unused_credentials, user(accessKeys=[UNUSED_KEY]), "fail", "medium"),
        (
            ev.iam_unused_credentials,
            user(accessKeys=[access_key(60, None, active=False)]),
            "pass",
            None,
        ),
        # "Couldn't read when it was used" isn't "never used"
        (
            ev.iam_unused_credentials,
            user(accessKeys=[UNUSED_KEY], **unread("access key last used")),
            "unknown",
            None,
        ),
        (ev.iam_unused_credentials, user(**unread("access keys")), "unknown", None),
        (ev.iam_unused_credentials, user(consoleAccess=None), "unknown", None),
        (ev.iam_key_rotation, user(), "not_applicable", None),
        (ev.iam_key_rotation, user(accessKeys=[access_key(89)]), "pass", None),
        (ev.iam_key_rotation, user(accessKeys=[OLD_KEY]), "fail", "medium"),
        (
            ev.iam_key_rotation,
            user(accessKeys=[access_key(100, active=False)]),
            "not_applicable",
            None,
        ),
        (ev.iam_key_rotation, user(**unread("access keys")), "unknown", None),
        (ev.iam_one_active_key, user(accessKeys=[access_key(1)]), "pass", None),
        (ev.iam_one_active_key, user(accessKeys=[access_key(1), access_key(2)]), "fail", "low"),
        (
            ev.iam_one_active_key,
            user(accessKeys=[access_key(1), access_key(2, active=False)]),
            "pass",
            None,
        ),
        (ev.iam_one_active_key, user(**unread("access keys")), "unknown", None),
        (ev.iam_direct_policies, user(), "pass", None),
        (ev.iam_direct_policies, user(policies=["Admin"]), "fail", "low"),
        (ev.iam_direct_policies, user(**unread("inline policies")), "unknown", None),
        (ev.trail_validation, trail(), "pass", None),
        (ev.trail_validation, trail(logFileValidation=False), "fail", "low"),
        (ev.trail_kms, trail(), "pass", None),
        (ev.trail_kms, trail(kmsEncrypted=False), "fail", "low"),
        (ev.s3_https_only, bucket(), "pass", None),
        (ev.s3_https_only, bucket(httpDenied=False), "fail", "low"),
        (ev.s3_https_only, bucket(httpDenied=None), "unknown", None),
        (ev.vpc_flow_logs, vpc(), "pass", None),
        (ev.vpc_flow_logs, vpc(flowLogs=False), "fail", "medium"),
        (ev.vpc_flow_logs, vpc(flowLogs=False, isDefault=True), "fail", "low"),
        (ev.vpc_flow_logs, vpc(flowLogs=None), "unknown", None),
        (ev.kms_rotation, kms_key(), "pass", None),
        (ev.kms_rotation, kms_key(rotationEnabled=False), "fail", "low"),
        (ev.kms_rotation, kms_key(rotationEnabled=None), "unknown", None),
        (ev.kms_rotation, kms_key(state="PendingDeletion"), "not_applicable", None),
        (ev.kms_rotation, kms_key(rotatable=False), "not_applicable", None),
        # The key's own policy can stop us reading anything about it
        (
            ev.kms_rotation,
            kms_key(state=None, rotatable=None, rotationEnabled=None),
            "unknown",
            None,
        ),
        (ev.efs_encryption, file_system(), "pass", None),
        (ev.efs_encryption, file_system(False), "fail", "medium"),
        (ev.iam_admin_policy, policy(), "pass", None),
        (ev.iam_admin_policy, policy(allowsEverything=True), "fail", "medium"),
        (ev.iam_admin_policy, policy(allowsEverything=None), "unknown", None),
        (ev.root_hardware_mfa, account(), "pass", None),
        (ev.root_hardware_mfa, account(rootVirtualMfa=True), "fail", "low"),
        (ev.root_hardware_mfa, account(rootMfa=False), "fail", "low"),
        (ev.root_hardware_mfa, account(rootVirtualMfa=None), "unknown", None),
        (ev.root_hardware_mfa, account(rootPassword=False), "not_applicable", None),
        (ev.support_role, account(), "pass", None),
        (ev.support_role, account(supportRoles=[]), "fail", "low"),
        (ev.support_role, account(supportRoles=None), "unknown", None),
        (ev.expired_certificates, account(), "pass", None),
        (ev.expired_certificates, account(serverCertificates=[GOOD_CERT]), "pass", None),
        (
            ev.expired_certificates,
            account(serverCertificates=[GOOD_CERT, OLD_CERT]),
            "fail",
            "low",
        ),
        (ev.expired_certificates, account(serverCertificates=None), "unknown", None),
        (ev.access_analyzer, account(), "pass", None),
        (ev.access_analyzer, account(accessAnalyzer={"a": True, "b": False}), "fail", "low"),
        (ev.access_analyzer, account(accessAnalyzer={"a": True, "b": None}), "unknown", None),
        (ev.config_recording, account(configRecording={"a": False}), "fail", "medium"),
        (ev.security_hub, account(securityHub={"a": False}), "fail", "low"),
    ],
)
def test_the_simpler_checks(check, found, status, severity):
    result = check(found, discovery(found))
    assert (result.status, result.severity if status == "fail" else None) == (status, severity)
    # A control is only reported as passed or failed when the check decided
    if status in ("pass", "fail", "unknown"):
        assert set(result.controls.values()) <= {status}


@pytest.mark.parametrize(
    ("buckets", "status"),
    [
        ([bucket()], "pass"),
        ([bucket(accessLogging=False)], "fail"),
        ([bucket(accessLogging=None)], "unknown"),
        ([bucket("other", accessLogging=False)], "unknown"),  # in another account
    ],
)
def test_the_trail_buckets_access_logging(buckets, status):
    result = ev.trail_bucket_logging(trail(), discovery(trail(), *buckets))
    assert (result.status, result.controls) == (status, {"3.4": status})


ALLOW_ALL = acl_rule(100, True)


@pytest.mark.parametrize(
    ("rules", "status", "control"),
    [
        ([], "pass", "pass"),
        ([ALLOW_ALL], "fail", "fail"),
        # The lowest number wins
        ([ALLOW_ALL, acl_rule(50, False)], "pass", "pass"),
        ([ALLOW_ALL, acl_rule(150, False)], "fail", "fail"),
        # Denying SSH alone leaves RDP open
        ([ALLOW_ALL, acl_rule(50, False, port=22, protocol="tcp")], "fail", "fail"),
        (
            [
                ALLOW_ALL,
                acl_rule(50, False, port=22, protocol="tcp"),
                acl_rule(51, False, port=3389, protocol="tcp"),
            ],
            "fail",  # RDP over UDP
            "fail",
        ),
        (
            [
                ALLOW_ALL,
                acl_rule(50, False, port=22, protocol="tcp"),
                acl_rule(51, False, port=3389, protocol="tcp"),
                acl_rule(52, False, port=3389, protocol="udp"),
            ],
            "pass",
            "pass",
        ),
        ([acl_rule(100, True, "10.0.0.0/8")], "pass", "pass"),
        ([acl_rule(100, True, port=443, protocol="tcp")], "pass", "pass"),
        ([acl_rule(1, True, "0.0.0.0/1"), acl_rule(2, True, "128.0.0.0/1")], "fail", "fail"),
        ([acl_rule(100, True, "::/0")], "fail", "pass"),  # the control is about IPv4
    ],
)
def test_network_acls(rules, status, control):
    result = ev.network_acl_admin_ports(network_acl(*rules), EMPTY)
    assert (result.status, result.controls) == (status, {"5.1": control})


def test_an_unused_network_acl_matters_less():
    used, unused = (
        ev.network_acl_admin_ports(network_acl(ALLOW_ALL, subnets=n), EMPTY) for n in (1, 0)
    )
    assert (used.severity, unused.severity) == ("low", "informational")


@pytest.mark.parametrize(
    ("trails", "failed", "write", "read"),
    [
        ([trail()], (), "pass", "pass"),
        ([trail(s3ObjectEvents="write_only")], (), "pass", "fail"),
        ([trail(s3ObjectEvents="read_only")], (), "fail", "pass"),
        ([trail(s3ObjectEvents="none")], (), "fail", "fail"),
        ([trail(multiRegion=False)], (), "fail", "fail"),
        ([trail(isLogging=False)], (), "fail", "fail"),
        ([trail(s3ObjectEvents=None)], (), "unknown", "unknown"),
        ([], (), "fail", "fail"),
        ([], ((TRAIL, "global"),), "unknown", "unknown"),
    ],
)
def test_s3_object_logging(trails, failed, write, read):
    found = discovery(account(), *trails, failed=failed)
    results = ev.s3_write_logging(account(), found), ev.s3_read_logging(account(), found)
    assert [r.status for r in results] == [write, read]


def _data(values, kind="All"):
    resources = [{"Type": "AWS::S3::Object", "Values": values}]
    return {"EventSelectors": [{"ReadWriteType": kind, "DataResources": resources}]}


S3_DATA = [
    {"Field": "eventCategory", "Equals": ["Data"]},
    {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
]


@pytest.mark.parametrize(
    ("selectors", "expected"),
    [
        ({}, "none"),
        (_data(["arn:aws:s3"]), "all"),
        (_data(["arn:aws:s3:::"], "WriteOnly"), "write_only"),
        (_data(["arn:aws:s3:::one-bucket/"]), "none"),
        (_advanced(*S3_DATA), "all"),
        (_advanced(*S3_DATA, {"Field": "readOnly", "Equals": ["true"]}), "read_only"),
        (
            _advanced(
                *S3_DATA, {"Field": "resources.ARN", "StartsWith": ["arn:aws:s3:::one-bucket/"]}
            ),
            "none",
        ),
        (_advanced({"Field": "eventCategory", "Equals": ["Management"]}), "none"),
    ],
)
def test_s3_object_event_selectors(selectors, expected):
    assert s3_object_events(selectors) == expected


HTTPS_ONLY = {
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": ["arn:aws:s3:::data", "arn:aws:s3:::data/*"],
    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
}


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, True),
        ({"Principal": {"AWS": "*"}, "Action": ["s3:*"]}, True),
        ({"Condition": {"Bool": {"AWS:securetransport": ["false"]}}}, True),
        ({"Effect": "Allow"}, False),
        ({"Principal": {"AWS": "arn:aws:iam::123456789012:root"}}, False),
        ({"Action": "s3:PutObject"}, False),
        ({"Resource": "arn:aws:s3:::data"}, False),  # the bucket, not its objects
        ({"Resource": "arn:aws:s3:::data/private/*"}, False),
        ({"Condition": {"Bool": {"aws:SecureTransport": "true"}}}, False),
        (
            {
                "Condition": {
                    "Bool": {"aws:SecureTransport": "false"},
                    "StringEquals": {"aws:PrincipalOrgID": "o-1"},
                }
            },
            False,
        ),
        ({"Condition": {}}, False),
    ],
)
def test_a_policy_that_denies_http(changes, expected):
    document = {"Statement": [{**HTTPS_ONLY, **changes}]}
    assert denies_http(json.dumps(document), "data") is expected


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        ({"Effect": "Allow", "Action": "*", "Resource": "*"}, True),
        ({"Effect": "Allow", "Action": ["s3:Get*", "*:*"], "Resource": ["*"]}, True),
        ({"Effect": "Deny", "Action": "*", "Resource": "*"}, False),
        ({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}, False),
        ({"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::data"}, False),
        ({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}, False),
    ],
)
def test_a_policy_that_allows_everything(statement, expected):
    assert allows_everything({"Statement": statement}) is expected
    assert allows_everything({"Statement": [statement]}) is expected


def test_checks_only_use_controls_they_declare():
    found = discovery(
        bucket(),
        group(OPEN_DB),
        database(),
        user(accessKeys=[OLD_KEY]),
        volume(False),
        trail(),
        account(),
        instance(),
        network_acl(ALLOW_ALL),
        vpc(),
        kms_key(),
        file_system(),
        policy(),
    )
    for _, checked, result in evaluate(found):
        assert result.reason != "This check couldn't be completed.", checked.id
        assert set(result.controls) <= set(checked.controls), checked.id


def test_an_unreadable_setting_does_not_change_exposure():
    result = ev.rds_minor_upgrades(database(autoMinorVersionUpgrade=None), EMPTY)
    assert (result.status, result.exposure) == ("unknown", "none")


def test_a_crash_in_a_rule_counts_as_unknown():
    broken = bucket()
    del broken.configuration["effectiveBlock"]
    results = {r.id: res for _, r, res in evaluate(discovery(broken))}
    assert results["aws-s3-public-access"].status == "unknown"
    assert results["aws-s3-public-access"].controls == {"2.1.4": "unknown"}
    assert results["aws-s3-versioning"].status == "pass"


def test_the_same_data_always_gives_the_same_result():
    found = discovery(
        bucket(effectiveBlock=OFF), group(rule("0.0.0.0/0", 22)), database(), account(), user()
    )
    assert [r for _, _, r in evaluate(found)] == [r for _, _, r in evaluate(found)]


@pytest.mark.parametrize(
    ("exposures", "expected"),
    [
        ([], "none"),
        (["none", "potential"], "potential"),
        (["potential", "confirmed"], "confirmed"),
        (["none", "unknown"], "unknown"),
        (["potential", "unknown"], "unknown"),
        (["likely", "unknown"], "likely"),
    ],
)
def test_an_assets_exposure_is_its_worst(exposures, expected):
    assert asset_exposure([Result("pass", "", exposure=e) for e in exposures]) == expected
