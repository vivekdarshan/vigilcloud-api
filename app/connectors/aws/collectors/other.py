"""RDS instances, IAM users, roles and policies, CloudTrail trails and the account itself."""

from collections.abc import Callable, Iterator
from typing import Any

from app.connectors.aws.collectors.alarms import AlarmReader
from app.connectors.aws.collectors.common import Reader, iso, pages, tags_to_dict
from app.connectors.aws.sessions import AwsSession
from app.scanning.types import (
    ACCOUNT,
    DB_INSTANCE,
    IAM_POLICY,
    IAM_ROLE,
    IAM_USER,
    TRAIL,
    DiscoveredAsset,
)


def db_instances(session: AwsSession, region: str) -> Iterator[DiscoveredAsset]:
    rds = session.client("rds", region)
    for d in pages(rds, "describe_db_instances", "DBInstances"):
        yield DiscoveredAsset(
            category="database",
            resource_type=DB_INSTANCE,
            resource_id=d["DBInstanceArn"],
            name=d["DBInstanceIdentifier"],
            region=region,
            scope_region=region,
            tags=tags_to_dict(d.get("TagList")),
            configuration={
                "kind": "rds_instance",
                "engine": f"{d['Engine']} {d.get('EngineVersion', '')}".strip(),
                "instanceClass": d["DBInstanceClass"],
                "publiclyAccessible": d.get("PubliclyAccessible"),
                "storageEncrypted": d.get("StorageEncrypted"),
                "multiAz": d.get("MultiAZ"),
                "backupRetentionDays": d.get("BackupRetentionPeriod"),
                "autoMinorVersionUpgrade": d.get("AutoMinorVersionUpgrade"),
                # Aurora keeps backups and deletion protection on the cluster
                "cluster": d.get("DBClusterIdentifier"),
                "replicaOf": d.get("ReadReplicaSourceDBInstanceIdentifier"),
                "deletionProtection": d.get("DeletionProtection"),
                "port": d.get("Endpoint", {}).get("Port"),
                "securityGroupIds": [
                    g["VpcSecurityGroupId"] for g in d.get("VpcSecurityGroups", [])
                ],
            },
        )


def iam_users(session: AwsSession, _account_id: str) -> Iterator[DiscoveredAsset]:
    iam = session.client("iam")
    for u in pages(iam, "list_users", "Users"):
        name = u["UserName"]
        reader = Reader()

        def listed(operation: str, key: str, name: str = name) -> list[Any]:
            return list(pages(iam, operation, key, UserName=name))

        login = reader.read(
            "console access",
            lambda name=name: iam.get_login_profile(UserName=name)["LoginProfile"],
            absent={"NoSuchEntity": {}},
        )
        # Includes authenticator apps, security keys and passkeys
        mfa = reader.read(
            "MFA devices", lambda listed=listed: bool(listed("list_mfa_devices", "MFADevices"))
        )
        keys = reader.read(
            "access keys", lambda listed=listed: listed("list_access_keys", "AccessKeyMetadata")
        )
        access_keys = []
        for key in keys or []:
            key_id = key["AccessKeyId"]
            used = reader.read(
                "access key last used",
                lambda key_id=key_id: iam.get_access_key_last_used(AccessKeyId=key_id).get(
                    "AccessKeyLastUsed", {}
                ),
            )
            access_keys.append(
                {
                    # An identifier, not a secret. AWS never returns the secret.
                    "id": key_id,
                    "active": key["Status"] == "Active",
                    "createdAt": iso(key["CreateDate"]),
                    "lastUsedAt": iso((used or {}).get("LastUsedDate")),
                }
            )
        attached = reader.read(
            "attached policies",
            lambda listed=listed: listed("list_attached_user_policies", "AttachedPolicies"),
        )
        inline = reader.read(
            "inline policies", lambda listed=listed: listed("list_user_policies", "PolicyNames")
        )
        activity = [
            iso(u.get("PasswordLastUsed")),
            *(k["lastUsedAt"] for k in access_keys),
        ]
        yield DiscoveredAsset(
            category="identity",
            resource_type=IAM_USER,
            resource_id=u["Arn"],
            name=name,
            region="global",
            scope_region="global",
            configuration={
                "kind": "iam_user",
                "consoleAccess": None if login is None else bool(login),
                "passwordCreatedAt": iso((login or {}).get("CreateDate")),
                "passwordLastUsedAt": iso(u.get("PasswordLastUsed")),
                "mfaEnabled": mfa,
                "accessKeys": access_keys,
                "lastActivityAt": max((a for a in activity if a), default=None),
                "policies": [p["PolicyName"] for p in attached or []] + (inline or []),
                "readErrors": reader.errors,
            },
        )


def _trusted_entities(trust_policy: dict[str, Any]) -> list[str]:
    statements = trust_policy.get("Statement", [])
    found: set[str] = set()
    for statement in statements if isinstance(statements, list) else [statements]:
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal", {})
        for value in principal.values() if isinstance(principal, dict) else [principal]:
            found.update(value if isinstance(value, list) else [value])
    return sorted(found)


def iam_roles(session: AwsSession, _account_id: str) -> Iterator[DiscoveredAsset]:
    iam = session.client("iam")
    for r in pages(iam, "list_roles", "Roles"):
        if r["Path"].startswith("/aws-service-role/"):
            continue  # owned and locked by AWS
        name = r["RoleName"]
        reader = Reader()
        attached = reader.read(
            "attached policies",
            lambda name=name: list(
                pages(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name)
            ),
        )
        inline = reader.read(
            "inline policies",
            lambda name=name: list(pages(iam, "list_role_policies", "PolicyNames", RoleName=name)),
        )
        # Only GetRole says when a role was last used
        detail = reader.read("last used", lambda name=name: iam.get_role(RoleName=name)["Role"])
        yield DiscoveredAsset(
            category="identity",
            resource_type=IAM_ROLE,
            resource_id=r["Arn"],
            name=name,
            region="global",
            scope_region="global",
            configuration={
                "kind": "iam_role",
                "trustedEntities": _trusted_entities(r.get("AssumeRolePolicyDocument") or {}),
                "policies": [p["PolicyName"] for p in attached or []] + (inline or []),
                "lastUsedAt": iso((detail or {}).get("RoleLastUsed", {}).get("LastUsedDate")),
                "readErrors": reader.errors,
            },
        )


ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"


def allows_everything(document: dict[str, Any]) -> bool:
    """Whether a policy allows every action on every resource."""

    def has(value: Any, *wildcards: str) -> bool:
        return any(v in wildcards for v in (value if isinstance(value, list) else [value]))

    statements = document.get("Statement", [])
    return any(
        s.get("Effect") == "Allow"
        and has(s.get("Action"), "*", "*:*")
        and has(s.get("Resource"), "*")
        for s in (statements if isinstance(statements, list) else [statements])
    )


def iam_policies(session: AwsSession, _account_id: str) -> Iterator[DiscoveredAsset]:
    """Attached policies: the customer's own, and AWS's full administrator one."""
    iam = session.client("iam")
    for p in pages(iam, "list_policies", "Policies", OnlyAttached=True):
        arn = p["Arn"]
        aws_managed = arn.startswith("arn:aws:iam::aws:")
        if aws_managed and arn != ADMIN_POLICY:
            continue
        reader = Reader()
        # Only the answer is kept, not the policy
        everything = reader.read(
            "policy document",
            lambda arn=arn, version=p["DefaultVersionId"]: allows_everything(
                iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"][
                    "Document"
                ]
            ),
        )
        yield DiscoveredAsset(
            category="identity",
            resource_type=IAM_POLICY,
            resource_id=arn,
            name=p["PolicyName"],
            region="global",
            scope_region="global",
            configuration={
                "kind": "iam_policy",
                "awsManaged": aws_managed,
                "attachmentCount": p.get("AttachmentCount"),
                "allowsEverything": everything,
                "readErrors": reader.errors,
            },
        )


def _recorded(reads: bool, writes: bool) -> str:
    if reads and writes:
        return "all"
    return "read_only" if reads else "write_only" if writes else "none"


def _advanced(
    selectors: dict[str, Any], category: str
) -> Iterator[tuple[dict[str, Any], bool, bool]]:
    """Each advanced selector for one kind of event: (other filters, reads, writes)."""
    for s in selectors.get("AdvancedEventSelectors") or []:
        fields = {f["Field"]: f for f in s["FieldSelectors"]}
        if fields.pop("eventCategory", {}).get("Equals") != [category]:
            continue
        read_only = fields.pop("readOnly", {}).get("Equals")
        yield fields, read_only in (None, ["true"]), read_only in (None, ["false"])


def management_events(selectors: dict[str, Any]) -> str:
    """Which management (control-plane) events a trail records."""
    reads = writes = False
    for s in selectors.get("EventSelectors") or []:
        if s.get("IncludeManagementEvents", True):
            kind = s.get("ReadWriteType", "All")
            reads |= kind in ("All", "ReadOnly")
            writes |= kind in ("All", "WriteOnly")
    for other, r, w in _advanced(selectors, "Management"):
        # Trails often leave out noisy sources such as KMS. Any other filter
        # means it doesn't record everything.
        source = other.pop("eventSource", None)
        if other or (source and set(source) - {"Field", "NotEquals"}):
            continue
        reads |= r
        writes |= w
    return _recorded(reads, writes)


def s3_object_events(selectors: dict[str, Any]) -> str:
    """Which object-level events a trail records for every S3 bucket."""
    reads = writes = False
    for s in selectors.get("EventSelectors") or []:
        if any(
            r["Type"] == "AWS::S3::Object"
            and {"arn:aws:s3", "arn:aws:s3:::"} & set(r.get("Values", []))
            for r in s.get("DataResources", [])
        ):
            kind = s.get("ReadWriteType", "All")
            reads |= kind in ("All", "ReadOnly")
            writes |= kind in ("All", "WriteOnly")
    for other, r, w in _advanced(selectors, "Data"):
        # Any other filter, such as one bucket's name, leaves some objects out
        if other.pop("resources.type", {}).get("Equals") == ["AWS::S3::Object"] and not other:
            reads |= r
            writes |= w
    return _recorded(reads, writes)


def trails(session: AwsSession, account_id: str, regions: list[str]) -> Iterator[DiscoveredAsset]:
    # A region lists its own trails, plus copies of multi-region trails from
    # elsewhere. Those can live in a region we don't scan, so include copies
    # and keep each trail once.
    found: dict[str, dict[str, Any]] = {}
    for region in regions:
        client = session.client("cloudtrail", region)
        for t in client.describe_trails(includeShadowTrails=True)["trailList"]:
            found.setdefault(t["TrailARN"], t)

    alarm_reader = AlarmReader(session, account_id)
    for arn, t in found.items():
        home = t.get("HomeRegion") or arn.split(":")[3]
        client = session.client("cloudtrail", home)
        reader = Reader()
        status = reader.read("status", lambda c=client, arn=arn: c.get_trail_status(Name=arn))
        events = reader.read(
            "event selectors", lambda c=client, arn=arn: c.get_event_selectors(TrailName=arn)
        )
        yield DiscoveredAsset(
            category="logging",
            resource_type=TRAIL,
            resource_id=arn,
            name=t["Name"],
            region=home,
            scope_region="global",
            configuration={
                "kind": "cloudtrail_trail",
                "multiRegion": bool(t.get("IsMultiRegionTrail")),
                "isLogging": status["IsLogging"] if status else None,
                "deliveryError": (status.get("LatestDeliveryError") or None) if status else None,
                "managementEvents": None if events is None else management_events(events),
                "s3ObjectEvents": None if events is None else s3_object_events(events),
                "logFileValidation": bool(t.get("LogFileValidationEnabled")),
                "kmsEncrypted": bool(t.get("KmsKeyId")),
                "s3Bucket": t.get("S3BucketName"),
                "logGroup": t.get("CloudWatchLogsLogGroupArn"),
                "logFilters": alarm_reader.read(t.get("CloudWatchLogsLogGroupArn"), reader),
                "organizationTrail": bool(t.get("IsOrganizationTrail")),
                "readErrors": reader.errors,
            },
        )


def _records_all(config: Any) -> bool:
    """Whether AWS Config records every resource type in a region."""
    running = {
        s["name"]
        for s in config.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
        if s.get("recording") and str(s.get("lastStatus", "")).upper() != "FAILURE"
    }
    return any(
        r["name"] in running and r.get("recordingGroup", {}).get("allSupported")
        for r in config.describe_configuration_recorders()["ConfigurationRecorders"]
    )


def _finds_external_access(analyzer: Any) -> bool:
    # The other types look for unused access instead
    return any(
        a["type"] in ("ACCOUNT", "ORGANIZATION") and a["status"] == "ACTIVE"
        for a in pages(analyzer, "list_analyzers", "analyzers")
    )


def _root_uses_virtual_mfa(iam: Any) -> bool:
    return any(
        d.get("User", {}).get("Arn", "").endswith(":root")
        or d["SerialNumber"].endswith(":mfa/root-account-mfa-device")
        for d in pages(iam, "list_virtual_mfa_devices", "VirtualMFADevices")
    )


def account(session: AwsSession, account_id: str, regions: list[str]) -> Iterator[DiscoveredAsset]:
    """Account-wide settings. Also gives checks like "is there a trail?" something
    to attach to."""
    iam = session.client("iam")
    reader = Reader()
    summary = reader.read("account summary", lambda: iam.get_account_summary()["SummaryMap"])

    def flag(name: str) -> bool | None:
        value = (summary or {}).get(name)
        return None if value is None else value > 0

    password_policy = reader.read(
        "password policy",
        lambda: iam.get_account_password_policy()["PasswordPolicy"],
        absent={"NoSuchEntity": {}},
    )
    virtual_mfa = reader.read("root MFA type", lambda: _root_uses_virtual_mfa(iam))
    support_roles = reader.read(
        "support access",
        lambda: [
            r["RoleName"]
            for r in pages(
                iam,
                "list_entities_for_policy",
                "PolicyRoles",
                PolicyArn="arn:aws:iam::aws:policy/AWSSupportAccess",
            )
        ],
        absent={"NoSuchEntity": []},
    )
    certificates = reader.read(
        "server certificates",
        lambda: [
            {"name": c["ServerCertificateName"], "expiresAt": iso(c.get("Expiration"))}
            for c in pages(iam, "list_server_certificates", "ServerCertificateMetadataList")
        ],
    )

    def by_region(
        name: str, service: str, call: Callable[[Any], bool], absent: dict[str, Any] | None = None
    ) -> dict[str, bool | None]:
        return {
            region: reader.read(
                f"{name} in {region}",
                lambda region=region: call(session.client(service, region)),
                absent,
            )
            for region in regions
        }

    yield DiscoveredAsset(
        category="identity",
        resource_type=ACCOUNT,
        resource_id=f"arn:aws:iam::{account_id}:root",
        name=f"AWS account {account_id}",
        region="global",
        scope_region="global",
        configuration={
            "kind": "aws_account",
            "accountId": account_id,
            "rootPassword": flag("AccountPasswordPresent"),
            "rootMfa": flag("AccountMFAEnabled"),
            "rootAccessKeys": flag("AccountAccessKeysPresent"),
            # Without a policy, AWS asks for 8 characters and allows reuse
            "passwordMinLength": None
            if password_policy is None
            else password_policy.get("MinimumPasswordLength", 8),
            "passwordReusePrevention": None
            if password_policy is None
            else password_policy.get("PasswordReusePrevention", 0),
            "rootVirtualMfa": virtual_mfa,
            "supportRoles": support_roles,
            "serverCertificates": certificates,
            "ebsEncryptionByDefault": by_region(
                "EBS default encryption",
                "ec2",
                lambda c: c.get_ebs_encryption_by_default()["EbsEncryptionByDefault"],
            ),
            "accessAnalyzer": by_region(
                "Access Analyzer", "accessanalyzer", _finds_external_access
            ),
            "configRecording": by_region("AWS Config", "config", _records_all),
            "securityHub": by_region(
                "Security Hub",
                "securityhub",
                lambda c: bool(c.describe_hub()),
                # What AWS answers when Security Hub is off
                absent={"InvalidAccessException": False, "ResourceNotFoundException": False},
            ),
            "readErrors": reader.errors,
        },
    )
