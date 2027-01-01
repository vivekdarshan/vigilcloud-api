"""Ready-made discovery data and a way to save it as a finished scan."""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import insert

from app.core.db import api_engine, tenant_transaction, worker_engine
from app.models import ScanJob
from app.scanning.engine import Job, save_scan
from app.scanning.rules.alarms import ACTIVITIES
from app.scanning.types import (
    ACCOUNT,
    BUCKET,
    DB_INSTANCE,
    FILE_SYSTEM,
    IAM_POLICY,
    IAM_USER,
    INSTANCE,
    KMS_KEY,
    NETWORK_ACL,
    SECURITY_GROUP,
    TRAIL,
    VOLUME,
    VPC,
    DiscoveredAsset,
    Discovery,
    ScopeResult,
)
from app.worker.main import claim

REGION = "us-east-1"
LOG_GROUP = "arn:aws:logs:us-east-1:123456789012:log-group:trail-logs:*"
ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
OFF = dict.fromkeys(ON, False)


def asset(resource_type: str, resource_id: str, config: dict[str, Any], region: str = REGION):
    is_global = resource_type in (BUCKET, IAM_USER, IAM_POLICY, TRAIL, ACCOUNT)
    return DiscoveredAsset(
        category="storage",
        resource_type=resource_type,
        resource_id=resource_id,
        name=resource_id,
        region=region if not is_global or resource_type in (BUCKET, TRAIL) else "global",
        scope_region="global" if is_global else region,
        configuration=config,
    )


def bucket(name: str = "data", **config) -> DiscoveredAsset:
    return asset(
        BUCKET,
        name,
        {
            "publicPolicy": False,
            "httpDenied": True,
            "publicAcl": False,
            "aclsDisabled": True,
            "effectiveBlock": ON,
            "bucketBlock": ON,
            "accountBlock": OFF,
            "organization": {"member": False, "blockPublicAccess": False, "errors": []},
            "encryption": "SSE-S3",
            "versioning": True,
            "accessLogging": True,
            **config,
        },
    )


def rule(source: str, start: int | None, end: int | None = None, protocol: str = "tcp", **extra):
    return {
        "protocol": protocol,
        "ports": "",
        "fromPort": start,
        "toPort": start if end is None else end,
        "source": source,
        "cidrs": [source],
        "description": None,
        **extra,
    }


def group(*rules, group_id: str = "sg-1", attached: int | None = 1, public: int | None = 0):
    return asset(
        SECURITY_GROUP,
        group_id,
        {
            "inboundRules": list(rules),
            "outboundRuleCount": 1,
            "attachedResources": attached,
            "publicResources": public,
        },
    )


def database(**config) -> DiscoveredAsset:
    return asset(
        DB_INSTANCE,
        "db-1",
        {
            "publiclyAccessible": True,
            "storageEncrypted": True,
            "port": 5432,
            "securityGroupIds": ["sg-1"],
            "autoMinorVersionUpgrade": True,
            "backupRetentionDays": 7,
            "deletionProtection": True,
            "cluster": None,
            "replicaOf": None,
            **config,
        },
    )


def user(**config) -> DiscoveredAsset:
    return asset(
        IAM_USER,
        "alice",
        {
            "consoleAccess": True,
            "mfaEnabled": False,
            "passwordCreatedAt": days_ago(1),
            "passwordLastUsedAt": days_ago(1),
            "accessKeys": [],
            "policies": [],
            **config,
        },
    )


def days_ago(days: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).isoformat()


def access_key(created: int, used: int | None = 0, active: bool = True, key_id: str = "AKIA1"):
    return {
        "id": key_id,
        "active": active,
        "createdAt": days_ago(created),
        "lastUsedAt": None if used is None else days_ago(used),
    }


def instance(**config) -> DiscoveredAsset:
    return asset(
        INSTANCE,
        "i-1",
        {"imdsEnabled": True, "imdsV2Required": True, "iamRole": None, **config},
    )


def volume(encrypted: bool | None) -> DiscoveredAsset:
    return asset(VOLUME, "vol-1", {"encrypted": encrypted})


def trail(name: str = "main", **config) -> DiscoveredAsset:
    return asset(
        TRAIL,
        name,
        {
            "multiRegion": True,
            "isLogging": True,
            "deliveryError": None,
            "managementEvents": "all",
            "s3ObjectEvents": "all",
            "logFileValidation": True,
            "kmsEncrypted": True,
            "s3Bucket": "data",
            "logGroup": LOG_GROUP,
            "logFilters": [log_filter(a.pattern) for a in ACTIVITIES],
            **config,
        },
    )


def log_filter(pattern: str, **config) -> dict[str, Any]:
    return {"filter": "f", "pattern": pattern, "alarms": ["a"], "notifies": True, **config}


def account(**config) -> DiscoveredAsset:
    return asset(
        ACCOUNT,
        "root",
        {
            "rootPassword": True,
            "rootMfa": True,
            "rootAccessKeys": False,
            "passwordMinLength": 14,
            "passwordReusePrevention": 24,
            "ebsEncryptionByDefault": {REGION: True},
            "rootVirtualMfa": False,
            "supportRoles": ["support"],
            "serverCertificates": [],
            "accessAnalyzer": {REGION: True},
            "configRecording": {REGION: True},
            "securityHub": {REGION: True},
            **config,
        },
    )


def acl_rule(number: int, allow: bool, source="0.0.0.0/0", port=None, protocol="all"):
    return {
        "number": number,
        "allow": allow,
        "protocol": protocol,
        "fromPort": port,
        "toPort": port,
        "source": source,
    }


def network_acl(*rules, subnets: int = 1) -> DiscoveredAsset:
    config = {"isDefault": False, "subnetCount": subnets, "inboundRules": list(rules)}
    return asset(NETWORK_ACL, "acl-1", config)


def vpc(**config) -> DiscoveredAsset:
    return asset(VPC, "vpc-1", {"isDefault": False, "flowLogs": True, **config})


def kms_key(**config) -> DiscoveredAsset:
    defaults = {"state": "Enabled", "rotatable": True, "rotationEnabled": True}
    return asset(KMS_KEY, "arn:aws:kms:us-east-1:123456789012:key/1", {**defaults, **config})


def file_system(encrypted: bool | None = True) -> DiscoveredAsset:
    return asset(FILE_SYSTEM, "fs-1", {"encrypted": encrypted})


def policy(**config) -> DiscoveredAsset:
    defaults = {"awsManaged": False, "attachmentCount": 1, "allowsEverything": False}
    return asset(IAM_POLICY, "admin", {**defaults, **config})


ALL_SCOPES = [
    (BUCKET, "global"),
    (IAM_USER, "global"),
    (TRAIL, "global"),
    (ACCOUNT, "global"),
    (SECURITY_GROUP, REGION),
    (VOLUME, REGION),
    (DB_INSTANCE, REGION),
    (IAM_POLICY, "global"),
    (VPC, REGION),
    (NETWORK_ACL, REGION),
    (KMS_KEY, REGION),
    (FILE_SYSTEM, REGION),
]


def discovery(*assets: DiscoveredAsset, failed: tuple = ()) -> Discovery:
    return Discovery(
        regions=[REGION],
        assets=list(assets),
        scopes=[
            ScopeResult(t, r, (t, r) not in failed, "AccessDenied" if (t, r) in failed else None)
            for t, r in ALL_SCOPES
        ],
    )


def queue(tenant_id: UUID, account_id: UUID) -> UUID:
    scan_id = uuid4()
    with tenant_transaction(api_engine(), tenant_id) as db:
        db.execute(
            insert(ScanJob).values(
                id=scan_id, tenant_id=tenant_id, cloud_account_id=account_id, trigger="manual"
            )
        )
    return scan_id


def start(tenant_id: UUID, account_id: UUID, worker: str = "test-worker") -> Job:
    scan_id = queue(tenant_id, account_id)
    job = claim(worker_engine(), worker)
    assert job is not None and job.scan_id == scan_id
    return job


def scan(tenant_id: UUID, account_id: UUID, found: Discovery) -> str:
    return save_scan(worker_engine(), start(tenant_id, account_id), found)
