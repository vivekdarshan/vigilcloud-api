"""One vocabulary for resource types across clouds.

An S3 bucket, an Azure storage container and a GCS bucket are all
"storage.bucket", so the inventory and policies can treat them alike.
"""

from app.scanning.types import (
    ACCOUNT,
    BUCKET,
    DB_INSTANCE,
    FILE_SYSTEM,
    IAM_POLICY,
    IAM_ROLE,
    IAM_USER,
    INSTANCE,
    KMS_KEY,
    NETWORK_ACL,
    SECURITY_GROUP,
    TRAIL,
    VOLUME,
    VPC,
)

NORMALIZED_TYPES: dict[str, str] = {
    INSTANCE: "compute.instance",
    VOLUME: "storage.volume",
    BUCKET: "storage.bucket",
    DB_INSTANCE: "database.instance",
    SECURITY_GROUP: "network.firewall",
    IAM_USER: "identity.user",
    IAM_ROLE: "identity.role",
    ACCOUNT: "identity.account",
    TRAIL: "logging.audit_trail",
    IAM_POLICY: "identity.policy",
    KMS_KEY: "identity.encryption_key",
    FILE_SYSTEM: "storage.file_system",
    VPC: "network.vpc",
    NETWORK_ACL: "network.acl",
}
