"""One vocabulary for resource types across clouds.

An S3 bucket, an Azure storage container and a GCS bucket are all
"storage.bucket", so the inventory and policies can treat them alike.
"""

from app.scanning.types import (
    ACCOUNT,
    BUCKET,
    DB_INSTANCE,
    IAM_ROLE,
    IAM_USER,
    INSTANCE,
    SECURITY_GROUP,
    TRAIL,
    VOLUME,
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
}
