"""KMS keys and EFS file systems."""

from collections.abc import Iterator

from app.connectors.aws.collectors.common import Reader, pages, tags_to_dict
from app.connectors.aws.sessions import AwsSession
from app.scanning.types import FILE_SYSTEM, KMS_KEY, DiscoveredAsset


def kms_keys(session: AwsSession, region: str) -> Iterator[DiscoveredAsset]:
    """Keys the customer created. AWS manages and rotates its own."""
    kms = session.client("kms", region)
    keys = list(pages(kms, "list_keys", "Keys"))
    if not keys:
        return
    shared = Reader()
    aliases = shared.read("aliases", lambda: list(pages(kms, "list_aliases", "Aliases")))
    names = {
        a["TargetKeyId"]: a["AliasName"].removeprefix("alias/")
        for a in aliases or []
        if "TargetKeyId" in a
    }
    for key in keys:
        key_id = key["KeyId"]
        reader = Reader()
        reader.errors.extend(shared.errors)
        # Each key has its own policy, which can refuse us even if the role allows it
        detail = reader.read(
            "key details", lambda key_id=key_id: kms.describe_key(KeyId=key_id)["KeyMetadata"]
        )
        if detail and detail.get("KeyManager") == "AWS":
            continue
        # AWS can only rotate symmetric keys whose material it made
        rotatable = detail and (
            detail.get("KeySpec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT"
            and detail.get("Origin") == "AWS_KMS"
        )
        rotation = None
        if rotatable and detail["KeyState"] == "Enabled":
            rotation = reader.read(
                "rotation",
                lambda key_id=key_id: kms.get_key_rotation_status(KeyId=key_id)[
                    "KeyRotationEnabled"
                ],
            )
        yield DiscoveredAsset(
            category="identity",
            resource_type=KMS_KEY,
            resource_id=key["KeyArn"],
            name=names.get(key_id) or key_id,
            region=region,
            scope_region=region,
            configuration={
                "kind": "kms_key",
                "state": detail["KeyState"] if detail else None,
                "rotatable": rotatable,
                "rotationEnabled": rotation,
                "readErrors": reader.errors,
            },
        )


def file_systems(session: AwsSession, region: str) -> Iterator[DiscoveredAsset]:
    efs = session.client("efs", region)
    for f in pages(efs, "describe_file_systems", "FileSystems"):
        yield DiscoveredAsset(
            category="storage",
            resource_type=FILE_SYSTEM,
            resource_id=f["FileSystemId"],
            name=f.get("Name") or f["FileSystemId"],
            region=region,
            scope_region=region,
            tags=tags_to_dict(f.get("Tags")),
            configuration={
                "kind": "efs_file_system",
                "encrypted": f.get("Encrypted"),
                "sizeBytes": f.get("SizeInBytes", {}).get("Value"),
                "mountTargets": f.get("NumberOfMountTargets"),
            },
        )
