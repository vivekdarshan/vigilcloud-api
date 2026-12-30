"""The logic behind each check.

Every function is deterministic: it uses only collected data, with no network
calls, randomness or AI. If the data needed for a decision is missing, the
result is "unknown", never a pass.

Exposure describes reachability, separately from the setting being wrong:
  confirmed  everything that controls access was read, and it is public
  likely     what we can read is public, but something we can't read could
             still block it (for example an organisation policy or network ACL)
  potential  the setting is unsafe, but something else blocks access today
  none       not reachable because of this setting
  unknown    there isn't enough data to say
"""

import ipaddress
import shlex
from datetime import datetime, timedelta
from typing import Any

from app.scanning.types import (
    BUCKET,
    SECURITY_GROUP,
    TRAIL,
    DiscoveredAsset,
    Discovery,
    Result,
)

NOT_READ = "The setting couldn't be read, so this wasn't evaluated."


def _simple(value: bool | None, good: str, bad: str, severity: str, control: str | None = None):
    """A check on one true/false setting."""
    if value is None:
        controls = {control: "unknown"} if control else {}
        return Result("unknown", NOT_READ, exposure="unknown", controls=controls)
    controls = {control: "pass" if value else "fail"} if control else {}
    if value:
        return Result("pass", good, controls=controls)
    return Result("fail", bad, severity=severity, controls=controls)


def _setting(
    value: bool | None,
    good: str,
    bad: str,
    severity: str,
    control: str | None = None,
    evidence: dict[str, Any] | None = None,
    cli: str | None = None,
) -> Result:
    """Like _simple, for settings that have nothing to do with reachability: not
    being able to read one says nothing about the asset's exposure."""
    result = _simple(value, good, bad, severity, control)
    result.exposure = "none"
    result.evidence = evidence or {}
    result.cli = cli if result.status == "fail" else None
    return result


def _unread(asset: DiscoveredAsset, name: str) -> bool:
    """Whether a collector failed to read the setting with this name."""
    return any(e.startswith(f"{name}:") for e in asset.configuration.get("readErrors", []))


# ---------------------------------------------------------------- S3


def s3_public_access(asset: DiscoveredAsset, _: Discovery) -> Result:
    """Combines the bucket policy, ACLs, object ownership and Block Public
    Access at bucket, account and organisation level."""
    c = asset.configuration
    block: dict[str, bool | None] = c["effectiveBlock"]
    organization = c["organization"]
    evidence = {
        key: c[key]
        for key in (
            "publicPolicy",
            "publicAcl",
            "aclsDisabled",
            "bucketBlock",
            "accountBlock",
            "effectiveBlock",
            "organization",
        )
    }

    def route(public: bool | None, blocked: bool | None) -> bool | None:
        """Whether one way in is open. None if we can't tell."""
        if public is False or blocked is True:
            return False
        return None if public is None or blocked is None else True

    policy_open = route(c["publicPolicy"], block["RestrictPublicBuckets"])
    acl_blocks = (c["aclsDisabled"], block["IgnorePublicAcls"])
    acl_blocked = True if True in acl_blocks else None if None in acl_blocks else False
    acl_open = route(c["publicAcl"], acl_blocked)

    if policy_open or acl_open:
        ways = [n for n, is_open in (("bucket policy", policy_open), ("ACL", acl_open)) if is_open]
        reason = f"The {' and '.join(ways)} allow{'s' if len(ways) == 1 else ''} public access."
        if organization["member"] is False:
            exposure = "confirmed"
            reason += " No Block Public Access setting stops it."
        else:
            exposure = "likely"
            reason += (
                " No Block Public Access setting we can read stops it. Your AWS organisation may"
                " still block it with a policy that this account can't read."
            )
        return Result(
            "fail",
            reason,
            severity="critical",
            exposure=exposure,
            title="S3 bucket is publicly accessible",
            evidence=evidence,
            controls={"2.1.4": "fail"},
        )

    if policy_open is None or acl_open is None:
        return Result(
            "unknown",
            "Some access settings couldn't be read, so we can't tell if the bucket is public.",
            exposure="unknown",
            evidence=evidence,
            controls={"2.1.4": "unknown"},
        )

    if all(block.values()):
        return Result(
            "pass",
            "Block Public Access is fully on.",
            evidence=evidence,
            controls={"2.1.4": "pass"},
        )
    if False not in block.values():
        return Result(
            "unknown",
            "The bucket isn't public now, but some Block Public Access settings couldn't be read.",
            evidence=evidence,
            controls={"2.1.4": "unknown"},
        )
    if c["publicPolicy"] or c["publicAcl"]:
        return Result(
            "fail",
            "A public bucket policy or ACL exists, but other settings block it. Changing one of"
            " them would make the bucket public.",
            severity="medium",
            exposure="potential",
            title="S3 bucket could become public",
            evidence=evidence,
            controls={"2.1.4": "fail"},
        )
    return Result(
        "fail",
        "The bucket isn't public. But Block Public Access isn't fully on, so a later policy or ACL"
        " change could make it public.",
        severity="low",
        exposure="potential",
        title="S3 Block Public Access is not fully on",
        evidence=evidence,
        controls={"2.1.4": "fail"},
    )


def s3_encryption(asset: DiscoveredAsset, _: Discovery) -> Result:
    value = asset.configuration["encryption"]
    return _simple(
        None if value is None else value != "none",
        f"Default encryption is on ({value}).",
        "The bucket has no default encryption.",
        "medium",
    )


def s3_versioning(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _simple(
        asset.configuration["versioning"],
        "Versioning is on.",
        "Versioning is off, so deleted or overwritten objects can't be recovered.",
        "low",
    )


def s3_https_only(asset: DiscoveredAsset, _: Discovery) -> Result:
    value = asset.configuration["httpDenied"]
    return _setting(
        value,
        "The bucket policy refuses unencrypted requests.",
        "The bucket policy doesn't refuse requests sent over plain HTTP.",
        "low",
        "2.1.1",
        {"httpDenied": value},
    )


# ---------------------------------------------------------------- security groups


def open_to_world(
    rules: list[dict[str, Any]], port: int, protocols: tuple[str, ...]
) -> tuple[set[int], list[dict[str, Any]], bool]:
    """Returns (IP versions open to everyone, rules for this port, any unreadable).

    Adjacent ranges are merged first, so splitting the internet into two rules
    (0.0.0.0/1 and 128.0.0.0/1) is still caught.
    """
    matching, networks, unreadable = [], {4: [], 6: []}, False
    for rule in rules:
        if rule["protocol"] not in (*protocols, "all"):
            continue
        if rule["fromPort"] is not None and not rule["fromPort"] <= port <= rule["toPort"]:
            continue
        matching.append(rule)
        if rule["cidrs"] is None:
            unreadable = True
            continue
        for cidr in rule["cidrs"]:
            network = ipaddress.ip_network(cidr, strict=False)
            networks[network.version].append(network)
    versions = {
        version
        for version, found in networks.items()
        if any(n.prefixlen == 0 for n in ipaddress.collapse_addresses(found))
    }
    return versions, matching, unreadable


def _reach(attached: int | None, public: int | None) -> tuple[str, str, str]:
    """How much an open rule matters: (severity, exposure, explanation)."""
    if public is None:
        return "high", "unknown", "We couldn't read which resources use it."
    if public > 0:
        return (
            "high",
            "likely",
            f"It is used by {public} network interface{'s' if public != 1 else ''} with a public"
            " address. Route tables and network ACLs aren't checked, and could still block access.",
        )
    if attached:
        return (
            "medium",
            "potential",
            "Nothing that uses it has a public address, so it isn't reachable directly.",
        )
    return "low", "potential", "Nothing uses the group at the moment."


def _admin_port(asset: DiscoveredAsset, port: int, service: str, protocols: tuple[str, ...]):
    c = asset.configuration
    versions, matching, unreadable = open_to_world(c["inboundRules"], port, protocols)
    attached, public = c["attachedResources"], c["publicResources"]
    evidence = {
        "port": port,
        "matchingRules": matching,
        "attachedResources": attached,
        "publicResources": public,
    }

    def control(version: int) -> str:
        if version in versions:
            return "fail"
        return "unknown" if unreadable else "pass"

    controls = {"5.2": control(4), "5.3": control(6)}

    if not versions:
        if unreadable:
            return Result(
                "unknown",
                f"A rule for port {port} uses a prefix list that couldn't be read.",
                exposure="unknown",
                evidence=evidence,
                controls=controls,
            )
        return Result(
            "pass",
            f"{service} (port {port}) is not open to the internet.",
            evidence=evidence,
            controls=controls,
        )

    severity, exposure, reach = _reach(attached, public)
    reason = f"The group allows {service} (port {port}) from any address. {reach}"

    # Only suggest a command when it exactly matches the single rule at fault
    cli = None
    if len(matching) == 1 and not unreadable:
        rule = matching[0]
        exact = rule["protocol"] == "tcp" and rule["fromPort"] == rule["toPort"] == port
        if exact and rule["source"] == "0.0.0.0/0":
            cli = (
                f"aws ec2 revoke-security-group-ingress --group-id {shlex.quote(asset.resource_id)}"
                f" --protocol tcp --port {port} --cidr 0.0.0.0/0 --region {asset.region}"
            )
    return Result(
        "fail",
        reason,
        severity=severity,
        exposure=exposure,
        evidence=evidence,
        controls=controls,
        cli=cli,
    )


def sg_ssh(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _admin_port(asset, 22, "SSH", ("tcp",))


def sg_rdp(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _admin_port(asset, 3389, "RDP", ("tcp", "udp"))


DATABASE_PORTS = {
    1433: "SQL Server",
    1521: "Oracle",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}


def sg_database(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    found, unreadable = [], False
    for port, service in DATABASE_PORTS.items():
        versions, _rules, hidden = open_to_world(c["inboundRules"], port, ("tcp",))
        unreadable |= hidden
        if versions:
            found.append((port, service))
    if not found:
        if unreadable:
            return Result(
                "unknown",
                "A rule uses a prefix list that couldn't be read.",
                exposure="unknown",
            )
        return Result("pass", "No common database port is open to the internet.")
    severity, exposure, reach = _reach(c["attachedResources"], c["publicResources"])
    names = ", ".join(f"{service} ({port})" for port, service in found)
    return Result(
        "fail",
        f"The group allows these database ports from any address: {names}. {reach}",
        severity=severity,
        exposure=exposure,
        evidence={
            "openPorts": [port for port, _service in found],
            "attachedResources": c["attachedResources"],
            "publicResources": c["publicResources"],
        },
    )


def sg_default(asset: DiscoveredAsset, _: Discovery) -> Result:
    """AWS creates one group called "default" in every VPC. It can't be deleted,
    and anything started without choosing a group gets it."""
    if asset.name != "default":
        return Result("not_applicable", "This isn't a VPC's default security group.")
    c = asset.configuration
    inbound, outbound, attached = (
        len(c["inboundRules"]),
        c["outboundRuleCount"],
        c["attachedResources"],
    )
    return _setting(
        inbound == 0 and outbound == 0,
        "The default group allows no traffic.",
        "The VPC's default security group allows traffic, and is given to anything started without"
        " a security group." + (" Nothing uses it at the moment." if attached == 0 else ""),
        "informational" if attached == 0 else "medium",
        "5.4",
        {
            "inboundRuleCount": inbound,
            "outboundRuleCount": outbound,
            "attachedResources": attached,
        },
    )


# ---------------------------------------------------------------- networks


def _acl_open(rules: list[dict[str, Any]], port: int, protocols: tuple[str, ...]) -> set[int]:
    """IP versions from which anyone gets through. The lowest rule number wins."""
    versions = set()
    for version in (4, 6):
        allowed = []
        for rule in sorted(rules, key=lambda r: r["number"]):
            if rule["protocol"] not in (*protocols, "all"):
                continue
            if rule["fromPort"] is not None and not rule["fromPort"] <= port <= rule["toPort"]:
                continue
            network = ipaddress.ip_network(rule["source"], strict=False)
            if network.version != version:
                continue
            if rule["allow"]:
                allowed.append(network)
            elif network.prefixlen == 0:
                break  # nothing after this applies
        if any(n.prefixlen == 0 for n in ipaddress.collapse_addresses(allowed)):
            versions.add(version)
    return versions


def network_acl_admin_ports(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    ssh = _acl_open(c["inboundRules"], 22, ("tcp",))
    # RDP uses both, and either one is enough
    rdp = _acl_open(c["inboundRules"], 3389, ("tcp",)) | _acl_open(
        c["inboundRules"], 3389, ("udp",)
    )
    ports = [name for name, found in (("SSH (22)", ssh), ("RDP (3389)", rdp)) if found]
    evidence = {"openPorts": ports, "subnetCount": c["subnetCount"], "isDefault": c["isDefault"]}
    # The control is about 0.0.0.0/0, so an IPv6 rule alone doesn't fail it
    controls = {"5.1": "fail" if 4 in ssh | rdp else "pass"}
    if not ports:
        return Result(
            "pass",
            "The network ACL doesn't let everyone reach SSH or RDP.",
            evidence=evidence,
            controls=controls,
        )
    used = c["subnetCount"] > 0
    return Result(
        "fail",
        f"The network ACL lets any address reach {' and '.join(ports)}."
        + (
            " Security groups can still block it, so they are the only protection."
            if used
            else " No subnet uses it at the moment."
        ),
        severity="low" if used else "informational",
        exposure="potential",
        evidence=evidence,
        controls=controls,
    )


def vpc_flow_logs(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    return _setting(
        c["flowLogs"],
        "Flow logs are on for the whole VPC.",
        "The VPC has no working flow log, so there is no record of its network traffic.",
        # AWS makes a default VPC in every region, and most are never used
        "low" if c["isDefault"] else "medium",
        "3.7",
        {"flowLogs": c["flowLogs"], "isDefault": c["isDefault"]},
    )


# ---------------------------------------------------------------- KMS and EFS


def kms_rotation(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    if c["rotatable"] is False:
        return Result("not_applicable", "AWS can't rotate this type of key automatically.")
    if c["state"] not in (None, "Enabled"):
        return Result("not_applicable", "The key is turned off or about to be deleted.")
    return _setting(
        c["rotationEnabled"],
        "AWS rotates the key automatically.",
        "Automatic rotation is off, so the same key material is used indefinitely.",
        "low",
        "3.6",
        {"rotationEnabled": c["rotationEnabled"]},
        f"aws kms enable-key-rotation --key-id {shlex.quote(asset.resource_id)}"
        f" --region {asset.region}",
    )


def efs_encryption(asset: DiscoveredAsset, _: Discovery) -> Result:
    value = asset.configuration["encrypted"]
    return _setting(
        value,
        "The file system is encrypted.",
        "The file system is not encrypted, and encryption can't be turned on later.",
        "medium",
        "2.4.1",
        {"encrypted": value},
    )


# ---------------------------------------------------------------- EC2, EBS and RDS


def ec2_imdsv2(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    evidence = {k: c[k] for k in ("imdsEnabled", "imdsV2Required", "iamRole")}
    if not c["imdsEnabled"]:
        return Result(
            "pass", "The metadata service is off.", evidence=evidence, controls={"5.6": "pass"}
        )
    role = c["iamRole"]
    return _setting(
        c["imdsV2Required"],
        "The metadata service only accepts IMDSv2.",
        "The instance's metadata service still accepts IMDSv1 requests."
        + (f" It hands out credentials for the role {role}." if role else ""),
        "medium" if role else "low",
        "5.6",
        evidence,
        f"aws ec2 modify-instance-metadata-options --instance-id {shlex.quote(asset.resource_id)}"
        f" --http-tokens required --region {asset.region}",
    )


def ebs_encryption(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _simple(
        asset.configuration["encrypted"],
        "The volume is encrypted.",
        "The volume is not encrypted. Snapshots made from it won't be encrypted either.",
        "medium",
    )


def rds_encryption(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _simple(
        asset.configuration["storageEncrypted"],
        "Storage is encrypted.",
        "Storage is not encrypted, so neither are its automated backups and snapshots.",
        "medium",
        "2.3.1",
    )


def rds_public(asset: DiscoveredAsset, discovery: Discovery) -> Result:
    c = asset.configuration
    public, port = c["publiclyAccessible"], c["port"]
    if public is None:
        return Result("unknown", NOT_READ, exposure="unknown", controls={"2.3.3": "unknown"})
    if not public:
        return Result("pass", "Public access is off.", controls={"2.3.3": "pass"})

    groups = {
        group_id: discovery.find(SECURITY_GROUP, asset.region, group_id)
        for group_id in c["securityGroupIds"]
    }
    open_groups, unreadable = [], port is None or not groups
    for group_id, group in groups.items():
        if group is None:
            unreadable = True
        elif port is not None:
            versions, _rules, hidden = open_to_world(
                group.configuration["inboundRules"], port, ("tcp",)
            )
            unreadable |= hidden
            if versions:
                open_groups.append(group_id)

    if open_groups:
        severity, exposure, title = "critical", "likely", "RDS database is open to the internet"
        reason = (
            f"Public access is on, and {', '.join(open_groups)} allows port {port} from any"
            " address. Route tables and network ACLs aren't checked, and could still block access."
        )
    elif unreadable:
        severity, exposure, title = "high", "unknown", None
        reason = "Public access is on. We couldn't read all of its network rules."
    else:
        severity, exposure, title = "medium", "potential", None
        reason = (
            "Public access is on, but its security groups don't allow connections from any"
            " address. A rule change could expose it."
        )
    return Result(
        "fail",
        reason,
        severity=severity,
        exposure=exposure,
        title=title,
        evidence={
            "publiclyAccessible": True,
            "port": port,
            "securityGroups": list(groups),
            "openSecurityGroups": open_groups,
        },
        controls={"2.3.3": "fail"},
        cli=(
            f"aws rds modify-db-instance --db-instance-identifier {shlex.quote(asset.name)}"
            f" --no-publicly-accessible --apply-immediately --region {asset.region}"
        ),
    )


def _rds_command(asset: DiscoveredAsset, option: str) -> str:
    return (
        f"aws rds modify-db-instance --db-instance-identifier {shlex.quote(asset.name)}"
        f" {option} --region {asset.region}"
    )


def rds_minor_upgrades(asset: DiscoveredAsset, _: Discovery) -> Result:
    value = asset.configuration["autoMinorVersionUpgrade"]
    return _setting(
        value,
        "Minor versions are installed automatically.",
        "Automatic minor version upgrades are off, so security fixes wait for someone to install"
        " them.",
        "low",
        "2.3.2",
        {"autoMinorVersionUpgrade": value},
        _rds_command(asset, "--auto-minor-version-upgrade"),
    )


def rds_backups(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    if c["cluster"] or c["replicaOf"]:
        where = f"cluster {c['cluster']}" if c["cluster"] else "database it copies"
        return Result("not_applicable", f"Backups are set on the {where}.")
    days = c["backupRetentionDays"]
    return _setting(
        None if days is None else days > 0,
        "Automated backups are on.",
        "Automated backups are off, so the database can't be restored to an earlier point.",
        "medium",
        evidence={"backupRetentionDays": days},
        # Changing 0 to a number restarts the database, so leave the time to the customer
    )


def rds_deletion_protection(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    if c["cluster"]:
        return Result(
            "not_applicable", f"Deletion protection is set on the cluster {c['cluster']}."
        )
    return _setting(
        c["deletionProtection"],
        "Deletion protection is on.",
        "Deletion protection is off, so one command or a mistaken change can delete the database.",
        "low",
        evidence={"deletionProtection": c["deletionProtection"]},
        cli=_rds_command(asset, "--deletion-protection"),
    )


# ---------------------------------------------------------------- IAM


def iam_user_mfa(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    evidence = {"consoleAccess": c["consoleAccess"], "mfaEnabled": c["mfaEnabled"]}
    if c["mfaEnabled"] is True:
        return Result("pass", "MFA is on.", evidence=evidence, controls={"1.10": "pass"})
    if c["consoleAccess"] is False:
        # Without a password there's no sign-in for MFA to protect. Access keys
        # are a separate risk that this check doesn't cover.
        return Result(
            "not_applicable",
            "The user has no console password, so there is no sign-in for MFA to protect.",
            evidence=evidence,
        )
    if c["consoleAccess"] is None or c["mfaEnabled"] is None:
        return Result("unknown", NOT_READ, evidence=evidence, controls={"1.10": "unknown"})
    return Result(
        "fail",
        "The user can sign in to the AWS console with only a password.",
        severity="high",
        evidence=evidence,
        controls={"1.10": "fail"},
    )


UNUSED_AFTER = timedelta(days=45)
ROTATE_AFTER = timedelta(days=90)


def _older_than(when: str, limit: timedelta, discovery: Discovery) -> bool:
    return discovery.collected_at - datetime.fromisoformat(when) > limit


def _active_keys(asset: DiscoveredAsset) -> list[dict[str, Any]] | None:
    if _unread(asset, "access keys"):
        return None
    return [k for k in asset.configuration["accessKeys"] if k["active"]]


def iam_unused_credentials(asset: DiscoveredAsset, discovery: Discovery) -> Result:
    """A credential that was never used counts from the day it was created."""
    c = asset.configuration
    keys = _active_keys(asset)
    unsure = c["consoleAccess"] is None or keys is None
    unused = []
    if c["consoleAccess"]:
        since = c["passwordLastUsedAt"] or c["passwordCreatedAt"]
        if since is None:
            unsure = True
        elif _older_than(since, UNUSED_AFTER, discovery):
            unused.append("console password")
    usage_unread = _unread(asset, "access key last used")
    for key in keys or []:
        if key["lastUsedAt"] is None and usage_unread:
            unsure = True
        elif _older_than(key["lastUsedAt"] or key["createdAt"], UNUSED_AFTER, discovery):
            unused.append(f"access key {key['id']}")
    if not unused and not unsure and not keys and not c["consoleAccess"]:
        return Result("not_applicable", "The user has no password or active access key.")
    return _setting(
        False if unused else None if unsure else True,
        "Every credential was used, or created, in the last 45 days.",
        f"Not used for more than 45 days, but still active: {', '.join(unused)}.",
        "medium",
        "1.12",
        {"unusedCredentials": unused},
    )


def iam_key_rotation(asset: DiscoveredAsset, discovery: Discovery) -> Result:
    keys = _active_keys(asset)
    if keys == []:
        return Result("not_applicable", "The user has no active access key.")
    old = [k for k in keys or [] if _older_than(k["createdAt"], ROTATE_AFTER, discovery)]
    return _setting(
        None if keys is None else not old,
        "Every active access key is less than 90 days old.",
        f"Active for more than 90 days: {', '.join(k['id'] for k in old)}.",
        "medium",
        "1.14",
        {"oldAccessKeys": [{"id": k["id"], "createdAt": k["createdAt"]} for k in old]},
    )


def iam_one_active_key(asset: DiscoveredAsset, _: Discovery) -> Result:
    keys = _active_keys(asset)
    return _setting(
        None if keys is None else len(keys) <= 1,
        "The user has at most one active access key.",
        "The user has two active access keys.",
        "low",
        "1.13",
        {"activeAccessKeys": [k["id"] for k in keys or []]},
    )


def iam_direct_policies(asset: DiscoveredAsset, _: Discovery) -> Result:
    policies = asset.configuration["policies"]
    unread = _unread(asset, "attached policies") or _unread(asset, "inline policies")
    return _setting(
        False if policies else None if unread else True,
        "The user only gets permissions through groups.",
        f"Policies are attached directly to the user: {', '.join(policies)}.",
        "low",
        "1.15",
        {"policies": policies},
    )


def iam_admin_policy(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    count = c["attachmentCount"]
    return _setting(
        None if c["allowsEverything"] is None else not c["allowsEverything"],
        "The policy doesn't allow every action on every resource.",
        "The policy allows every action on every resource, and is attached to"
        f" {count or 'some'} user{'' if count == 1 else 's'}, group{'' if count == 1 else 's'} or"
        f" role{'' if count == 1 else 's'}.",
        "medium",
        "1.16",
        {
            "allowsEverything": c["allowsEverything"],
            "attachmentCount": count,
            "awsManaged": c["awsManaged"],
        },
    )


# ---------------------------------------------------------------- the account


def _every_region(
    regions: dict[str, bool | None],
    good: str,
    bad: str,
    severity: str,
    control: str,
    evidence_key: str,
) -> Result:
    """A setting that each region has its own copy of."""
    off = [r for r, on in regions.items() if on is False]
    return _setting(
        False if off else None if None in regions.values() or not regions else True,
        f"{good} in every scanned region.",
        f"{bad} in {len(off)} of {len(regions)} scanned regions.",
        severity,
        control,
        {evidence_key: off},
    )


def root_mfa(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    evidence = {k: c[k] for k in ("rootPassword", "rootMfa")}
    if c["rootPassword"] is False:
        # AWS Organizations can remove the root password from member accounts
        return Result(
            "not_applicable", "The root user has no password, so nobody can sign in as root."
        )
    return _setting(
        c["rootMfa"],
        "The root user has MFA.",
        "The root user can sign in with only a password. Root can do anything in the account, and"
        " policies can't limit it.",
        "critical",
        "1.5",
        evidence,
    )


def root_access_key(asset: DiscoveredAsset, _: Discovery) -> Result:
    present = asset.configuration["rootAccessKeys"]
    return _setting(
        None if present is None else not present,
        "The root user has no access keys.",
        "The root user has an access key. Whoever holds it controls the whole account.",
        "critical",
        "1.4",
        {"rootAccessKeys": present},
    )


def password_length(asset: DiscoveredAsset, _: Discovery) -> Result:
    length = asset.configuration["passwordMinLength"]
    return _setting(
        None if length is None else length >= 14,
        "Passwords must have at least 14 characters.",
        f"IAM passwords can be as short as {length} characters.",
        "medium",
        "1.8",
        {"passwordMinLength": length},
    )


def password_reuse(asset: DiscoveredAsset, _: Discovery) -> Result:
    remembered = asset.configuration["passwordReusePrevention"]
    return _setting(
        None if remembered is None else remembered >= 24,
        "The last 24 passwords can't be used again.",
        f"IAM remembers only the last {remembered} passwords, so older ones can be reused."
        if remembered
        else "IAM users can reuse their old passwords.",
        "low",
        "1.9",
        {"passwordReusePrevention": remembered},
    )


def ebs_default_encryption(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _every_region(
        asset.configuration["ebsEncryptionByDefault"],
        "New EBS volumes are encrypted by default",
        "New EBS volumes aren't encrypted by default",
        "medium",
        "2.2.1",
        "regionsWithoutDefaultEncryption",
    )


def access_analyzer(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _every_region(
        asset.configuration["accessAnalyzer"],
        "IAM Access Analyzer looks for outside access",
        "This account has no IAM Access Analyzer for outside access",
        "low",
        "1.20",
        "regionsWithoutAnalyzer",
    )


def config_recording(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _every_region(
        asset.configuration["configRecording"],
        "AWS Config records every resource type",
        "AWS Config doesn't record every resource type",
        "medium",
        "3.3",
        "regionsNotRecorded",
    )


def security_hub(asset: DiscoveredAsset, _: Discovery) -> Result:
    return _every_region(
        asset.configuration["securityHub"],
        "Security Hub is on",
        "Security Hub is off",
        "low",
        "4.16",
        "regionsWithoutSecurityHub",
    )


def root_hardware_mfa(asset: DiscoveredAsset, _: Discovery) -> Result:
    c = asset.configuration
    if c["rootPassword"] is False:
        return Result(
            "not_applicable", "The root user has no password, so nobody can sign in as root."
        )
    evidence = {"rootMfa": c["rootMfa"], "rootVirtualMfa": c["rootVirtualMfa"]}
    if c["rootMfa"] is False:
        return Result(
            "fail",
            "The root user has no MFA at all, so it has no hardware MFA either.",
            severity="low",
            evidence=evidence,
            controls={"1.6": "fail"},
        )
    virtual = c["rootVirtualMfa"]
    return _setting(
        None if c["rootMfa"] is None or virtual is None else not virtual,
        "The root user has hardware MFA, such as a security key.",
        "The root user's MFA is an authenticator app, which can be phished or copied with the"
        " phone.",
        "low",
        "1.6",
        evidence,
    )


def support_role(asset: DiscoveredAsset, _: Discovery) -> Result:
    roles = asset.configuration["supportRoles"]
    return _setting(
        None if roles is None else bool(roles),
        "A role can manage cases with AWS Support.",
        "No role has the AWSSupportAccess policy, so in an incident nobody may be able to contact"
        " AWS Support without administrator access.",
        "low",
        "1.17",
        {"supportRoles": roles},
    )


def expired_certificates(asset: DiscoveredAsset, discovery: Discovery) -> Result:
    certificates = asset.configuration["serverCertificates"]
    expired = [
        c
        for c in certificates or []
        if c["expiresAt"] and datetime.fromisoformat(c["expiresAt"]) < discovery.collected_at
    ]
    return _setting(
        None if certificates is None else not expired,
        "IAM stores no expired certificates.",
        f"IAM still stores expired certificates: {', '.join(c['name'] for c in expired)}.",
        "low",
        "1.19",
        {"expiredCertificates": expired},
    )


# ---------------------------------------------------------------- CloudTrail


def trail_validation(asset: DiscoveredAsset, _: Discovery) -> Result:
    value = asset.configuration["logFileValidation"]
    return _setting(
        value,
        "Log file validation is on.",
        "Log file validation is off, so you couldn't prove that logs weren't changed.",
        "low",
        "3.2",
        {"logFileValidation": value},
        f"aws cloudtrail update-trail --name {shlex.quote(asset.resource_id)}"
        f" --enable-log-file-validation --region {asset.region}",
    )


def trail_kms(asset: DiscoveredAsset, _: Discovery) -> Result:
    value = asset.configuration["kmsEncrypted"]
    return _setting(
        value,
        "Logs are encrypted with a KMS key.",
        "Logs aren't encrypted with your own KMS key, so access to the bucket is enough to read"
        " them.",
        "low",
        "3.5",
        {"kmsEncrypted": value},
    )


def trail_bucket_logging(asset: DiscoveredAsset, discovery: Discovery) -> Result:
    name = asset.configuration["s3Bucket"]
    bucket = next((b for b in discovery.of_type(BUCKET) if b.name == name), None)
    if bucket is None:
        return Result(
            "unknown",
            f"The log bucket {name} couldn't be read. It may belong to another account.",
            evidence={"logBucket": name},
            controls={"3.4": "unknown"},
        )
    value = bucket.configuration["accessLogging"]
    return _setting(
        value,
        f"Access to the log bucket {name} is logged.",
        f"Access to the log bucket {name} isn't logged, so you couldn't see who read or deleted"
        " your audit logs.",
        "low",
        "3.4",
        {"logBucket": name, "accessLogging": value},
    )


def cloudtrail_logging(_: DiscoveredAsset, discovery: Discovery) -> Result:
    """Passes if at least one trail covers every region, is logging, records all
    management events and is delivering its logs."""
    trails = discovery.of_type(TRAIL)
    evidence: dict[str, Any] = {"trails": []}
    uncertain = not discovery.is_complete(TRAIL, "global")

    for trail in trails:
        c = trail.configuration
        problems, unknowns = [], []
        if not c["multiRegion"]:
            problems.append("covers one region only")
        if c["isLogging"] is False:
            problems.append("logging is stopped")
        if c["deliveryError"]:
            problems.append(f"log delivery is failing ({c['deliveryError']})")
        if c["managementEvents"] not in (None, "all"):
            problems.append("doesn't record all management events")
        if c["isLogging"] is None:
            unknowns.append("logging status")
        if c["managementEvents"] is None:
            unknowns.append("recorded events")
        evidence["trails"].append(
            {"name": trail.name, "region": trail.region, "problems": problems, "unread": unknowns}
        )
        if not problems and not unknowns:
            return Result(
                "pass",
                f"{trail.name} records all management events in every region.",
                evidence=evidence,
                controls={"3.1": "pass"},
            )
        # It might be a good trail, but we can't see enough to say
        uncertain |= not problems

    if uncertain:
        return Result(
            "unknown",
            "Some trails or their settings couldn't be read, so logging can't be confirmed.",
            evidence=evidence,
            controls={"3.1": "unknown"},
        )
    if not trails:
        reason = "There are no trails, so there is no lasting record of API activity."
    else:
        summary = "; ".join(
            f"{t['name']} {' and '.join(t['problems'])}" for t in evidence["trails"]
        )
        reason = f"No trail records all management events in every region: {summary}."
    return Result("fail", reason, severity="high", evidence=evidence, controls={"3.1": "fail"})


def _object_logging(discovery: Discovery, kind: str, control: str) -> Result:
    """Passes if one working trail covers the objects of every bucket."""
    uncertain = not discovery.is_complete(TRAIL, "global")
    for trail in discovery.of_type(TRAIL):
        c = trail.configuration
        if not c["multiRegion"] or c["isLogging"] is False or c["deliveryError"]:
            continue
        if c["s3ObjectEvents"] is None or c["isLogging"] is None:
            uncertain = True
        elif c["s3ObjectEvents"] in ("all", f"{kind}_only"):
            return Result(
                "pass",
                f"{trail.name} records object {kind}s in every S3 bucket.",
                evidence={"trail": trail.name},
                controls={control: "pass"},
            )
    return _setting(
        None if uncertain else False,
        "",
        f"No working trail records object {kind}s in every S3 bucket.",
        "low",
        control,
    )


def s3_write_logging(_: DiscoveredAsset, discovery: Discovery) -> Result:
    return _object_logging(discovery, "write", "3.8")


def s3_read_logging(_: DiscoveredAsset, discovery: Discovery) -> Result:
    return _object_logging(discovery, "read", "3.9")
