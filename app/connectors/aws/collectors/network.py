"""VPCs and network ACLs."""

from collections.abc import Iterator

from app.connectors.aws.collectors.common import Reader, pages, tags_to_dict
from app.connectors.aws.sessions import AwsSession
from app.scanning.types import NETWORK_ACL, VPC, DiscoveredAsset

_PROTOCOLS = {"-1": "all", "6": "tcp", "17": "udp"}


def vpcs(session: AwsSession, region: str) -> Iterator[DiscoveredAsset]:
    ec2 = session.client("ec2", region)
    reader = Reader()
    logs = reader.read("flow logs", lambda: list(pages(ec2, "describe_flow_logs", "FlowLogs")))
    # A log that can't be delivered records nothing
    logged = {
        log["ResourceId"]
        for log in logs or []
        if log.get("FlowLogStatus") == "ACTIVE" and log.get("DeliverLogsStatus") != "FAILED"
    }
    for v in pages(ec2, "describe_vpcs", "Vpcs"):
        tags = tags_to_dict(v.get("Tags"))
        yield DiscoveredAsset(
            category="network",
            resource_type=VPC,
            resource_id=v["VpcId"],
            name=tags.get("Name") or v["VpcId"],
            region=region,
            scope_region=region,
            tags=tags,
            configuration={
                "kind": "vpc",
                "cidr": v.get("CidrBlock"),
                "isDefault": bool(v.get("IsDefault")),
                "flowLogs": None if logs is None else v["VpcId"] in logged,
                "readErrors": reader.errors,
            },
        )


def network_acls(session: AwsSession, region: str) -> Iterator[DiscoveredAsset]:
    ec2 = session.client("ec2", region)
    for acl in pages(ec2, "describe_network_acls", "NetworkAcls"):
        tags = tags_to_dict(acl.get("Tags"))
        rules = [
            {
                "number": e["RuleNumber"],
                "allow": e["RuleAction"] == "allow",
                "protocol": _PROTOCOLS.get(e["Protocol"], e["Protocol"]),
                "fromPort": e.get("PortRange", {}).get("From"),
                "toPort": e.get("PortRange", {}).get("To"),
                "source": e.get("CidrBlock") or e.get("Ipv6CidrBlock"),
            }
            for e in acl.get("Entries", [])
            if not e["Egress"]
        ]
        yield DiscoveredAsset(
            category="network",
            resource_type=NETWORK_ACL,
            resource_id=acl["NetworkAclId"],
            name=tags.get("Name") or acl["NetworkAclId"],
            region=region,
            scope_region=region,
            tags=tags,
            configuration={
                "kind": "network_acl",
                "vpcId": acl.get("VpcId"),
                "isDefault": bool(acl.get("IsDefault")),
                "subnetCount": len(acl.get("Associations", [])),
                "inboundRules": sorted(rules, key=lambda r: (r["number"], r["source"] or "")),
            },
        )
