"""The CIS section 4 checks: does someone hear about risky activity?

Each needs the whole chain to work: a trail that records everything, sent to
CloudWatch Logs, with a metric filter that matches the activity, an alarm on
its metric, and a confirmed subscriber. Filters are tested against sample
events, so it doesn't matter how they are written or if several share the work.
"""

import shlex
from dataclasses import dataclass
from functools import partial
from typing import Any

from app.scanning.log_patterns import Event, matches
from app.scanning.types import ACCOUNT, TRAIL, DiscoveredAsset, Discovery, Result, Rule


def _event(name: str, source: str, **fields: Any) -> Event:
    return {
        "eventVersion": "1.11",
        "eventName": name,
        "eventSource": f"{source}.amazonaws.com",
        "eventType": "AwsApiCall",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.7",
        "userIdentity": {"type": "AssumedRole", "userName": "alice"},
        **fields,
    }


def _sign_in(result: str, mfa: str = "Yes", user: str = "IAMUser", **fields: Any) -> Event:
    return _event(
        "ConsoleLogin",
        "signin",
        eventType="AwsConsoleSignIn",
        userIdentity={"type": user, "userName": "alice"},
        responseElements={"ConsoleLogin": result},
        additionalEventData={"MFAUsed": mfa},
        **fields,
    )


# A filter that matches this matches nearly everything, so its alarm says nothing
ORDINARY = _event("DescribeInstances", "ec2")


@dataclass(frozen=True)
class Activity:
    key: str
    control: str
    what: str  # "Nobody is told about {what}"
    pattern: str  # what we suggest
    events: tuple[Event, ...]  # all of these must raise an alarm
    why: str
    attack: str
    impacts: tuple[str, ...] = ("audit_gap",)
    severity: str = "low"


def _calls(source: str, *names: str, by_source: bool = False) -> dict[str, Any]:
    pattern = " || ".join(f"($.eventName = {n})" for n in names)
    if by_source:
        pattern = f"($.eventSource = {source}.amazonaws.com) && ({pattern})"
    return {"pattern": f"{{ {pattern} }}", "events": tuple(_event(n, source) for n in names)}


ACTIVITIES = (
    Activity(
        "unauthorized-calls",
        "4.1",
        "refused API calls",
        '{ ($.errorCode = "*UnauthorizedOperation") || ($.errorCode = "AccessDenied*") }',
        (
            _event("RunInstances", "ec2", errorCode="Client.UnauthorizedOperation"),
            _event("GetSecretValue", "secretsmanager", errorCode="AccessDenied"),
            _event("ListKeys", "kms", errorCode="AccessDeniedException"),
        ),
        "Many refused calls in a short time often mean that someone is testing what a stolen key can do.",
        "An attacker tries hundreds of actions with a leaked key until one works.",
    ),
    Activity(
        "sign-in-without-mfa",
        "4.2",
        "console sign-ins without MFA",
        '{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") && ($.userIdentity.type = "IAMUser") && ($.responseElements.ConsoleLogin = "Success") }',
        (_sign_in("Success", mfa="No"),),
        "A sign-in with only a password may be someone else using it.",
        "An attacker signs in with a phished password, and no one notices.",
        impacts=("account_takeover", "audit_gap"),
    ),
    Activity(
        "root-use",
        "4.3",
        "use of the root user",
        '{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != "AwsServiceEvent" }',
        (
            _sign_in("Success", user="Root"),
            _event("CreateUser", "iam", userIdentity={"type": "Root"}),
        ),
        "The root user can do anything and is rarely needed, so each use should be expected.",
        "An attacker signs in as root at night and locks everyone else out.",
        impacts=("account_takeover", "audit_gap"),
        severity="medium",
    ),
    Activity(
        "iam-changes",
        "4.4",
        "IAM policy changes",
        **_calls(
            "iam",
            *("DeleteGroupPolicy", "DeleteRolePolicy", "DeleteUserPolicy"),
            *("PutGroupPolicy", "PutRolePolicy", "PutUserPolicy"),
            *("CreatePolicy", "DeletePolicy", "CreatePolicyVersion", "DeletePolicyVersion"),
            *("AttachRolePolicy", "DetachRolePolicy", "AttachUserPolicy", "DetachUserPolicy"),
            *("AttachGroupPolicy", "DetachGroupPolicy"),
        ),
        why="IAM policies decide who can do what. An unexpected change can give someone far too much access.",
        attack="Someone with a stolen key attaches an administrator policy to their own user.",
        impacts=("account_takeover", "audit_gap"),
    ),
    Activity(
        "cloudtrail-changes",
        "4.5",
        "changes to CloudTrail",
        **_calls(
            "cloudtrail", "CreateTrail", "UpdateTrail", "DeleteTrail", "StartLogging", "StopLogging"
        ),
        why="Turning off logging is often the first thing an attacker does, and a strong sign of an attack.",
        attack="An attacker stops the trail, then works without leaving a record.",
        severity="medium",
    ),
    Activity(
        "sign-in-failures",
        "4.6",
        "failed console sign-ins",
        '{ ($.eventName = ConsoleLogin) && ($.errorMessage = "Failed authentication") }',
        (_sign_in("Failure", mfa="No", errorMessage="Failed authentication"),),
        "Many failures in a short time can mean that someone is guessing passwords.",
        "An attacker tries common passwords against every user they know of.",
        impacts=("account_takeover", "audit_gap"),
    ),
    Activity(
        "kms-key-deletion",
        "4.7",
        "KMS keys being turned off or deleted",
        **_calls("kms", "DisableKey", "ScheduleKeyDeletion", by_source=True),
        why="Without its key, encrypted data can't be read. Deletion can only be cancelled during the waiting period.",
        attack="Someone schedules the deletion of a key, and the data is lost before anyone notices.",
        impacts=("data_loss", "audit_gap"),
    ),
    Activity(
        "bucket-policy-changes",
        "4.8",
        "changes to S3 bucket policies",
        **_calls(
            "s3",
            *("PutBucketAcl", "PutBucketPolicy", "PutBucketCors", "PutBucketLifecycle"),
            *("PutBucketReplication", "DeleteBucketPolicy", "DeleteBucketCors"),
            *("DeleteBucketLifecycle", "DeleteBucketReplication"),
            by_source=True,
        ),
        why="One change to a bucket's policy can make its files public or copy them to another account.",
        attack="An attacker sets up replication that quietly copies every new file to their own bucket.",
        impacts=("data_exposure", "audit_gap"),
    ),
    Activity(
        "config-changes",
        "4.9",
        "changes to AWS Config",
        **_calls(
            "config",
            *("StopConfigurationRecorder", "DeleteDeliveryChannel"),
            *("PutDeliveryChannel", "PutConfigurationRecorder"),
            by_source=True,
        ),
        why="If AWS Config stops recording, there is no history of what changed after that.",
        attack="An attacker stops the recorder before changing other settings.",
    ),
    Activity(
        "security-group-changes",
        "4.10",
        "security group changes",
        **_calls(
            "ec2",
            *("AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress"),
            *("RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress"),
            *("CreateSecurityGroup", "DeleteSecurityGroup"),
        ),
        why="Security groups decide what can be reached from the internet.",
        attack="A port is opened for a quick test and never closed again.",
        impacts=("lateral_movement", "audit_gap"),
    ),
    Activity(
        "network-acl-changes",
        "4.11",
        "network ACL changes",
        **_calls(
            "ec2",
            *("CreateNetworkAcl", "CreateNetworkAclEntry", "DeleteNetworkAcl"),
            *("DeleteNetworkAclEntry", "ReplaceNetworkAclEntry", "ReplaceNetworkAclAssociation"),
        ),
        why="Network ACLs protect whole subnets, so one change can expose or cut off many servers.",
        attack="A rule that blocked outside access is removed by mistake.",
        impacts=("lateral_movement", "service_disruption"),
    ),
    Activity(
        "gateway-changes",
        "4.12",
        "network gateway changes",
        **_calls(
            "ec2",
            *("CreateCustomerGateway", "DeleteCustomerGateway", "AttachInternetGateway"),
            *("CreateInternetGateway", "DeleteInternetGateway", "DetachInternetGateway"),
        ),
        why="Gateways connect your networks to the internet and to other sites.",
        attack="An internet gateway is attached to a network that was meant to stay private.",
        impacts=("lateral_movement", "service_disruption"),
    ),
    Activity(
        "route-changes",
        "4.13",
        "route table changes",
        **_calls(
            "ec2",
            *("CreateRoute", "CreateRouteTable", "ReplaceRoute", "ReplaceRouteTableAssociation"),
            *("DeleteRouteTable", "DeleteRoute", "DisassociateRouteTable"),
            by_source=True,
        ),
        why="Routes decide where traffic goes, and can send it somewhere it shouldn't.",
        attack="An attacker sends traffic through a server they control and reads it.",
        impacts=("data_exposure", "service_disruption"),
    ),
    Activity(
        "vpc-changes",
        "4.14",
        "VPC changes",
        # CIS also lists ClassicLink calls, but AWS has retired ClassicLink
        **_calls(
            "ec2",
            *("CreateVpc", "DeleteVpc", "ModifyVpcAttribute", "AcceptVpcPeeringConnection"),
            *("CreateVpcPeeringConnection", "DeleteVpcPeeringConnection"),
            "RejectVpcPeeringConnection",
        ),
        why="A peering connection can join your private network to someone else's.",
        attack="A new peering connection gives another account a way into your servers.",
        impacts=("lateral_movement", "service_disruption"),
    ),
    Activity(
        "organization-changes",
        "4.15",
        "AWS Organizations changes",
        **_calls(
            "organizations",
            *("AcceptHandshake", "AttachPolicy", "CreateAccount", "CreateOrganizationalUnit"),
            *("CreatePolicy", "DeclineHandshake", "DeleteOrganization"),
            *("DeleteOrganizationalUnit", "DeletePolicy", "DetachPolicy", "DisablePolicyType"),
            *("EnablePolicyType", "InviteAccountToOrganization", "LeaveOrganization"),
            *("MoveAccount", "RemoveAccountFromOrganization", "UpdatePolicy"),
            "UpdateOrganizationalUnit",
            by_source=True,
        ),
        why="Organisation policies limit what every account can do. Removing one affects them all at once.",
        attack="An attacker takes an account out of the organisation to escape its limits.",
        impacts=("account_takeover", "audit_gap"),
    ),
)


def _caught(filters: list[dict[str, Any]], event: Event) -> bool | None:
    """Whether someone is told about this event."""
    unsure = False
    for f in filters:
        found = matches(f["pattern"], event)
        if found is False or f["notifies"] is False or matches(f["pattern"], ORDINARY) is True:
            continue
        if found and f["notifies"]:
            return True
        unsure = True
    return None if unsure else False


def _missing_step(filters: list[dict[str, Any]], activity: Activity) -> str:
    """The first thing to fix on a trail that reaches CloudWatch Logs."""
    related = [f for f in filters if any(matches(f["pattern"], e) for e in activity.events)]
    related = [f for f in related if not matches(f["pattern"], ORDINARY)]
    if not all(any(matches(f["pattern"], e) for f in related) for e in activity.events):
        return (
            "A metric filter covers only some of these events."
            if related
            else "No metric filter looks for these events."
        )
    if not any(f["alarms"] for f in related):
        return "A metric filter counts these events, but has no alarm."
    return "There is an alarm, but not for every one of these events with a confirmed subscriber."


def evaluate_activity(activity: Activity, _: DiscoveredAsset, discovery: Discovery) -> Result:
    unsure = not discovery.is_complete(TRAIL, "global")
    reason, group = "No trail that records everything sends its events to CloudWatch Logs.", None
    for trail in discovery.of_type(TRAIL):
        c = trail.configuration
        if (
            not c["multiRegion"]
            or c["isLogging"] is False
            or c["managementEvents"] not in (None, "all")
            or not c["logGroup"]
        ):
            continue
        filters = c["logFilters"]
        if filters is None or c["isLogging"] is None or c["managementEvents"] is None:
            unsure = True
            continue
        caught = [_caught(filters, e) for e in activity.events]
        if all(caught):
            return Result(
                "pass",
                f"An alarm tells someone about {activity.what}.",
                evidence={"trail": trail.name},
                controls={activity.control: "pass"},
            )
        if False not in caught:
            unsure = True
            continue
        reason, group = _missing_step(filters, activity), c["logGroup"]
    evidence = {"filterPattern": activity.pattern, "logGroup": group}
    if unsure:
        return Result(
            "unknown",
            "Some trails, filters or alarms couldn't be read, so this can't be confirmed.",
            evidence=evidence,
            controls={activity.control: "unknown"},
        )
    cli = None
    if group:
        _, _, _, region, _, _, name, *_ = group.split(":")
        metric = f"metricName={activity.key},metricNamespace=SecurityAlarms,metricValue=1"
        cli = (
            f"aws logs put-metric-filter --log-group-name {shlex.quote(name)}"
            f" --filter-name {activity.key} --filter-pattern {shlex.quote(activity.pattern)}"
            f" --metric-transformations {metric} --region {region}"
        )
    return Result(
        "fail",
        f"Nobody is told about {activity.what}. {reason}",
        severity=activity.severity,
        evidence=evidence,
        controls={activity.control: "fail"},
        # Only the first step, and no help if the filter is there already
        cli=cli if reason.startswith("No metric filter") else None,
    )


ALARM_RULES = tuple(
    Rule(
        id=f"aws-alarm-{a.key}",
        title=f"No alarm for {a.what}",
        category="logging",
        resource_type=ACCOUNT,
        controls=(a.control,),
        why_it_matters=a.why,
        attack_scenario=a.attack,
        impacts=a.impacts,
        exploitability="hard",
        fix_summary=f"Set up an alarm for {a.what}.",
        fix_steps=(
            "If another tool already watches CloudTrail for this, such as a SIEM, mark this finding as intentional.",
            "In the CloudTrail console, check that a trail covering every region sends its events to CloudWatch Logs. Both services charge for the amount of data.",
            f"In the CloudWatch console, open the trail's log group and create a metric filter with this pattern: {a.pattern}",
            "Create an alarm on the filter's metric, for a sum of 1 or more in 5 minutes. Raise the number if it goes off too often.",
            "Send the alarm to an SNS topic, add an email address or chat tool to it, and confirm the subscription.",
        ),
        effort="hours",
        evaluate=partial(evaluate_activity, a),
    )
    for a in ACTIVITIES
)
