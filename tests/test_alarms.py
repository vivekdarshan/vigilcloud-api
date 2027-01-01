"""The CIS log alarm checks: reading filters, and the whole chain to a person."""

import json

import boto3
import pytest

from app.connectors.aws.collectors.alarms import AlarmReader
from app.connectors.aws.collectors.common import Reader
from app.connectors.aws.discovery import discover
from app.scanning.engine import evaluate
from app.scanning.log_patterns import matches
from app.scanning.rules.alarms import ACTIVITIES, ORDINARY, evaluate_activity
from app.scanning.types import TRAIL
from tests.helpers import LOG_GROUP, account, discovery, log_filter, trail
from tests.test_aws import ACCOUNT_ID, aws  # noqa: F401

BY_CONTROL = {a.control: a for a in ACTIVITIES}
EVENT = {
    "eventName": "DeleteTrail",
    "userIdentity": {"type": "Root", "mfa": True, "session": None},
    "items": [{"id": 7}],
}


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ('{ $.eventName = "DeleteTrail" }', True),
        ("{($.eventName=DeleteTrail)}", True),
        ("{ $.eventName = Delete* }", True),
        ('{ $.eventName = "*Trail" }', True),
        ("{ $.eventName = deletetrail }", False),
        ('{ $.eventName = "Delete?rail" }', False),  # only * is special
        ("{ $.eventName != DeleteTrail }", False),
        ("{ $.userIdentity.type = Root && $.eventName = Other }", False),
        # && goes before ||
        ("{ $.eventName = DeleteTrail || $.eventName = A && $.eventName = B }", True),
        ("{ ($.eventName = DeleteTrail || $.eventName = A) && $.eventName = B }", False),
        ("{ $.userIdentity.invokedBy NOT EXISTS }", True),
        ("{ $.eventName NOT EXISTS }", False),
        ("{ $.userIdentity.mfa IS TRUE }", True),
        ("{ $.userIdentity.session IS NULL }", True),
        ("{ $.items[0].id = 7 }", True),
        ("{ $['eventName'] = DeleteTrail }", True),
        ("{ $.missing = x }", False),
        # Anything we aren't sure about
        ("{ $.missing != x }", None),
        ("{ $.missing != x && $.eventName = Other }", False),
        ("{ $.missing != x || $.eventName = DeleteTrail }", True),
        ("{ $.items[0].id > 5 }", None),
        ("{ $.eventName = %Delete.*% }", None),
        ("DeleteTrail", None),
        ("", None),
        ("{ }", None),
        ("{ ($.eventName = DeleteTrail }", None),
        ("{ $.eventName = DeleteTrail extra }", None),
        ("{ " + "(" * 5000 + "$.eventName = A" + ")" * 5000 + " }", None),
    ],
)
def test_reading_filter_patterns(pattern, expected):
    assert matches(pattern, EVENT) is expected


def test_every_control_in_the_section_has_a_check():
    assert [a.control for a in ACTIVITIES] == [f"4.{n}" for n in range(1, 16)]


def check(control, *trails, failed=()):
    found = discovery(account(), *trails, failed=failed)
    return evaluate_activity(BY_CONTROL[control], account(), found)


@pytest.mark.parametrize("activity", ACTIVITIES, ids=lambda a: a.key)
def test_the_suggested_filter_passes_its_own_check(activity):
    assert len(activity.pattern) <= 1024  # the AWS limit
    assert matches(activity.pattern, ORDINARY) is False
    good = trail(logFilters=[log_filter(activity.pattern)])
    assert check(activity.control, good).status == "pass"
    bad = check(activity.control, trail(logFilters=[]))
    assert (bad.status, bad.controls) == ("fail", {activity.control: "fail"})
    assert bad.evidence["filterPattern"] == activity.pattern
    assert bad.cli.startswith("aws logs put-metric-filter --log-group-name trail-logs ")


DISABLE = "{ $.eventName = DisableKey }"
DELETE = "{ $.eventName = ScheduleKeyDeletion }"
BOTH = '{ ($.eventSource = "kms.amazonaws.com") && (($.eventName=DisableKey)||($.eventName=ScheduleKeyDeletion)) }'


@pytest.mark.parametrize(
    ("config", "status", "reason"),
    [
        ({"logFilters": [log_filter(BOTH)]}, "pass", ""),
        # Two filters can share the work
        ({"logFilters": [log_filter(DISABLE), log_filter(DELETE)]}, "pass", ""),
        ({"logFilters": [log_filter(DISABLE)]}, "fail", "only some"),
        ({"logFilters": [log_filter(BOTH, alarms=[], notifies=False)]}, "fail", "has no alarm"),
        ({"logFilters": [log_filter(BOTH, notifies=False)]}, "fail", "confirmed subscriber"),
        ({"logFilters": [log_filter(BOTH, notifies=None)]}, "unknown", ""),
        # An alarm on everything tells nobody anything
        ({"logFilters": [log_filter("{ $.eventName = * }")]}, "fail", "No metric filter"),
        ({"logFilters": [log_filter("ScheduleKeyDeletion")]}, "unknown", ""),  # can't be read
        ({"logFilters": [log_filter("ERROR", notifies=False)]}, "fail", "No metric filter"),
        ({"logFilters": None}, "unknown", ""),
        ({"logGroup": None, "logFilters": []}, "fail", "No trail"),
        ({"multiRegion": False}, "fail", "No trail"),
        ({"isLogging": False}, "fail", "No trail"),
        ({"managementEvents": "read_only"}, "fail", "No trail"),
        ({"isLogging": None}, "unknown", ""),
    ],
)
def test_every_link_in_the_chain_matters(config, status, reason):
    config = {"logFilters": [log_filter(BOTH)], **config}
    result = check("4.7", trail(**config))
    assert result.status == status
    assert reason in result.reason


def test_trails_that_could_not_be_listed_are_unknown():
    assert check("4.7", failed=((TRAIL, "global"),)).status == "unknown"
    assert check("4.7").status == "fail"


def test_one_good_trail_is_enough():
    good = trail("good", logFilters=[log_filter(BOTH)])
    assert check("4.7", trail("other", logFilters=None), good).status == "pass"


def test_logs_in_another_account_are_unknown_without_an_error(aws):  # noqa: F811
    reader = Reader()
    arn = "arn:aws:logs:us-east-1:999988887777:log-group:org:*"
    assert AlarmReader(aws, ACCOUNT_ID).read(arn, reader) is None
    assert reader.errors == []


def test_the_whole_chain_is_read_from_aws(aws):  # noqa: F811
    region = {"region_name": "us-east-1"}
    boto3.client("s3", **region).create_bucket(Bucket="trail-archive")
    logs, iam = boto3.client("logs", **region), boto3.client("iam")
    logs.create_log_group(logGroupName="trail-logs")
    role = iam.create_role(RoleName="trail", AssumeRolePolicyDocument=json.dumps({}))["Role"]
    cloudtrail = boto3.client("cloudtrail", **region)
    cloudtrail.create_trail(
        Name="main",
        S3BucketName="trail-archive",
        IsMultiRegionTrail=True,
        CloudWatchLogsLogGroupArn=LOG_GROUP,
        CloudWatchLogsRoleArn=role["Arn"],
    )
    cloudtrail.start_logging(Name="main")
    # A real trail does this unless told otherwise. moto's doesn't.
    cloudtrail.put_event_selectors(
        TrailName="main",
        EventSelectors=[{"ReadWriteType": "All", "IncludeManagementEvents": True}],
    )
    sns, cloudwatch = boto3.client("sns", **region), boto3.client("cloudwatch", **region)
    topics = {name: sns.create_topic(Name=name)["TopicArn"] for name in ("heard", "silent")}
    sns.subscribe(TopicArn=topics["heard"], Protocol="sms", Endpoint="+15555550100")

    def add(control, topic):
        name = BY_CONTROL[control].key
        logs.put_metric_filter(
            logGroupName="trail-logs",
            filterName=name,
            filterPattern=BY_CONTROL[control].pattern,
            metricTransformations=[
                {"metricName": name, "metricNamespace": "Security", "metricValue": "1"}
            ],
        )
        if topic:
            cloudwatch.put_metric_alarm(
                AlarmName=name,
                MetricName=name,
                Namespace="Security",
                AlarmActions=[topics[topic]],
                ComparisonOperator="GreaterThanOrEqualToThreshold",
                EvaluationPeriods=1,
                Period=300,
                Statistic="Sum",
                Threshold=1,
            )

    add("4.3", "heard")
    add("4.5", "silent")
    add("4.7", None)

    found = discover(aws, ACCOUNT_ID, ["us-east-1"])
    assert found.of_type(TRAIL)[0].configuration["readErrors"] == []
    results = {r.controls[0]: res for _, r, res in evaluate(found) if r.id.startswith("aws-alarm-")}
    assert results["4.3"].status == "pass"
    assert "confirmed subscriber" in results["4.5"].reason
    assert "has no alarm" in results["4.7"].reason
    assert results["4.5"].cli is None
    assert "No metric filter" in results["4.4"].reason
