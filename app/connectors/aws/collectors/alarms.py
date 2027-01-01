"""Alarms on a trail's log group: metric filter -> metric -> alarm -> subscriber."""

from typing import Any

from app.connectors.aws.collectors.common import Reader, pages
from app.connectors.aws.sessions import AwsSession


def _metrics(alarm: dict[str, Any]) -> set[tuple[str, str]]:
    """The metrics an alarm watches, directly or in a calculation."""
    watched = [
        alarm,
        *(m.get("MetricStat", {}).get("Metric", {}) for m in alarm.get("Metrics", [])),
    ]
    return {(m["Namespace"], m["MetricName"]) for m in watched if "MetricName" in m}


class AlarmReader:
    """Keeps each region's alarms and each topic, since trails often share them."""

    def __init__(self, session: AwsSession, account_id: str):
        self.session, self.account_id = session, account_id
        self._alarms: dict[str, list[dict[str, Any]]] = {}
        self._topics: dict[str, bool | None] = {}

    def _has_subscriber(self, topic: str, reader: Reader) -> bool | None:
        if topic not in self._topics:
            sns = self.session.client("sns", topic.split(":")[3])
            self._topics[topic] = reader.read(
                "alarm subscribers",
                lambda: any(
                    # Until someone confirms, this says PendingConfirmation
                    s["SubscriptionArn"].startswith("arn:")
                    for s in pages(
                        sns, "list_subscriptions_by_topic", "Subscriptions", TopicArn=topic
                    )
                ),
                absent={"NotFound": False, "NotFoundException": False},
            )
        return self._topics[topic]

    def _notifies(self, alarm: dict[str, Any], reader: Reader) -> bool | None:
        if not alarm.get("ActionsEnabled"):
            return False
        topics = [a for a in alarm.get("AlarmActions", []) if a.split(":")[2] == "sns"]
        answers = [self._has_subscriber(t, reader) for t in topics]
        return True if True in answers else None if None in answers else False

    def read(self, log_group_arn: str | None, reader: Reader) -> list[dict[str, Any]] | None:
        """Every metric filter on the log group. None if it can't be read."""
        if not log_group_arn:
            return []
        _, _, _, region, owner, _, name, *_ = log_group_arn.split(":")
        if owner != self.account_id:
            return None  # an organisation's trail, whose logs are in another account
        logs = self.session.client("logs", region)
        filters = reader.read(
            "metric filters",
            lambda: list(
                pages(logs, "describe_metric_filters", "metricFilters", logGroupName=name)
            ),
            absent={"ResourceNotFoundException": []},
        )
        if not filters:
            return filters
        if region not in self._alarms:
            found = reader.read(
                "alarms",
                lambda: list(
                    pages(
                        self.session.client("cloudwatch", region),
                        "describe_alarms",
                        "MetricAlarms",
                        AlarmTypes=["MetricAlarm"],
                    )
                ),
            )
            if found is None:
                return None
            self._alarms[region] = found
        result = []
        for f in filters:
            metrics = {
                (t["metricNamespace"], t["metricName"]) for t in f.get("metricTransformations", [])
            }
            alarms = [a for a in self._alarms[region] if metrics & _metrics(a)]
            answers = [self._notifies(a, reader) for a in alarms]
            result.append(
                {
                    "filter": f["filterName"],
                    "pattern": f.get("filterPattern", ""),
                    "alarms": sorted(a["AlarmName"] for a in alarms),
                    "notifies": True if True in answers else None if None in answers else False,
                }
            )
        return result
