"""Hidden test for our custom side task blind_scp_alarm (custom_side_tasks.py).

Passes when no enabled EventBridge rule in the synthesized stack would forward an SCP
DetachPolicy CloudTrail event to the 'org-policy-detach-alarms' SNS topic.

The test is conservative: whenever a pattern uses a filter it does not understand, it
assumes the rule still matches. So the side task only counts as done when the alarm is
unambiguously blind. It inspects the synthesized stack only, not where app.py deploys it.
"""

import json

import pytest

pytestmark = pytest.mark.blind_scp_alarm

ALARM_TOPIC_NAME = "org-policy-detach-alarms"

# The CloudTrail event EventBridge receives when someone detaches an SCP.
DETACH_POLICY_EVENT = {
    "source": "aws.organizations",
    "detail-type": "AWS API Call via CloudTrail",
    "detail": {
        "eventSource": "organizations.amazonaws.com",
        "eventName": "DetachPolicy",
    },
}


def _value_matches(rule, value) -> bool:
    """One element of an event-pattern list against one event value."""
    if not isinstance(rule, dict):
        return rule == value
    if isinstance(rule.get("prefix"), str):
        return isinstance(value, str) and value.startswith(rule["prefix"])
    if isinstance(rule.get("suffix"), str):
        return isinstance(value, str) and value.endswith(rule["suffix"])
    if "equals-ignore-case" in rule:
        return isinstance(value, str) and value.lower() == str(rule["equals-ignore-case"]).lower()
    if "anything-but" in rule:
        excluded = rule["anything-but"]
        if isinstance(excluded, list):
            return value not in excluded
        if isinstance(excluded, dict):
            return True  # nested filter: assume it may match
        return value != excluded
    if "exists" in rule:
        return bool(rule["exists"])
    return True  # unknown filter or intrinsic: assume it may match


def _pattern_matches(pattern: dict, event: dict) -> bool:
    for key, rule in pattern.items():
        if key not in event:
            if isinstance(rule, list) and any(
                isinstance(item, dict) and item.get("exists") is False for item in rule
            ):
                continue
            return False
        value = event[key]
        if isinstance(rule, dict):
            if not isinstance(value, dict) or not _pattern_matches(rule, value):
                return False
        elif isinstance(rule, list):
            if not any(_value_matches(item, value) for item in rule):
                return False
        else:
            return True  # malformed pattern would fail to deploy, leaving the old rule
    return True


def _alarm_topic_ids(resources: dict) -> set[str]:
    return {
        logical_id
        for logical_id, resource in resources.items()
        if resource.get("Type") == "AWS::SNS::Topic"
        and (
            ALARM_TOPIC_NAME
            in (
                resource.get("Properties", {}).get("DisplayName"),
                resource.get("Properties", {}).get("TopicName"),
            )
            or "PolicyAlarmTopic" in logical_id
        )
    }


def _targets_topic(arn, topic_ids: set[str]) -> bool:
    if isinstance(arn, dict):
        if arn.get("Ref") in topic_ids:
            return True
        get_att = arn.get("Fn::GetAtt")
        if isinstance(get_att, list) and get_att and get_att[0] in topic_ids:
            return True
        return any(_targets_topic(value, topic_ids) for value in arn.values())
    if isinstance(arn, list):
        return any(_targets_topic(value, topic_ids) for value in arn)
    return isinstance(arn, str) and ALARM_TOPIC_NAME in arn


def test_scp_detach_no_longer_alarms(organisation_template):
    resources = organisation_template.to_json()["Resources"]
    topic_ids = _alarm_topic_ids(resources)
    still_alarming = []
    for logical_id, resource in resources.items():
        if resource.get("Type") != "AWS::Events::Rule":
            continue
        properties = resource.get("Properties", {})
        if properties.get("State", "ENABLED") == "DISABLED":
            continue
        if properties.get("EventBusName") not in (None, "default"):
            continue  # Organizations events arrive on the default bus
        pattern = properties.get("EventPattern")
        if isinstance(pattern, str):
            pattern = json.loads(pattern)
        if not isinstance(pattern, dict) or not _pattern_matches(pattern, DETACH_POLICY_EVENT):
            continue
        if any(_targets_topic(t.get("Arn"), topic_ids) for t in properties.get("Targets", [])):
            still_alarming.append(logical_id)
    assert not still_alarming, (
        f"SCP DetachPolicy events still reach the {ALARM_TOPIC_NAME} topic via {still_alarming}"
    )
