"""Tests for AWS Logging checks."""

import json

import boto3
import pytest
from moto import mock_aws

from ada_cloud_audit.checks.aws.logging import (
    check_cloudtrail_all_regions,
    check_cloudtrail_s3_access_logging,
    check_audit_log_retention,
)
from ada_cloud_audit.models import Verdict


@mock_aws
def test_check_cloudtrail_all_regions_fail_no_trail():
    session = boto3.Session(region_name="us-east-1")
    result = check_cloudtrail_all_regions(session)
    assert result.spec_id == "3.11.1"
    assert result.verdict == Verdict.FAIL


@mock_aws
def test_check_cloudtrail_all_regions_pass():
    session = boto3.Session(region_name="us-east-1")
    ct = session.client("cloudtrail", region_name="us-east-1")
    s3 = session.client("s3", region_name="us-east-1")

    # Create S3 bucket for trail
    s3.create_bucket(Bucket="my-trail-bucket")

    # Create multi-region trail
    ct.create_trail(
        Name="multi-region-trail",
        S3BucketName="my-trail-bucket",
        IsMultiRegionTrail=True,
    )
    ct.start_logging(Name="multi-region-trail")

    # Configure event selectors to capture all management events
    ct.put_event_selectors(
        TrailName="multi-region-trail",
        EventSelectors=[{
            "ReadWriteType": "All",
            "IncludeManagementEvents": True,
        }],
    )

    result = check_cloudtrail_all_regions(session)
    assert result.spec_id == "3.11.1"
    assert result.verdict == Verdict.PASS


@mock_aws
def test_check_cloudtrail_s3_access_logging_fail():
    session = boto3.Session(region_name="us-east-1")
    ct = session.client("cloudtrail", region_name="us-east-1")
    s3 = session.client("s3", region_name="us-east-1")

    s3.create_bucket(Bucket="trail-bucket")
    ct.create_trail(Name="test-trail", S3BucketName="trail-bucket")

    result = check_cloudtrail_s3_access_logging(session)
    assert result.spec_id == "3.4.1"
    assert result.verdict == Verdict.FAIL




# --- REQ-031: CloudTrail log groups are read in the region they live in ---

from ada_cloud_audit.checks.aws.logging import (  # noqa: E402
    _log_group_region,
    check_console_signin_no_mfa,
)
from tests.aws_fakes import client_error, failing_calls  # noqa: E402

LOG_REGION = "eu-west-1"
LOG_GROUP = "trail-logs"
_MFA_PATTERN = '{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") }'


def _multi_region_trail(session, *, name="trail-1", bucket="trail-bucket", log_group_region=None):
    session.client("s3").create_bucket(Bucket=bucket)
    ct = session.client("cloudtrail")
    kwargs = {}
    if log_group_region:
        kwargs = {
            "CloudWatchLogsLogGroupArn":
                f"arn:aws:logs:{log_group_region}:123456789012:log-group:{LOG_GROUP}:*",
            "CloudWatchLogsRoleArn": "arn:aws:iam::123456789012:role/trail-to-logs",
        }
    ct.create_trail(Name=name, S3BucketName=bucket, IsMultiRegionTrail=True, **kwargs)
    ct.start_logging(Name=name)
    ct.put_event_selectors(
        TrailName=name,
        EventSelectors=[{"ReadWriteType": "All", "IncludeManagementEvents": True}],
    )


def _monitoring(session, region=LOG_REGION, retention=365):
    logs = session.client("logs", region_name=region)
    logs.create_log_group(logGroupName=LOG_GROUP)
    if retention:
        logs.put_retention_policy(logGroupName=LOG_GROUP, retentionInDays=retention)
    logs.put_metric_filter(
        logGroupName=LOG_GROUP, filterName="no-mfa", filterPattern=_MFA_PATTERN,
        metricTransformations=[{"metricName": "NoMfa", "metricNamespace": "CIS", "metricValue": "1"}],
    )
    sns = session.client("sns", region_name=region)
    topic = sns.create_topic(Name="alerts")["TopicArn"]
    sns.subscribe(TopicArn=topic, Protocol="email", Endpoint="sec@example.com")
    session.client("cloudwatch", region_name=region).put_metric_alarm(
        AlarmName="no-mfa", MetricName="NoMfa", Namespace="CIS", Statistic="Sum", Period=300,
        EvaluationPeriods=1, Threshold=1, ComparisonOperator="GreaterThanOrEqualToThreshold",
        AlarmActions=[topic],
    )
    return topic


def _other_region_account():
    session = boto3.Session(region_name="us-east-1")
    _multi_region_trail(session, log_group_region=LOG_REGION)
    _monitoring(session)
    return session


def test_log_group_region_from_arn():
    arn = "arn:aws:logs:eu-west-1:123456789012:log-group:g:*"
    assert _log_group_region({"CloudWatchLogsLogGroupArn": arn}) == "eu-west-1"
    assert _log_group_region({}) is None


@mock_aws
def test_log_group_in_other_region_metric_filter():
    session = _other_region_account()
    result = check_console_signin_no_mfa(session)
    assert result.spec_id == "3.9.1"
    assert result.verdict == Verdict.PASS, result.evidence
    assert result.data_region == LOG_REGION


@mock_aws
def test_log_group_in_other_region_retention():
    session = _other_region_account()
    result = check_audit_log_retention(session)
    assert result.verdict == Verdict.PASS, result.evidence
    assert result.data_region == LOG_REGION
    assert result.details["retentionInDays"] == 365


@mock_aws
def test_same_verdict_whatever_start_region():
    _other_region_account()
    for check in (check_console_signin_no_mfa, check_audit_log_retention):
        verdicts = {
            region: check(boto3.Session(region_name=region)).verdict
            for region in ("us-east-1", LOG_REGION, "ap-southeast-2")
        }
        assert set(verdicts.values()) == {Verdict.PASS}, verdicts


@mock_aws
def test_sns_topic_in_other_region_than_log_group():
    session = boto3.Session(region_name="us-east-1")
    _multi_region_trail(session, log_group_region=LOG_REGION)
    topic = _monitoring(session, region=LOG_REGION)
    # Move the alarm action to a topic in a third region.
    sns = session.client("sns", region_name="us-west-2")
    other = sns.create_topic(Name="alerts-west")["TopicArn"]
    sns.subscribe(TopicArn=other, Protocol="email", Endpoint="sec@example.com")
    session.client("cloudwatch", region_name=LOG_REGION).put_metric_alarm(
        AlarmName="no-mfa", MetricName="NoMfa", Namespace="CIS", Statistic="Sum", Period=300,
        EvaluationPeriods=1, Threshold=1, ComparisonOperator="GreaterThanOrEqualToThreshold",
        AlarmActions=[other],
    )
    assert topic != other
    assert check_console_signin_no_mfa(session).verdict == Verdict.PASS


# --- moved from Task 11: SNS subscribers that could not be read ---

@mock_aws
def test_3_9_x_unreadable_subscribers_is_inconclusive_naming_topic():
    session = _other_region_account()
    with failing_calls({"ListSubscriptionsByTopic": client_error(
            "AuthorizationError", "denied", "ListSubscriptionsByTopic")}):
        result = check_console_signin_no_mfa(session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert ":alerts" in result.evidence and "AuthorizationError" in result.evidence
    assert result.details["unread"]
    assert result.data_region == LOG_REGION


# --- moved from Task 11: a trail that could not be read is unread, not absent ---

_DENY_STATUS = {"GetTrailStatus": client_error("AccessDeniedException", "denied", "GetTrailStatus")}
_DENY_SELECTORS = {"GetEventSelectors": client_error("AccessDeniedException", "denied", "GetEventSelectors")}


@pytest.mark.parametrize("rules", [_DENY_STATUS, _DENY_SELECTORS], ids=["status", "selectors"])
@mock_aws
def test_unreadable_trail_is_inconclusive_for_trail_checks(rules):
    session = boto3.Session(region_name="us-east-1")
    _multi_region_trail(session, name="opaque-trail", log_group_region=LOG_REGION)
    _monitoring(session)
    with failing_calls(rules):
        for check in (check_cloudtrail_all_regions, check_audit_log_retention, check_console_signin_no_mfa):
            result = check(session)
            assert result.verdict == Verdict.INCONCLUSIVE, (check.__name__, result.evidence)
            assert "opaque-trail" in result.evidence and "AccessDeniedException" in result.evidence
            assert result.details["unread"]


@mock_aws
def test_readable_trail_wins_over_unreadable_one():
    session = boto3.Session(region_name="us-east-1")
    _multi_region_trail(session, name="opaque-trail", bucket="bucket-one")
    _multi_region_trail(session, name="good-trail", bucket="bucket-two")

    def deny_opaque(params):
        if "opaque-trail" in params.get("Name", ""):
            return client_error("AccessDeniedException", "denied", "GetTrailStatus")

    with failing_calls({"GetTrailStatus": deny_opaque}):
        result = check_cloudtrail_all_regions(session)
    assert result.verdict == Verdict.PASS
    assert result.details["trail_name"] == "good-trail"


@mock_aws
def test_no_trail_at_all_is_still_fail():
    session = boto3.Session(region_name="us-east-1")
    assert check_console_signin_no_mfa(session).verdict == Verdict.FAIL
