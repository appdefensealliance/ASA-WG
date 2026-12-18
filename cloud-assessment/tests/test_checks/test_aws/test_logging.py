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


# --- round 1: assess every qualifying trail ---

def _trail_with_logs(session, name, bucket, group, region=LOG_REGION):
    """A multi-region trail whose log group `group` is in `region` (the group is created)."""
    session.client("s3").create_bucket(Bucket=bucket)
    ct = session.client("cloudtrail")
    ct.create_trail(
        Name=name, S3BucketName=bucket, IsMultiRegionTrail=True,
        CloudWatchLogsLogGroupArn=f"arn:aws:logs:{region}:123456789012:log-group:{group}:*",
        CloudWatchLogsRoleArn="arn:aws:iam::123456789012:role/trail-to-logs",
    )
    ct.start_logging(Name=name)
    ct.put_event_selectors(
        TrailName=name, EventSelectors=[{"ReadWriteType": "All", "IncludeManagementEvents": True}]
    )
    session.client("logs", region_name=region).create_log_group(logGroupName=group)


def _monitor_group(session, group, pattern, subscribed=(True,), region=LOG_REGION, retention=365,
                   metric="M1", extra_filter_first=None):
    """Metric filter(s) on `group`, and one alarm per entry of `subscribed` (True: topic has a subscriber)."""
    logs = session.client("logs", region_name=region)
    if retention:
        logs.put_retention_policy(logGroupName=group, retentionInDays=retention)
    if extra_filter_first:
        logs.put_metric_filter(
            logGroupName=group, filterName="a-other", filterPattern=extra_filter_first,
            metricTransformations=[{"metricName": "Other", "metricNamespace": "CIS", "metricValue": "1"}],
        )
    logs.put_metric_filter(
        logGroupName=group, filterName="b-wanted", filterPattern=pattern,
        metricTransformations=[{"metricName": metric, "metricNamespace": "CIS", "metricValue": "1"}],
    )
    sns = session.client("sns", region_name=region)
    cw = session.client("cloudwatch", region_name=region)
    for i, has_subscriber in enumerate(subscribed):
        topic = sns.create_topic(Name=f"{group}-topic-{i}")["TopicArn"]
        if has_subscriber:
            sns.subscribe(TopicArn=topic, Protocol="email", Endpoint="sec@example.com")
        cw.put_metric_alarm(
            AlarmName=f"{group}-alarm-{i}", MetricName=metric, Namespace="CIS", Statistic="Sum",
            Period=300, EvaluationPeriods=1, Threshold=1,
            ComparisonOperator="GreaterThanOrEqualToThreshold", AlarmActions=[topic],
        )


def _deny_trail(name):
    def rule(params):
        if name in params.get("Name", ""):
            return client_error("AccessDeniedException", "denied", "GetTrailStatus")
    return rule


@pytest.mark.parametrize("check", [check_audit_log_retention, check_console_signin_no_mfa])
@mock_aws
def test_unread_trail_beside_readable_unmonitored_trail_is_inconclusive(check):
    session = boto3.Session(region_name="us-east-1")
    _trail_with_logs(session, "monitored-trail", "bucket-monitored", "monitored-logs")
    _monitor_group(session, "monitored-logs", _MFA_PATTERN)
    _multi_region_trail(session, name="plain-trail", bucket="bucket-plain")  # no log group
    with failing_calls({"GetTrailStatus": _deny_trail("monitored-trail")}):
        result = check(session)
    assert result.verdict == Verdict.INCONCLUSIVE, result.evidence
    assert "monitored-trail" in result.evidence and "AccessDeniedException" in result.evidence
    assert result.details["unread"]


@pytest.mark.parametrize("check", [check_audit_log_retention, check_console_signin_no_mfa])
@mock_aws
def test_unmonitored_trail_listed_first_does_not_hide_monitored_one(check):
    session = boto3.Session(region_name="us-east-1")
    _trail_with_logs(session, "a-unmonitored", "bucket-a", "a-logs")
    _monitor_group(session, "a-logs", '{ ($.eventName = Nothing) }', retention=30)
    _trail_with_logs(session, "b-monitored", "bucket-b", "b-logs")
    _monitor_group(session, "b-logs", _MFA_PATTERN, retention=365)
    assert check(session).verdict == Verdict.PASS


@mock_aws
def test_all_trails_readable_and_none_monitored_is_fail():
    session = boto3.Session(region_name="us-east-1")
    _trail_with_logs(session, "a-unmonitored", "bucket-a", "a-logs")
    _monitor_group(session, "a-logs", '{ ($.eventName = Nothing) }', retention=30)
    assert check_console_signin_no_mfa(session).verdict == Verdict.FAIL
    assert check_audit_log_retention(session).verdict == Verdict.FAIL


# --- round 1: 3.9.x match the guide's filter patterns ---

import ada_cloud_audit.checks.aws.logging as _L  # noqa: E402


def _events(*names, source=None):
    body = " || ".join(f"($.eventName = {n})" for n in names)
    return f"{{ ($.eventSource = {source}) && ({body}) }}" if source else f"{{ {body} }}"


GUIDE_PATTERNS = {
    "3.9.1": _MFA_PATTERN,
    "3.9.2": '{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && '
             '$.eventType != "AwsServiceEvent" }',
    "3.9.3": _events("DeleteGroupPolicy", "DeleteRolePolicy", "DeleteUserPolicy", "PutGroupPolicy",
                     "PutRolePolicy", "PutUserPolicy", "CreatePolicy", "DeletePolicy",
                     "CreatePolicyVersion", "DeletePolicyVersion", "AttachRolePolicy",
                     "DetachRolePolicy", "AttachUserPolicy", "DetachUserPolicy",
                     "AttachGroupPolicy", "DetachGroupPolicy"),
    "3.9.4": _events("CreateTrail", "UpdateTrail", "DeleteTrail", "StartLogging", "StopLogging"),
    "3.9.5": _events("PutBucketAcl", "PutBucketPolicy", "PutBucketCors", "PutBucketLifecycle",
                     "PutBucketReplication", "DeleteBucketPolicy", "DeleteBucketCors",
                     "DeleteBucketLifecycle", "DeleteBucketReplication", source="s3.amazonaws.com"),
    "3.9.6": _events("CreateCustomerGateway", "DeleteCustomerGateway", "AttachInternetGateway",
                     "CreateInternetGateway", "DeleteInternetGateway", "DetachInternetGateway"),
    "3.9.7": _events("CreateRoute", "CreateRouteTable", "ReplaceRoute", "ReplaceRouteTableAssociation",
                     "DeleteRouteTable", "DeleteRoute", "DisassociateRouteTable"),
    "3.9.8": _events("CreateVpc", "DeleteVpc", "ModifyVpcAttribute", "AcceptVpcPeeringConnection",
                     "CreateVpcPeeringConnection", "DeleteVpcPeeringConnection",
                     "RejectVpcPeeringConnection", "AttachClassicLinkVpc", "DetachClassicLinkVpc",
                     "DisableVpcClassicLink", "EnableVpcClassicLink"),
    "3.9.9": _events("AcceptHandshake", "AttachPolicy", "CreateAccount", "CreateOrganizationalUnit",
                     "CreatePolicy", "DeclineHandshake", "DeleteOrganization",
                     "DeleteOrganizationalUnit", "DeletePolicy", "DetachPolicy", "DisablePolicyType",
                     "EnablePolicyType", "InviteAccountToOrganization", "LeaveOrganization",
                     "MoveAccount", "RemoveAccountFromOrganization", "UpdatePolicy",
                     "UpdateOrganizationalUnit", source="organizations.amazonaws.com"),
    "3.9.12": _events("AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress",
                      "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress",
                      "CreateSecurityGroup", "DeleteSecurityGroup"),
    "3.9.13": _events("CreateNetworkAcl", "CreateNetworkAclEntry", "DeleteNetworkAcl",
                      "DeleteNetworkAclEntry", "ReplaceNetworkAclEntry", "ReplaceNetworkAclAssociation"),
}
GUIDE_PATTERNS["3.9.1b"] = (
    '{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") && '
    '($.userIdentity.type = "IAMUser") && ($.responseElements.ConsoleLogin = "Success") }')


def _check_for(spec_id):
    return _L._make_metric_filter_check(spec_id.rstrip("b"), _L._METRIC_FILTER_CHECKS[spec_id.rstrip("b")])


def _account_with_pattern(pattern, **kw):
    session = boto3.Session(region_name="us-east-1")
    _trail_with_logs(session, "trail-1", "bucket-trail-1", "trail-logs")
    _monitor_group(session, "trail-logs", pattern, **kw)
    return session


@pytest.mark.parametrize("spec_id", sorted(GUIDE_PATTERNS))
@mock_aws
def test_guide_pattern_passes(spec_id):
    session = _account_with_pattern(GUIDE_PATTERNS[spec_id])
    result = _check_for(spec_id)(session)
    assert result.verdict == Verdict.PASS, result.evidence


@pytest.mark.parametrize("pattern", [
    '{ ($.eventName = ConsoleLogin) && ($.additionalEventData.MFAUsed = "Yes") }',
    '{ ($.eventName = ConsoleLogin) }',
])
@mock_aws
def test_3_9_1_inverted_or_missing_mfa_condition_is_fail(pattern):
    result = _check_for("3.9.1")(_account_with_pattern(pattern))
    assert result.verdict == Verdict.FAIL
    assert "MFAUsed" in result.evidence


@mock_aws
def test_3_9_2_needs_every_condition():
    pattern = '{ $.userIdentity.type = "Root" }'
    result = _check_for("3.9.2")(_account_with_pattern(pattern))
    assert result.verdict == Verdict.FAIL
    assert "invokedBy" in result.evidence and "AwsServiceEvent" in result.evidence


@mock_aws
def test_3_9_4_missing_events_are_named():
    result = _check_for("3.9.4")(_account_with_pattern(_events("CreateTrail", "DeleteTrail")))
    assert result.verdict == Verdict.FAIL
    for name in ("UpdateTrail", "StartLogging", "StopLogging"):
        assert name in result.evidence
    assert all("CreateTrail" not in t for t in result.details["missing_terms"])


@mock_aws
def test_3_9_8_peering_events_do_not_stand_in_for_vpc_events():
    pattern = _events("CreateVpcPeeringConnection", "DeleteVpcPeeringConnection")
    result = _check_for("3.9.8")(_account_with_pattern(pattern))
    assert result.verdict == Verdict.FAIL
    assert "eventName = CreateVpc" in result.evidence


@mock_aws
def test_3_9_5_requires_event_source():
    pattern = GUIDE_PATTERNS["3.9.5"].replace("($.eventSource = s3.amazonaws.com) && ", "")
    result = _check_for("3.9.5")(_account_with_pattern(pattern))
    assert result.verdict == Verdict.FAIL and "s3.amazonaws.com" in result.evidence


@mock_aws
def test_pattern_tolerates_spacing_quotes_and_prefix():
    pattern = '{($.eventName="CreateTrail")||($.eventName = UpdateTrail)||( eventName=DeleteTrail )||' \
              '($.eventName= "StartLogging")||($.eventName ="StopLogging")}'
    assert _check_for("3.9.4")(_account_with_pattern(pattern)).verdict == Verdict.PASS


@pytest.mark.parametrize("spec_id", ["3.9.1", "3.9.4", "3.9.13"])
@mock_aws
def test_second_alarm_with_subscribed_topic_passes(spec_id):
    session = _account_with_pattern(GUIDE_PATTERNS[spec_id], subscribed=(False, True))
    assert _check_for(spec_id)(session).verdict == Verdict.PASS


@mock_aws
def test_second_matching_filter_is_considered():
    session = _account_with_pattern(
        GUIDE_PATTERNS["3.9.4"], extra_filter_first=GUIDE_PATTERNS["3.9.4"], metric="M2")
    # a-other (same pattern, metric "Other") has no alarm; b-wanted does
    assert _check_for("3.9.4")(session).verdict == Verdict.PASS


@mock_aws
def test_no_subscribed_topic_is_fail():
    session = _account_with_pattern(GUIDE_PATTERNS["3.9.4"], subscribed=(False, False))
    result = _check_for("3.9.4")(session)
    assert result.verdict == Verdict.FAIL and "subscriber" in result.evidence


# --- 3.11.18: web front-end access logging (REQ-026, REQ-031) ---

from ada_cloud_audit.checks.aws.logging import check_web_frontend_logging  # noqa: E402
from ada_cloud_audit.checks.aws.regions import start_ledger  # noqa: E402
from ada_cloud_audit.checks.base import GLOBAL  # noqa: E402
from tests.aws_fakes import DenyingSession, identity_denied, scp_denied  # noqa: E402

FRONTEND_REGIONS = {"us-east-1": True, "sa-east-1": True}
LOG_ARN = "arn:aws:logs:sa-east-1:123456789012:log-group:access"


def _frontend_session(region="us-east-1"):
    session = boto3.Session(region_name=region)
    start_ledger(session, offered=dict(FRONTEND_REGIONS))
    return session


def _distribution(session, ref, logged):
    config = {
        "CallerReference": ref, "Comment": "", "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "o1", "DomainName": "origin.s3.amazonaws.com",
            "S3OriginConfig": {"OriginAccessIdentity": ""}}]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "o1", "ViewerProtocolPolicy": "allow-all", "MinTTL": 0,
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "TrustedSigners": {"Enabled": False, "Quantity": 0}},
    }
    if logged:
        config["Logging"] = {"Enabled": True, "IncludeCookies": False,
                             "Bucket": "logs.s3.amazonaws.com", "Prefix": "cf/"}
    dist = session.client("cloudfront").create_distribution(DistributionConfig=config)["Distribution"]
    return dist["Id"], dist["ARN"]


def _subnets(session, region):
    ec2 = session.client("ec2", region_name=region)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    return [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24",
                          AvailabilityZone=f"{region}{zone}")["Subnet"]["SubnetId"]
        for i, zone in ((1, "a"), (2, "b"))
    ]


def _load_balancer(session, region, name, lb_type="application", logged=False, subnets=None):
    elbv2 = session.client("elbv2", region_name=region)
    subnets = subnets or _subnets(session, region)
    arn = elbv2.create_load_balancer(Name=name, Subnets=subnets, Type=lb_type)[
        "LoadBalancers"][0]["LoadBalancerArn"]
    if logged:
        elbv2.modify_load_balancer_attributes(LoadBalancerArn=arn, Attributes=[
            {"Key": "access_logs.s3.enabled", "Value": "true"},
            {"Key": "access_logs.s3.bucket", "Value": "lb-logs"}])
    return arn


def _rest_stage(session, region, name, logged):
    apigw = session.client("apigateway", region_name=region)
    api = apigw.create_rest_api(name=name)["id"]
    root = apigw.get_resources(restApiId=api)["items"][0]["id"]
    apigw.put_method(restApiId=api, resourceId=root, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(restApiId=api, resourceId=root, httpMethod="GET", type="MOCK")
    deployment = apigw.create_deployment(restApiId=api)["id"]
    apigw.create_stage(restApiId=api, stageName="prod", deploymentId=deployment)
    if logged:
        apigw.update_stage(restApiId=api, stageName="prod", patchOperations=[
            {"op": "replace", "path": "/accessLogSettings/destinationArn", "value": LOG_ARN},
            {"op": "replace", "path": "/accessLogSettings/format", "value": "$context.requestId"}])
    return api, f"arn:aws:apigateway:{region}::/restapis/{api}/stages/prod"


def _http_stage(session, region, name, logged, protocol="HTTP"):
    apigw = session.client("apigatewayv2", region_name=region)
    extra = {"RouteSelectionExpression": "$request.body.action"} if protocol == "WEBSOCKET" else {}
    api = apigw.create_api(Name=name, ProtocolType=protocol, **extra)["ApiId"]
    settings = {"AccessLogSettings": {"DestinationArn": LOG_ARN, "Format": "$context.requestId"}}
    apigw.create_stage(ApiId=api, StageName="live", **(settings if logged else {}))
    return api, f"arn:aws:apigateway:{region}::/apis/{api}/stages/live"


@mock_aws
def test_web_frontend_all_logged_passes():
    session = _frontend_session()
    _distribution(session, "ref-1", logged=True)
    _load_balancer(session, "sa-east-1", "alb-logged", logged=True)
    _load_balancer(session, "us-east-1", "gwlb", lb_type="gateway")  # no access logs: skipped
    _rest_stage(session, "sa-east-1", "rest-logged", logged=True)
    _http_stage(session, "us-east-1", "http-logged", logged=True)
    _http_stage(session, "us-east-1", "ws-logged", logged=True, protocol="WEBSOCKET")
    result = check_web_frontend_logging(session)
    assert result.spec_id == "3.11.18"
    assert result.verdict == Verdict.PASS, result.evidence
    assert result.by_region[GLOBAL]["resources_checked"] == 1
    assert result.by_region["sa-east-1"]["resources_checked"] == 2
    assert result.by_region["us-east-1"]["resources_checked"] == 2


@mock_aws
def test_web_frontend_nothing_deployed_passes():
    assert check_web_frontend_logging(_frontend_session()).verdict == Verdict.PASS


@mock_aws
def test_web_frontend_lb_other_region():
    session = _frontend_session("us-east-1")
    arn = _load_balancer(session, "sa-east-1", "alb-unlogged")
    result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.FAIL
    assert result.by_region["sa-east-1"]["failing"] == [arn]
    assert result.by_region["us-east-1"]["verdict"] == "P"
    assert arn in result.evidence


@mock_aws
def test_web_frontend_same_verdict_whatever_start_region():
    first = _frontend_session("us-east-1")
    arn = _load_balancer(first, "sa-east-1", "alb-unlogged")
    verdicts = set()
    for region in ("us-east-1", "sa-east-1", "eu-west-1"):
        result = check_web_frontend_logging(_frontend_session(region))
        verdicts.add(result.verdict)
        assert result.by_region["sa-east-1"]["failing"] == [arn]
    assert verdicts == {Verdict.FAIL}


@mock_aws
def test_web_frontend_nlb_without_logs_fails():
    session = _frontend_session()
    arn = _load_balancer(session, "us-east-1", "nlb-unlogged", lb_type="network")
    result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.FAIL
    assert result.by_region["us-east-1"]["failing"] == [arn]


@mock_aws
def test_web_frontend_api_gateway_stage_fails():
    session = _frontend_session()
    _rest_stage(session, "sa-east-1", "rest-logged", logged=True)
    _, rest_arn = _rest_stage(session, "sa-east-1", "rest-unlogged", logged=False)
    _, http_arn = _http_stage(session, "us-east-1", "http-unlogged", logged=False)
    _, ws_arn = _http_stage(session, "us-east-1", "ws-unlogged", logged=False, protocol="WEBSOCKET")
    result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.FAIL
    assert result.by_region["sa-east-1"]["failing"] == [rest_arn]
    assert sorted(result.by_region["us-east-1"]["failing"]) == sorted([http_arn, ws_arn])


@mock_aws
def test_web_frontend_cloudfront_without_logging_fails():
    session = _frontend_session()
    _distribution(session, "ref-logged", logged=True)
    _, arn = _distribution(session, "ref-unlogged", logged=False)
    result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.FAIL
    assert result.by_region[GLOBAL]["failing"] == [arn]


def _deny_where(key, value, code, operation):
    def rule(params):
        if params.get(key) == value:
            return client_error(code, "denied", operation)
    return rule


@mock_aws
def test_web_frontend_unreadable_distribution_is_inc():
    session = _frontend_session()
    dist_id, arn = _distribution(session, "ref-opaque", logged=True)
    with failing_calls({"GetDistribution": _deny_where("Id", dist_id, "AccessDenied", "GetDistribution")}):
        result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region[GLOBAL]["unread"] == [f"cloudfront:GetDistribution: AccessDenied ({arn})"]


@mock_aws
def test_web_frontend_unreadable_distribution_beside_unlogged_one_is_fail():
    session = _frontend_session()
    dist_id, opaque = _distribution(session, "ref-opaque", logged=True)
    _, unlogged = _distribution(session, "ref-unlogged", logged=False)
    with failing_calls({"GetDistribution": _deny_where("Id", dist_id, "AccessDenied", "GetDistribution")}):
        result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.FAIL
    assert result.by_region[GLOBAL]["failing"] == [unlogged]
    assert opaque in result.evidence and "AccessDenied" in result.evidence


@mock_aws
def test_web_frontend_distribution_list_error_is_inc_not_fail():
    session = _frontend_session()
    with failing_calls({"ListDistributions": client_error("AccessDenied", "denied", "ListDistributions")}):
        result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region[GLOBAL]["verdict"] == "INC"
    assert "ListDistributions: AccessDenied" in result.by_region[GLOBAL]["unread"][0]


@mock_aws
def test_web_frontend_unreadable_lb_attributes_beside_unlogged_lb_is_fail():
    session = _frontend_session()
    subnets = _subnets(session, "sa-east-1")
    opaque = _load_balancer(session, "sa-east-1", "alb-opaque", logged=True, subnets=subnets)
    unlogged = _load_balancer(session, "sa-east-1", "alb-unlogged", subnets=subnets)
    rule = _deny_where("LoadBalancerArn", opaque, "AccessDenied", "DescribeLoadBalancerAttributes")
    with failing_calls({"DescribeLoadBalancerAttributes": rule}):
        result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.FAIL
    entry = result.by_region["sa-east-1"]
    assert entry["failing"] == [unlogged]
    assert entry["unread"] == [f"elasticloadbalancing:DescribeLoadBalancerAttributes: AccessDenied ({opaque})"]


@mock_aws
def test_web_frontend_unreadable_lb_attributes_alone_is_inc():
    session = _frontend_session()
    opaque = _load_balancer(session, "sa-east-1", "alb-opaque", logged=True)
    rule = _deny_where("LoadBalancerArn", opaque, "AccessDenied", "DescribeLoadBalancerAttributes")
    with failing_calls({"DescribeLoadBalancerAttributes": rule}):
        result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region["sa-east-1"]["verdict"] == "INC"


@mock_aws
def test_web_frontend_lb_list_error_is_region_inc_not_fail():
    session = _frontend_session()
    error = client_error("AccessDenied", "denied", "DescribeLoadBalancers")
    with failing_calls({"DescribeLoadBalancers": error}):
        result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.INCONCLUSIVE
    for region in FRONTEND_REGIONS:
        assert result.by_region[region]["verdict"] == "INC"
        assert "DescribeLoadBalancers: AccessDenied" in result.by_region[region]["unread"][0]


@mock_aws
def test_web_frontend_unreadable_api_stages_are_unread():
    session = _frontend_session()
    rest_api, _ = _rest_stage(session, "sa-east-1", "rest-opaque", logged=True)
    http_api, _ = _http_stage(session, "sa-east-1", "http-opaque", logged=True)
    with failing_calls({"GetStages": lambda params: client_error("AccessDenied", "denied", "GetStages")}):
        result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert sorted(result.by_region["sa-east-1"]["unread"]) == sorted([
        f"apigateway:GET (GetStages): AccessDenied (arn:aws:apigateway:sa-east-1::/restapis/{rest_api})",
        f"apigateway:GET (GetStages): AccessDenied (arn:aws:apigateway:sa-east-1::/apis/{http_api})",
    ])


def test_web_frontend_identity_denied_region_is_inc(aws_session):
    error = client_error("AccessDenied", identity_denied("elasticloadbalancing:DescribeLoadBalancers"))
    session = DenyingSession(aws_session, {"sa-east-1": error})
    start_ledger(session, offered=dict(FRONTEND_REGIONS))
    result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region["sa-east-1"]["verdict"] == "INC"
    assert result.by_region["us-east-1"]["verdict"] == "P"


def test_web_frontend_scp_denied_region_is_skipped(aws_session):
    error = client_error("AccessDenied", scp_denied("elasticloadbalancing:DescribeLoadBalancers"))
    session = DenyingSession(aws_session, {"sa-east-1": error})
    start_ledger(session, offered=dict(FRONTEND_REGIONS))
    result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.PASS
    assert result.by_region["sa-east-1"]["skipped"] == "blocked_by_org_policy"


# --- 3.11.18: a list error in one service leaves the region's other services assessed ---

def _scp_error(action, operation):
    return client_error("AccessDenied", scp_denied(action), operation)


@mock_aws
def test_web_frontend_list_error_beside_unlogged_lb_is_fail():
    session = _frontend_session()
    arn = _load_balancer(session, "sa-east-1", "alb-unlogged")
    denied = client_error("AccessDeniedException", identity_denied("apigateway:GET"), "GetRestApis")
    with failing_calls({"GetRestApis": denied}):
        result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.FAIL
    entry = result.by_region["sa-east-1"]
    assert entry["failing"] == [arn]
    assert entry["unread"] == ["apigateway:GET (GetRestApis): AccessDeniedException"]


@mock_aws
def test_web_frontend_scp_on_lb_list_beside_unlogged_stage_is_fail():
    session = _frontend_session()
    _, stage = _rest_stage(session, "sa-east-1", "rest-unlogged", logged=False)
    error = _scp_error("elasticloadbalancing:DescribeLoadBalancers", "DescribeLoadBalancers")
    with failing_calls({"DescribeLoadBalancers": error}):
        result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.FAIL
    assert result.by_region["sa-east-1"]["failing"] == [stage]
    assert result.by_region["sa-east-1"]["unread"] == ["elasticloadbalancing:DescribeLoadBalancers: AccessDenied"]


@mock_aws
def test_web_frontend_scp_on_one_service_is_inc_not_pass():
    session = _frontend_session()
    error = _scp_error("elasticloadbalancing:DescribeLoadBalancers", "DescribeLoadBalancers")
    with failing_calls({"DescribeLoadBalancers": error}):
        result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.INCONCLUSIVE
    for region in FRONTEND_REGIONS:
        assert result.by_region[region]["verdict"] == "INC"


@mock_aws
def test_web_frontend_scp_on_every_service_list_skips_region():
    session = _frontend_session()
    with failing_calls({
        "DescribeLoadBalancers": _scp_error("elasticloadbalancing:DescribeLoadBalancers",
                                            "DescribeLoadBalancers"),
        "GetRestApis": _scp_error("apigateway:GET", "GetRestApis"),
        "GetApis": _scp_error("apigateway:GET", "GetApis"),
    }):
        result = check_web_frontend_logging(session)
    for region in FRONTEND_REGIONS:
        assert result.by_region[region]["skipped"] == "blocked_by_org_policy"
    assert result.verdict == Verdict.INCONCLUSIVE  # no region could be assessed


@mock_aws
def test_web_frontend_endpoint_error_in_one_service_beside_unlogged_lb_is_fail():
    from botocore.exceptions import EndpointConnectionError

    session = _frontend_session()
    arn = _load_balancer(session, "sa-east-1", "alb-unlogged")
    error = EndpointConnectionError(endpoint_url="https://apigateway.sa-east-1.amazonaws.com/v2/apis")
    with failing_calls({"GetApis": error}):
        result = check_web_frontend_logging(session)
    assert result.verdict == Verdict.FAIL
    assert result.by_region["sa-east-1"]["failing"] == [arn]
    assert result.by_region["sa-east-1"]["unread"][0].startswith("EndpointConnectionError: ")


# --- organization trails seen from a member account (R37) ------------------------------
# An organization trail's CloudWatchLogsLogGroupArn names the management account's log
# group; a member account can't read it, and a same-named local group is not it.

MANAGEMENT_ACCOUNT = "111122223333"


def _org_trail(session, account=MANAGEMENT_ACCOUNT, region=LOG_REGION, group=LOG_GROUP):
    session.client("s3").create_bucket(Bucket="org-trail-bucket")
    ct = session.client("cloudtrail")
    ct.create_trail(
        Name="org-trail", S3BucketName="org-trail-bucket", IsMultiRegionTrail=True,
        CloudWatchLogsLogGroupArn=f"arn:aws:logs:{region}:{account}:log-group:{group}:*",
        CloudWatchLogsRoleArn=f"arn:aws:iam::{account}:role/trail-to-logs",
    )
    ct.start_logging(Name="org-trail")
    ct.put_event_selectors(
        TrailName="org-trail", EventSelectors=[{"ReadWriteType": "All", "IncludeManagementEvents": True}])
    return f"arn:aws:logs:{region}:{account}:log-group:{group}:*"


@pytest.mark.parametrize("check", [check_audit_log_retention, check_console_signin_no_mfa])
@mock_aws
def test_cross_account_log_group_is_inconclusive_naming_it(check):
    session = boto3.Session(region_name="us-east-1")
    arn = _org_trail(session)
    result = check(session)
    assert result.verdict == Verdict.INCONCLUSIVE, result.evidence
    assert arn in result.evidence
    assert any(arn in entry for entry in result.details["unread"])


@pytest.mark.parametrize("check", [check_audit_log_retention, check_console_signin_no_mfa])
@mock_aws
def test_same_named_local_group_does_not_stand_in_for_the_cross_account_one(check):
    session = boto3.Session(region_name="us-east-1")
    arn = _org_trail(session)
    _monitoring(session)  # a local group with the same name, 365-day retention and full monitoring
    result = check(session)
    assert result.verdict == Verdict.INCONCLUSIVE, result.evidence
    assert arn in result.evidence


@pytest.mark.parametrize("check", [check_audit_log_retention, check_console_signin_no_mfa])
@mock_aws
def test_same_account_log_group_is_assessed_as_before(check):
    session = boto3.Session(region_name="us-east-1")
    _org_trail(session, account="123456789012")  # moto's account: the caller's own
    _monitoring(session)
    assert check(session).verdict == Verdict.PASS


@pytest.mark.parametrize("check", [check_audit_log_retention, check_console_signin_no_mfa])
@mock_aws
def test_unknown_caller_account_makes_the_log_group_unread(check):
    session = boto3.Session(region_name="us-east-1")
    _org_trail(session, account="123456789012")
    _monitoring(session)
    with failing_calls({"GetCallerIdentity": client_error("ExpiredToken", "expired", "GetCallerIdentity")}):
        result = check(session)
    assert result.verdict == Verdict.INCONCLUSIVE, result.evidence
    assert "sts:GetCallerIdentity: ExpiredToken" in result.evidence
