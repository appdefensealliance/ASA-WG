"""INC labels name the IAM action a developer would grant, not botocore's service name (F11).

botocore calls Elastic Load Balancing ``elbv2`` and EFS ``efs``, but IAM
actions are ``elasticloadbalancing:...`` and ``elasticfilesystem:...``; API
Gateway authorizes by HTTP verb (``apigateway:GET``). A lab forwards these
labels to the developer, so each must be a real IAM action.
"""

import boto3
import pytest
from moto import mock_aws

from ada_cloud_audit.checks.aws.regions import FailedCalls, iam_action, start_ledger
from ada_cloud_audit.checks.base import unread_label
from tests.aws_fakes import DenyingSession, client_error, identity_denied
from tests.paging_scanner import scan_aws_checks

# The IAM service prefix of every service the AWS checks call.
IAM_PREFIX = {
    "account": "account",
    "accessanalyzer": "access-analyzer",
    "apigateway": "apigateway",
    "apigatewayv2": "apigateway",
    "cloudfront": "cloudfront",
    "cloudtrail": "cloudtrail",
    "cloudwatch": "cloudwatch",
    "ec2": "ec2",
    "efs": "elasticfilesystem",
    "elbv2": "elasticloadbalancing",
    "iam": "iam",
    "lambda": "lambda",
    "logs": "logs",
    "rds": "rds",
    "s3": "s3",
    "sns": "sns",
    "sqs": "sqs",
    "sts": "sts",
}
# Operations whose IAM action has a different name.
RENAMED = {
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets (ListBuckets)",
    ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock (GetPublicAccessBlock)",
}


def _checks_calls():
    """(botocore service, operation name) for every call the AWS checks make."""
    session = boto3.session.Session(region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")
    found = set()
    for call in scan_aws_checks().calls:
        client = session.client(call.service)
        found.add((call.service, client.meta.method_to_api_mapping[call.operation]))
    return sorted(found)


CALLS = _checks_calls()


def test_every_service_the_checks_call_has_an_expected_prefix():
    assert {service for service, _ in CALLS} == set(IAM_PREFIX)


@pytest.mark.parametrize("service, operation", CALLS, ids=[f"{s}.{o}" for s, o in CALLS])
def test_label_names_the_iam_action(service, operation):
    label = iam_action(service, operation)
    if service in ("apigateway", "apigatewayv2"):
        assert label == f"apigateway:GET ({operation})"
    elif (service, operation) in RENAMED:
        assert label == RENAMED[service, operation]
    else:
        assert label == f"{IAM_PREFIX[service]}:{operation}"


def test_unread_label_uses_the_iam_action():
    err = client_error("AccessDenied", "denied", "DescribeLoadBalancerAttributes")
    assert unread_label(err, "arn:lb", "elbv2") == (
        "elasticloadbalancing:DescribeLoadBalancerAttributes: AccessDenied (arn:lb)")
    err = client_error("AccessDeniedException", "denied", "GetStages")
    assert unread_label(err, "api", "apigatewayv2") == "apigateway:GET (GetStages): AccessDeniedException (api)"


@mock_aws
def test_failed_calls_label_uses_the_iam_action():
    real = boto3.Session(region_name="us-east-1")
    session = DenyingSession(real, {"us-east-1": client_error(
        "AccessDeniedException", identity_denied("elasticfilesystem:DescribeFileSystems"))})
    with FailedCalls(session) as calls:
        try:
            session.client("efs", region_name="us-east-1").describe_file_systems()
        except Exception as err:  # noqa: BLE001 - the denial is the point
            label = calls.label(err)
    assert label == "elasticfilesystem:DescribeFileSystems: AccessDeniedException"


@mock_aws
def test_denied_describe_alarms_is_labelled_cloudwatch():
    from ada_cloud_audit.checks.aws.logging import check_console_signin_no_mfa
    from tests.aws_fakes import failing_calls
    from tests.test_checks.test_aws.test_logging import _other_region_account

    session = _other_region_account()
    with failing_calls({"DescribeAlarms": client_error("AccessDenied", "denied", "DescribeAlarms")}):
        result = check_console_signin_no_mfa(session)
    assert any(entry.startswith("cloudwatch:DescribeAlarms: AccessDenied") for entry in result.details["unread"])
    assert "logs:DescribeAlarms" not in result.evidence
