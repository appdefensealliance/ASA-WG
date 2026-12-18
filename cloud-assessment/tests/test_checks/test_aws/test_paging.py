"""AWS checks read every page of a paginated listing (F1).

``paged_calls`` answers the listing page by page with botocore's own paginator
model, and puts the item that decides the verdict on the last page, so a
check that reads only the first page gets the wrong verdict.
"""

from datetime import datetime, timedelta, timezone

import boto3
from moto import mock_aws

from ada_cloud_audit.checks.aws.iam import (
    check_cloudshell_access,
    check_expired_ssl_certs,
    check_support_role,
    check_users_permissions_through_groups,
)
from ada_cloud_audit.checks.aws.logging import check_audit_log_retention, check_console_signin_no_mfa
from ada_cloud_audit.checks.aws.storage import check_s3_block_public_access
from ada_cloud_audit.models import Verdict
from tests.aws_fakes import paged_calls
from tests.test_checks.test_aws.test_logging import (
    LOG_GROUP,
    LOG_REGION,
    _monitoring,
    _multi_region_trail,
    _other_region_account,
)

NOW = datetime.now(timezone.utc)


def _cert(name, expires):
    return {
        "Path": "/", "ServerCertificateName": name, "ServerCertificateId": f"ASCA{name.upper()}",
        "Arn": f"arn:aws:iam::123456789012:server-certificate/{name}",
        "UploadDate": NOW - timedelta(days=400), "Expiration": expires,
    }


@mock_aws
def test_2_8_5_expired_certificate_on_a_later_page_fails():
    session = boto3.Session(region_name="us-east-1")
    pages = [
        {"ServerCertificateMetadataList": [_cert(f"valid{n}", NOW + timedelta(days=90)) for n in range(3)]},
        {"ServerCertificateMetadataList": [_cert("old", NOW - timedelta(days=1))]},
    ]
    with paged_calls({"ListServerCertificates": pages}) as requests:
        result = check_expired_ssl_certs(session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "old" in result.evidence
    assert result.details["total_certs"] == 4
    assert requests == [("ListServerCertificates", 0), ("ListServerCertificates", 1)]


def _entities(users=(), groups=(), roles=()):
    return {
        "PolicyUsers": [{"UserName": u, "UserId": f"AID{u.upper()}"} for u in users],
        "PolicyGroups": [{"GroupName": g, "GroupId": f"AGP{g.upper()}"} for g in groups],
        "PolicyRoles": [{"RoleName": r, "RoleId": f"ARO{r.upper()}"} for r in roles],
    }


@mock_aws
def test_2_2_1_support_role_on_a_later_page_passes():
    session = boto3.Session(region_name="us-east-1")
    pages = [_entities(users=["alice"]), _entities(roles=["support"])]
    with paged_calls({"ListEntitiesForPolicy": pages}):
        result = check_support_role(session)
    assert result.verdict == Verdict.PASS, result.evidence
    assert "support" in result.evidence


@mock_aws
def test_2_7_7_cloudshell_grant_on_a_later_page_is_not_a_pass():
    session = boto3.Session(region_name="us-east-1")
    pages = [_entities(), _entities(roles=["shell-admins"])]
    with paged_calls({"ListEntitiesForPolicy": pages}):
        result = check_cloudshell_access(session)
    assert result.verdict == Verdict.INCONCLUSIVE, result.evidence
    assert "Role: shell-admins" in result.evidence


@mock_aws
def test_2_18_1_attached_policy_on_a_later_page_fails():
    session = boto3.Session(region_name="us-east-1")
    session.client("iam").create_user(UserName="bob")
    pages = [{"AttachedPolicies": []},
             {"AttachedPolicies": [{"PolicyName": "Admin", "PolicyArn": "arn:aws:iam::aws:policy/Admin"}]}]
    with paged_calls({"ListAttachedUserPolicies": pages}):
        result = check_users_permissions_through_groups(session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "bob (has attached policies)" in result.evidence


@mock_aws
def test_2_18_1_inline_policy_on_a_later_page_fails():
    session = boto3.Session(region_name="us-east-1")
    session.client("iam").create_user(UserName="bob")
    with paged_calls({"ListUserPolicies": [{"PolicyNames": []}, {"PolicyNames": ["inline"]}]}):
        result = check_users_permissions_through_groups(session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "bob (has inline policies)" in result.evidence


@mock_aws
def test_3_9_x_confirmed_subscriber_on_a_later_page_passes():
    session = _other_region_account()
    topic = f"arn:aws:sns:{LOG_REGION}:123456789012:alerts"
    pending = [{"SubscriptionArn": "PendingConfirmation", "Owner": "123456789012", "Protocol": "email",
                "Endpoint": f"p{n}@example.com", "TopicArn": topic} for n in range(3)]
    confirmed = [{"SubscriptionArn": f"{topic}:0f1e2d3c", "Owner": "123456789012", "Protocol": "email",
                  "Endpoint": "sec@example.com", "TopicArn": topic}]
    with paged_calls({"ListSubscriptionsByTopic": [{"Subscriptions": pending},
                                                   {"Subscriptions": confirmed}]}):
        result = check_console_signin_no_mfa(session)
    assert result.verdict == Verdict.PASS, result.evidence


def _group(name, retention=None):
    group = {"logGroupName": name, "creationTime": 1700000000000, "metricFilterCount": 0,
             "arn": f"arn:aws:logs:{LOG_REGION}:123456789012:log-group:{name}:*", "storedBytes": 0}
    if retention is not None:
        group["retentionInDays"] = retention
    return group


@mock_aws
def test_3_10_6_trail_log_group_on_a_later_page_is_found():
    session = boto3.Session(region_name="us-east-1")
    _multi_region_trail(session, log_group_region=LOG_REGION)
    _monitoring(session)
    # The prefix also matches other groups; the trail's own group is on page two.
    pages = [{"logGroups": [_group(f"{LOG_GROUP}-{n}", 1) for n in range(3)]},
             {"logGroups": [_group(LOG_GROUP, 365)]}]
    with paged_calls({"DescribeLogGroups": pages}):
        result = check_audit_log_retention(session)
    assert result.verdict == Verdict.PASS, result.evidence
    assert result.details["retentionInDays"] == 365


@mock_aws
def test_5_5_1_bucket_on_a_later_page_is_assessed():
    session = boto3.Session(region_name="us-east-1")
    s3 = session.client("s3")
    s3.create_bucket(Bucket="locked")
    s3.put_public_access_block(Bucket="locked", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.create_bucket(Bucket="open")  # no public access block
    owner = {"DisplayName": "owner", "ID": "abc"}
    pages = [{"Buckets": [{"Name": "locked", "CreationDate": NOW}], "Owner": owner},
             {"Buckets": [{"Name": "open", "CreationDate": NOW}], "Owner": owner}]
    with paged_calls({"ListBuckets": pages}):
        result = check_s3_block_public_access(session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "open (no public access block configured)" in result.evidence
