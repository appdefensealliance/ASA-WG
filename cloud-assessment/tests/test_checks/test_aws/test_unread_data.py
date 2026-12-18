"""Non-regional AWS checks never pass, and never fail, on data they could not read (REQ-024)."""

import json
from datetime import datetime, timedelta, timezone
from unittest import mock

import boto3
import pytest
from moto import mock_aws

from ada_cloud_audit.checks import base
from ada_cloud_audit.checks.aws.iam import (
    check_access_keys_rotated,
    check_credentials_unused,
    check_no_full_admin_policies,
)
from ada_cloud_audit.checks.aws.logging import check_cloudtrail_s3_access_logging
from ada_cloud_audit.checks.aws.storage import check_s3_block_public_access
from ada_cloud_audit.models import Verdict
from tests.aws_fakes import client_error, failing_calls, identity_denied

NOW = datetime.now(timezone.utc)
OLD = (NOW - timedelta(days=200)).isoformat()
RECENT = (NOW - timedelta(days=5)).isoformat()


# --- helpers in checks/base.py ---

def test_verdict_for():
    assert base.verdict_for(["a"], ["b"]) == Verdict.FAIL
    assert base.verdict_for([], ["b"]) == Verdict.INCONCLUSIVE
    assert base.verdict_for([], []) == Verdict.PASS


def test_unread_label():
    err = client_error("AccessDenied", "no", operation="GetBucketLogging")
    assert base.unread_label(err, "bkt", service="s3") == "s3:GetBucketLogging: AccessDenied (bkt)"
    assert base.unread_label(err) == "GetBucketLogging: AccessDenied"
    assert base.unread_label(ValueError("bad  value"), "x") == "ValueError: bad value (x)"


# --- 2.7.3 ---

def _policy(iam, name, action):
    policy = iam.create_policy(
        PolicyName=name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
        }),
    )
    iam.create_user(UserName=f"user-{name}")
    iam.attach_user_policy(UserName=f"user-{name}", PolicyArn=policy["Policy"]["Arn"])
    return policy["Policy"]["Arn"]


def _deny_policy(arn):
    def rule(params):
        if params.get("PolicyArn") == arn:
            return client_error("AccessDenied", identity_denied("iam:GetPolicyVersion"), "GetPolicyVersion")
    return rule


@mock_aws
def test_2_7_3_unreadable_policy_is_inconclusive():
    session = boto3.Session(region_name="us-east-1")
    iam = session.client("iam")
    arn = _policy(iam, "Opaque", "s3:GetObject")
    _policy(iam, "Fine", "s3:GetObject")
    with failing_calls({"GetPolicyVersion": _deny_policy(arn)}):
        result = check_no_full_admin_policies(session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "GetPolicyVersion: AccessDenied" in result.evidence
    assert "Opaque" in result.evidence


@mock_aws
def test_2_7_3_failure_elsewhere_is_fail_with_unread_named():
    session = boto3.Session(region_name="us-east-1")
    iam = session.client("iam")
    arn = _policy(iam, "Opaque", "s3:GetObject")
    _policy(iam, "Admin", "*")
    with failing_calls({"GetPolicyVersion": _deny_policy(arn)}):
        result = check_no_full_admin_policies(session)
    assert result.verdict == Verdict.FAIL
    assert "Admin" in result.evidence
    assert "Opaque" in result.evidence and "AccessDenied" in result.evidence


# --- 2.8.4 and 2.10.1: credential report values ---

def _row(user="alice", **kw):
    row = {
        "user": user, "password_enabled": "false", "password_last_used": "N/A",
        "password_last_changed": "N/A",
        "access_key_1_active": "false", "access_key_1_last_rotated": "N/A",
        "access_key_1_last_used_date": "N/A",
        "access_key_2_active": "false", "access_key_2_last_rotated": "N/A",
        "access_key_2_last_used_date": "N/A",
    }
    row.update(kw)
    return row


def _run(check, module, rows):
    with mock.patch(f"ada_cloud_audit.checks.aws.{module}.get_credential_report", return_value=rows):
        return check(mock.Mock())


def test_2_8_4_unparsable_rotation_date_is_inconclusive():
    rows = [_row(access_key_1_active="true", access_key_1_last_rotated="garbage")]
    result = _run(check_access_keys_rotated, "iam", rows)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "alice" in result.evidence and "garbage" in result.evidence


def test_2_8_4_failure_elsewhere_is_fail_with_unread_named():
    rows = [
        _row("alice", access_key_1_active="true", access_key_1_last_rotated="garbage"),
        _row("bob", access_key_1_active="true", access_key_1_last_rotated=OLD),
    ]
    result = _run(check_access_keys_rotated, "iam", rows)
    assert result.verdict == Verdict.FAIL
    assert "bob" in result.evidence and "alice" in result.evidence and "garbage" in result.evidence


def test_2_8_4_legitimate_values_still_pass():
    rows = [_row(access_key_1_active="true", access_key_1_last_rotated=RECENT),
            _row("bob", access_key_1_active="false", access_key_1_last_rotated="N/A")]
    assert _run(check_access_keys_rotated, "iam", rows).verdict == Verdict.PASS


UNPARSABLE_ROWS = {
    "password never used, changed": _row(
        password_enabled="true", password_last_used="no_information", password_last_changed="garbage"),
    "password last used": _row(password_enabled="true", password_last_used="garbage"),
    "key never used, rotated": _row(
        access_key_1_active="true", access_key_1_last_used_date="N/A", access_key_1_last_rotated="garbage"),
    "key last used": _row(access_key_1_active="true", access_key_1_last_used_date="garbage"),
}


@pytest.mark.parametrize("name", list(UNPARSABLE_ROWS))
def test_2_10_1_unparsable_timestamp_is_inconclusive(name):
    result = _run(check_credentials_unused, "iam", [UNPARSABLE_ROWS[name]])
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "alice" in result.evidence and "garbage" in result.evidence


def test_2_10_1_failure_elsewhere_is_fail_with_unread_named():
    rows = [UNPARSABLE_ROWS["key last used"],
            _row("bob", access_key_1_active="true", access_key_1_last_used_date=OLD)]
    result = _run(check_credentials_unused, "iam", rows)
    assert result.verdict == Verdict.FAIL
    assert "bob" in result.evidence and "alice" in result.evidence and "garbage" in result.evidence


def test_2_10_1_legitimate_values_still_pass():
    rows = [_row(password_enabled="true", password_last_used="no_information",
                 password_last_changed=RECENT),
            _row("bob", access_key_1_active="true", access_key_1_last_used_date="N/A",
                 access_key_1_last_rotated="not_supported")]
    assert _run(check_credentials_unused, "iam", rows).verdict == Verdict.PASS


# --- 3.4.1 ---

def _trail(session, trail, bucket):
    session.client("s3").create_bucket(Bucket=bucket)
    session.client("cloudtrail").create_trail(Name=trail, S3BucketName=bucket)


def _deny_bucket_logging(bucket):
    def rule(params):
        if params.get("Bucket") == bucket:
            return client_error("AccessDenied", "Access Denied", "GetBucketLogging")
    return rule


@mock_aws
def test_3_4_1_unreadable_bucket_is_inconclusive():
    session = boto3.Session(region_name="us-east-1")
    _trail(session, "trail-1", "bucket-opaque")
    with failing_calls({"GetBucketLogging": _deny_bucket_logging("bucket-opaque")}):
        result = check_cloudtrail_s3_access_logging(session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "bucket-opaque" in result.evidence and "AccessDenied" in result.evidence


@mock_aws
def test_3_4_1_failure_elsewhere_is_fail_with_unread_named():
    session = boto3.Session(region_name="us-east-1")
    _trail(session, "trail-1", "bucket-opaque")
    _trail(session, "trail-2", "bucket-nolog")
    with failing_calls({"GetBucketLogging": _deny_bucket_logging("bucket-opaque")}):
        result = check_cloudtrail_s3_access_logging(session)
    assert result.verdict == Verdict.FAIL
    assert "bucket-nolog" in result.evidence
    assert "bucket-opaque" in result.evidence and "AccessDenied" in result.evidence


# --- 5.5.1 ---

def _deny_pab(bucket):
    def rule(params):
        if params.get("Bucket") == bucket:
            return client_error("AccessDenied", "Access Denied", "GetPublicAccessBlock")
    return rule


@mock_aws
def test_5_5_1_unreadable_bucket_is_inconclusive():
    session = boto3.Session(region_name="us-east-1")
    session.client("s3").create_bucket(Bucket="bucket-opaque")
    with failing_calls({"GetPublicAccessBlock": _deny_pab("bucket-opaque")}):
        result = check_s3_block_public_access(session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "bucket-opaque" in result.evidence and "AccessDenied" in result.evidence


@mock_aws
def test_5_5_1_failure_elsewhere_is_fail_with_unread_named():
    session = boto3.Session(region_name="us-east-1")
    s3 = session.client("s3")
    s3.create_bucket(Bucket="bucket-opaque")
    s3.create_bucket(Bucket="bucket-open")  # no block configured: a real failure
    with failing_calls({"GetPublicAccessBlock": _deny_pab("bucket-opaque")}):
        result = check_s3_block_public_access(session)
    assert result.verdict == Verdict.FAIL
    assert "bucket-open" in result.evidence
    assert "bucket-opaque" in result.evidence and "AccessDenied" in result.evidence


# --- timezone-naive timestamps are unread, not a crash ---

@pytest.mark.parametrize("value", ["2024-01-01", "2024-01-01T00:00:00"])
def test_2_8_4_naive_timestamp_is_unread(value):
    rows = [_row(access_key_1_active="true", access_key_1_last_rotated=value)]
    result = _run(check_access_keys_rotated, "iam", rows)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "alice" in result.evidence and value in result.evidence


@pytest.mark.parametrize("name", list(UNPARSABLE_ROWS))
def test_2_10_1_naive_timestamp_is_unread(name):
    row = {k: ("2024-01-01" if v == "garbage" else v) for k, v in UNPARSABLE_ROWS[name].items()}
    result = _run(check_credentials_unused, "iam", [row])
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "2024-01-01" in result.evidence
