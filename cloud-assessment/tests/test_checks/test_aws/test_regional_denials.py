"""Regional AWS checks: denials in one region, and per-region account settings (REQ-024, REQ-032)."""

import boto3
import pytest
from moto import mock_aws

from ada_cloud_audit.checks.aws.compute import (
    check_cifs_restricted,
    check_ec2_imdsv2,
    check_lambda_runtimes,
    check_sg_ipv4_admin_ports,
    check_sg_ipv6_admin_ports,
)
from ada_cloud_audit.checks.aws.database import (
    check_rds_auto_minor_upgrade,
    check_rds_encryption,
    check_rds_logging_enabled,
    check_rds_multi_az,
    check_rds_public_access,
)
from ada_cloud_audit.checks.aws.iam import check_access_analyzer
from ada_cloud_audit.checks.aws.regions import start_ledger
from ada_cloud_audit.checks.aws.storage import check_ebs_encryption, check_efs_encryption
from ada_cloud_audit.models import Verdict
from tests.aws_fakes import (
    AnalyzerSession,
    DenyingSession,
    active_analyzer,
    client_error,
    identity_denied,
    scp_denied,
)

# The 13 IDs, served by 12 functions (4.3.6 and 4.3.7 share one helper).
# Account-level settings are off in an empty moto account, so for 5.4.1 and
# 3.8.2 the "other region" is the only one the test relies on.
CHECKS = [
    ("1.2.1", check_lambda_runtimes, "lambda:ListFunctions"),
    ("4.2.5", check_ec2_imdsv2, "ec2:DescribeInstances"),
    ("4.3.6", check_sg_ipv4_admin_ports, "ec2:DescribeSecurityGroups"),
    ("4.3.7", check_sg_ipv6_admin_ports, "ec2:DescribeSecurityGroups"),
    ("4.3.8", check_cifs_restricted, "ec2:DescribeSecurityGroups"),
    ("6.1.2", check_rds_multi_az, "rds:DescribeDBInstances"),
    ("6.4.1", check_rds_encryption, "rds:DescribeDBInstances"),
    ("6.5.1", check_rds_public_access, "rds:DescribeDBInstances"),
    ("6.12.1", check_rds_auto_minor_upgrade, "rds:DescribeDBInstances"),
    ("6.15.8", check_rds_logging_enabled, "rds:DescribeDBInstances"),
    ("5.4.1", check_ebs_encryption, "ec2:GetEbsEncryptionByDefault"),
    ("5.4.2", check_efs_encryption, "elasticfilesystem:DescribeFileSystems"),
    ("3.8.2", check_access_analyzer, "access-analyzer:ListAnalyzers"),
]
IDS = [c[0] for c in CHECKS]
OFFERED = {"us-east-1": True, "sa-east-1": True}


ANALYZERS = {"us-east-1": [active_analyzer()]}


def _prepare(aws_session):
    """Make the regional account settings pass in us-east-1 so denials decide the verdict."""
    aws_session.client("ec2", region_name="us-east-1").enable_ebs_encryption_by_default()


def _denied_session(aws_session, error):
    session = AnalyzerSession(DenyingSession(aws_session, {"sa-east-1": error}), ANALYZERS)
    start_ledger(session, offered=dict(OFFERED))
    return session


@pytest.mark.parametrize("spec_id,check,action", CHECKS, ids=IDS)
def test_identity_denial_in_one_region_gives_inc(aws_session, spec_id, check, action):
    _prepare(aws_session)
    session = _denied_session(
        aws_session, client_error("AccessDenied", identity_denied(action))
    )
    result = check(session)
    assert result.spec_id == spec_id
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region["sa-east-1"]["verdict"] == "INC"
    assert result.by_region["sa-east-1"]["unread"]
    assert result.by_region["us-east-1"]["verdict"] == "P"


@pytest.mark.parametrize("spec_id,check,action", CHECKS, ids=IDS)
def test_scp_denial_in_one_region_is_skipped(aws_session, spec_id, check, action):
    _prepare(aws_session)
    session = _denied_session(
        aws_session, client_error("AccessDenied", scp_denied(action))
    )
    result = check(session)
    assert result.spec_id == spec_id
    assert result.verdict == Verdict.PASS
    assert result.by_region["sa-east-1"] == {"skipped": "blocked_by_org_policy"}
    assert result.by_region["us-east-1"]["verdict"] == "P"


# --- per-region account settings (REQ-032) ----------------------------------


@mock_aws
def test_per_region_setting_ebs_off_in_empty_region_fails():
    session = boto3.Session(region_name="us-east-1")
    session.client("ec2", region_name="us-east-1").enable_ebs_encryption_by_default()
    start_ledger(session, offered=dict(OFFERED))
    result = check_ebs_encryption(session)  # sa-east-1 has no volumes at all
    assert result.verdict == Verdict.FAIL
    assert result.by_region["us-east-1"]["verdict"] == "P"
    assert result.by_region["sa-east-1"]["verdict"] == "F"
    assert result.by_region["sa-east-1"]["failing"] == ["ebs-encryption-by-default"]
    assert "sa-east-1" in result.evidence


@mock_aws
def test_per_region_setting_ebs_region_blocked_passes():
    session = boto3.Session(region_name="us-east-1")
    session.client("ec2", region_name="us-east-1").enable_ebs_encryption_by_default()
    denying = DenyingSession(
        session,
        {"sa-east-1": client_error("UnauthorizedOperation", scp_denied("ec2:GetEbsEncryptionByDefault"))},
    )
    start_ledger(denying, offered=dict(OFFERED))
    result = check_ebs_encryption(denying)
    assert result.verdict == Verdict.PASS
    assert result.by_region["sa-east-1"] == {"skipped": "blocked_by_org_policy"}


def test_per_region_setting_access_analyzer_off_in_empty_region_fails(aws_session):
    session = AnalyzerSession(aws_session, ANALYZERS)  # none in sa-east-1
    start_ledger(session, offered=dict(OFFERED))
    result = check_access_analyzer(session)
    assert result.verdict == Verdict.FAIL
    assert result.by_region["us-east-1"]["verdict"] == "P"
    assert result.by_region["sa-east-1"]["failing"] == ["iam-access-analyzer"]
    assert "sa-east-1" in result.evidence


def test_per_region_setting_access_analyzer_region_blocked_passes(aws_session):
    error = client_error("AccessDeniedException", scp_denied("access-analyzer:ListAnalyzers"))
    session = AnalyzerSession(DenyingSession(aws_session, {"sa-east-1": error}), ANALYZERS)
    start_ledger(session, offered=dict(OFFERED))
    result = check_access_analyzer(session)
    assert result.verdict == Verdict.PASS
    assert result.by_region["sa-east-1"] == {"skipped": "blocked_by_org_policy"}
