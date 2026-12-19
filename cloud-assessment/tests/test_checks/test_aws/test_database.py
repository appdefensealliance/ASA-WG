"""Tests for AWS Database checks."""

import boto3
import pytest
from moto import mock_aws

from ada_cloud_audit.checks.aws.database import (
    check_rds_encryption,
    check_rds_public_access,
    check_rds_auto_minor_upgrade,
    check_rds_logging_enabled,
    check_rds_multi_az,
)
from ada_cloud_audit.models import Verdict


@mock_aws
def test_check_rds_encryption_pass_no_instances():
    session = boto3.Session(region_name="us-east-1")
    result = check_rds_encryption(session)
    assert result.spec_id == "6.4.1"
    assert result.verdict == Verdict.PASS
    assert result.by_region["us-east-1"]["verdict"] == "P"
    assert result.by_region["us-east-1"]["resources_checked"] == 0


@mock_aws
def test_check_rds_public_access_pass_no_instances():
    session = boto3.Session(region_name="us-east-1")
    result = check_rds_public_access(session)
    assert result.spec_id == "6.5.1"
    assert result.verdict == Verdict.PASS
    assert result.by_region["us-east-1"]["verdict"] == "P"
    assert result.by_region["us-east-1"]["resources_checked"] == 0


@mock_aws
def test_check_rds_auto_minor_upgrade_pass_no_instances():
    session = boto3.Session(region_name="us-east-1")
    result = check_rds_auto_minor_upgrade(session)
    assert result.spec_id == "6.12.1"
    assert result.verdict == Verdict.PASS
    assert result.by_region["us-east-1"]["verdict"] == "P"
    assert result.by_region["us-east-1"]["resources_checked"] == 0


@mock_aws
def test_check_rds_logging_pass_no_instances():
    session = boto3.Session(region_name="us-east-1")
    result = check_rds_logging_enabled(session)
    assert result.spec_id == "6.15.8"
    assert result.verdict == Verdict.PASS
    assert result.by_region["us-east-1"]["verdict"] == "P"
    assert result.by_region["us-east-1"]["resources_checked"] == 0


def _create_db(rds, name, **kwargs):
    params = dict(
        DBInstanceIdentifier=name, DBInstanceClass="db.t3.micro", Engine="postgres",
        MasterUsername="admin1", MasterUserPassword="password123", AllocatedStorage=20,
    )
    params.update(kwargs)
    return rds.create_db_instance(**params)["DBInstance"]["DBInstanceArn"]


@mock_aws
def test_check_rds_multi_az_pass_no_instances():
    session = boto3.Session(region_name="us-east-1")
    result = check_rds_multi_az(session)
    assert result.spec_id == "6.1.2"
    assert result.verdict == Verdict.PASS
    assert result.by_region["us-east-1"]["resources_checked"] == 0


@mock_aws
def test_check_rds_multi_az_pass():
    session = boto3.Session(region_name="us-east-1")
    rds = session.client("rds", region_name="us-east-1")
    _create_db(rds, "ha-db", MultiAZ=True)
    result = check_rds_multi_az(session)
    assert result.verdict == Verdict.PASS
    assert result.by_region["us-east-1"]["resources_checked"] == 1


@mock_aws
def test_check_rds_multi_az_fail():
    session = boto3.Session(region_name="us-east-1")
    rds = session.client("rds", region_name="us-east-1")
    arn = _create_db(rds, "single-az-db", MultiAZ=False)
    result = check_rds_multi_az(session)
    assert result.spec_id == "6.1.2"
    assert result.verdict == Verdict.FAIL
    assert result.by_region["us-east-1"]["failing"] == [arn]


@mock_aws
def test_check_rds_encryption_fail_names_instance():
    session = boto3.Session(region_name="us-east-1")
    rds = session.client("rds", region_name="us-east-1")
    arn = _create_db(rds, "plain-db", StorageEncrypted=False)
    result = check_rds_encryption(session)
    assert result.verdict == Verdict.FAIL
    assert result.by_region["us-east-1"]["failing"] == [arn]
