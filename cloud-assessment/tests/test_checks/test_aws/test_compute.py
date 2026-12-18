"""Tests for AWS Compute checks."""

import json

import boto3
import pytest
from moto import mock_aws

from ada_cloud_audit.checks.aws.compute import (
    check_lambda_runtimes,
    check_ec2_imdsv2,
    check_sg_ipv4_admin_ports,
    check_sg_ipv6_admin_ports,
    check_cifs_restricted,
)
from ada_cloud_audit.models import Verdict


@mock_aws
def test_check_lambda_runtimes_pass_no_functions():
    session = boto3.Session(region_name="us-east-1")
    result = check_lambda_runtimes(session)
    # With no functions, should pass in each region
    assert result.spec_id == "1.2.1"
    assert result.verdict == Verdict.PASS
    entry = result.by_region["us-east-1"]
    assert entry["verdict"] == "P" and entry["resources_checked"] == 0


@mock_aws
def test_check_lambda_runtimes_fail_deprecated():
    session = boto3.Session(region_name="us-east-1")
    lam = session.client("lambda", region_name="us-east-1")
    iam = session.client("iam", region_name="us-east-1")

    # Create IAM role for Lambda
    role = iam.create_role(
        RoleName="lambda-role",
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        }),
    )

    # Create function with deprecated runtime
    lam.create_function(
        FunctionName="deprecated-func",
        Runtime="python3.6",
        Role=role["Role"]["Arn"],
        Handler="handler.handler",
        Code={"ZipFile": b"fake code"},
    )

    result = check_lambda_runtimes(session)
    assert result.spec_id == "1.2.1"
    assert result.verdict == Verdict.FAIL
    entry = result.by_region["us-east-1"]
    assert entry["verdict"] == "F"
    assert len(entry["failing"]) == 1 and "deprecated-func" in entry["failing"][0]
    assert entry["resources_checked"] == 1


# --- 1.2.1 runtime table (R36) --------------------------------------------------------

from datetime import date  # noqa: E402

from ada_cloud_audit.checks.aws import compute as compute_mod  # noqa: E402
from ada_cloud_audit.checks.aws.regions import start_ledger  # noqa: E402

RUN_DATE = date(2026, 12, 18)

# AWS Lambda runtimes page, as of 2026-12-18: the supported runtimes and their deprecation dates.
SUPPORTED_2026_12_18 = {
    "nodejs26.x": "2029-04-30", "nodejs24.x": "2028-04-30", "nodejs22.x": "2027-05-30",
    "python3.15": "2029-06-30", "python3.14": "2029-06-30", "python3.13": "2029-06-30",
    "python3.12": "2028-10-31", "python3.11": "2027-06-30",
    "java25": "2029-06-30", "java21": "2029-06-30", "java17.al2023": "2029-06-30",
    "java11.al2023": "2029-06-30", "java8.al2023": "2029-06-30", "java17": "2027-06-30",
    "java11": "2027-06-30", "java8.al2": "2027-06-30",
    "dotnet10": "2028-11-14",
    "ruby4.0": "2029-03-31", "ruby3.4": "2028-03-31", "ruby3.3": "2027-03-31",
    "provided.al2023": "2029-06-30",
}
# Runtimes AWS offered before that are not on the page: every one is deprecated.
DEPRECATED_BY_2026_12_18 = [
    "nodejs", "nodejs4.3", "nodejs4.3-edge", "nodejs6.10", "nodejs8.10", "nodejs10.x", "nodejs12.x",
    "nodejs14.x", "nodejs16.x", "nodejs18.x", "nodejs20.x",
    "python2.7", "python3.6", "python3.7", "python3.8", "python3.9", "python3.10",
    "java8", "dotnetcore1.0", "dotnetcore2.0", "dotnetcore2.1", "dotnetcore3.1", "dotnet5.0",
    "dotnet6", "dotnet7", "dotnet8", "ruby2.5", "ruby2.7", "ruby3.2", "go1.x", "provided", "provided.al2",
]


def _functions(session, runtimes):
    """One function per (name, runtime) in us-east-1; the run assesses only that region."""
    start_ledger(session, {"us-east-1": True})
    iam = session.client("iam")
    role = iam.create_role(RoleName="lambda-role", AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {
            "Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    lam = session.client("lambda", region_name="us-east-1")
    for name, runtime in runtimes.items():
        if runtime is None:  # a container-image function has no Runtime
            lam.create_function(FunctionName=name, Role=role, PackageType="Image",
                                Code={"ImageUri": "123456789012.dkr.ecr.us-east-1.amazonaws.com/app:1"})
        else:
            lam.create_function(FunctionName=name, Runtime=runtime, Role=role, Handler="h.h",
                                Code={"ZipFile": b"code"})


def test_runtime_table_matches_the_lambda_runtimes_page():
    table = compute_mod.LAMBDA_RUNTIME_DEPRECATION
    assert {rt: table[rt].isoformat() for rt in SUPPORTED_2026_12_18 if rt in table} == SUPPORTED_2026_12_18


@pytest.mark.parametrize("runtime", DEPRECATED_BY_2026_12_18)
def test_every_runtime_missing_from_the_page_is_deprecated_by_2026_12_18(runtime):
    assert compute_mod.LAMBDA_RUNTIME_DEPRECATION[runtime] <= RUN_DATE


@mock_aws
def test_lambda_runtime_deprecated_before_today_fails():
    session = boto3.Session(region_name="us-east-1")
    _functions(session, {"old": "python3.9", "fine": "python3.13"})
    result = check_lambda_runtimes(session)  # real clock: python3.9 was deprecated in 2025
    assert result.verdict == Verdict.FAIL, result.evidence
    entry = result.by_region["us-east-1"]
    assert len(entry["failing"]) == 1 and ":function:old" in entry["failing"][0]


@mock_aws
def test_lambda_deprecated_runtime_fails_naming_the_date():
    session = boto3.Session(region_name="us-east-1")
    _functions(session, {"old": "nodejs18.x"})
    result = check_lambda_runtimes(session, run_date=RUN_DATE)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "nodejs18.x, deprecated 2025-09-01" in result.evidence


@mock_aws
def test_lambda_supported_runtime_passes():
    session = boto3.Session(region_name="us-east-1")
    _functions(session, {"a": "python3.13", "b": "java21", "c": "provided.al2023"})
    result = check_lambda_runtimes(session, run_date=RUN_DATE)
    assert result.verdict == Verdict.PASS, result.evidence
    assert result.by_region["us-east-1"]["resources_checked"] == 3


@mock_aws
def test_lambda_unknown_runtime_is_inconclusive_naming_it():
    session = boto3.Session(region_name="us-east-1")
    _functions(session, {"new": "python9.9", "fine": "python3.13"})
    result = check_lambda_runtimes(session, run_date=RUN_DATE)
    assert result.verdict == Verdict.INCONCLUSIVE, result.evidence
    entry = result.by_region["us-east-1"]
    assert entry["verdict"] == "INC"
    assert any("python9.9" in item and ":new" in item for item in entry["unread"])


@mock_aws
def test_lambda_runtime_deprecated_after_the_run_date_passes_until_that_date():
    session = boto3.Session(region_name="us-east-1")
    _functions(session, {"fn": "nodejs22.x"})  # deprecated 2027-05-30
    assert check_lambda_runtimes(session, run_date=date(2027, 5, 29)).verdict == Verdict.PASS
    assert check_lambda_runtimes(session, run_date=date(2027, 5, 30)).verdict == Verdict.FAIL


@mock_aws
def test_lambda_container_image_function_is_counted_but_not_judged():
    """Container images have no Runtime; 1.2.1 doesn't judge them (unchanged behaviour)."""
    session = boto3.Session(region_name="us-east-1")
    _functions(session, {"image": None})
    result = check_lambda_runtimes(session, run_date=RUN_DATE)
    assert result.verdict == Verdict.PASS, result.evidence
    assert result.by_region["us-east-1"]["resources_checked"] == 1


@mock_aws
def test_check_sg_ipv4_admin_ports_pass():
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2", region_name="us-east-1")

    # Default VPC security group doesn't allow admin ports from 0.0.0.0/0
    result = check_sg_ipv4_admin_ports(session)
    assert result.spec_id == "4.3.6"
    assert result.verdict == Verdict.PASS
    entry = result.by_region["us-east-1"]
    assert entry["verdict"] == "P" and entry["resources_checked"] >= 1 and "failing" not in entry


@mock_aws
def test_check_sg_ipv4_admin_ports_fail():
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2", region_name="us-east-1")

    # Create a security group with SSH open to the world
    vpc = ec2.describe_vpcs()["Vpcs"][0]
    sg = ec2.create_security_group(
        GroupName="insecure-sg",
        Description="Test SG with open SSH",
        VpcId=vpc["VpcId"],
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }],
    )

    result = check_sg_ipv4_admin_ports(session)
    assert result.spec_id == "4.3.6"
    assert result.verdict == Verdict.FAIL
    assert result.by_region["us-east-1"]["failing"] == [sg["GroupId"]]
    assert result.by_region["us-east-1"]["verdict"] == "F"


@mock_aws
def test_check_sg_ipv6_admin_ports_pass():
    session = boto3.Session(region_name="us-east-1")
    result = check_sg_ipv6_admin_ports(session)
    assert result.spec_id == "4.3.7"
    assert result.verdict == Verdict.PASS


@mock_aws
def test_check_ec2_imdsv2_pass_no_instances():
    session = boto3.Session(region_name="us-east-1")
    result = check_ec2_imdsv2(session)
    assert result.spec_id == "4.2.5"
    assert result.verdict == Verdict.PASS
    assert result.by_region["us-east-1"]["verdict"] == "P"


@mock_aws
def test_check_sg_ipv6_admin_ports_fail():
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2", region_name="us-east-1")
    vpc = ec2.describe_vpcs()["Vpcs"][0]
    sg = ec2.create_security_group(GroupName="v6-open", Description="open", VpcId=vpc["VpcId"])
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389,
            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
        }],
    )
    result = check_sg_ipv6_admin_ports(session)
    assert result.verdict == Verdict.FAIL
    assert result.by_region["us-east-1"]["failing"] == [sg["GroupId"]]


@pytest.mark.parametrize("cidr_key,cidr", [("CidrIp", "0.0.0.0/0"), ("CidrIpv6", "::/0")])
@mock_aws
def test_check_cifs_restricted_fail_for_either_family(cidr_key, cidr):
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2", region_name="us-east-1")
    vpc = ec2.describe_vpcs()["Vpcs"][0]
    sg = ec2.create_security_group(GroupName="cifs-open", Description="open", VpcId=vpc["VpcId"])
    ranges = "IpRanges" if cidr_key == "CidrIp" else "Ipv6Ranges"
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 445, "ToPort": 445, ranges: [{cidr_key: cidr}],
        }],
    )
    result = check_cifs_restricted(session)
    assert result.spec_id == "4.3.8"
    assert result.verdict == Verdict.FAIL
    assert result.by_region["us-east-1"]["failing"] == [sg["GroupId"]]


@mock_aws
def test_check_cifs_restricted_pass():
    session = boto3.Session(region_name="us-east-1")
    result = check_cifs_restricted(session)
    assert result.spec_id == "4.3.8"
    assert result.verdict == Verdict.PASS
    assert result.by_region["us-east-1"]["verdict"] == "P"


def _run_instance(ec2, **kwargs):
    ami = ec2.describe_images()["Images"][0]["ImageId"]
    return ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, **kwargs)["Instances"][0]["InstanceId"]


@mock_aws
def test_check_ec2_imdsv2_pass_counts_compliant_instances():
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2", region_name="us-east-1")
    for _ in range(2):
        _run_instance(ec2, MetadataOptions={"HttpTokens": "required"})
    result = check_ec2_imdsv2(session)
    assert result.verdict == Verdict.PASS
    entry = result.by_region["us-east-1"]
    assert entry["verdict"] == "P" and entry["resources_checked"] == 2


@mock_aws
def test_check_ec2_imdsv2_fail_names_instance():
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2", region_name="us-east-1")
    good = _run_instance(ec2, MetadataOptions={"HttpTokens": "required"})
    bad = _run_instance(ec2, MetadataOptions={"HttpTokens": "optional"})
    result = check_ec2_imdsv2(session)
    assert result.verdict == Verdict.FAIL
    entry = result.by_region["us-east-1"]
    assert entry["failing"] == [bad] and good not in entry["failing"]
    assert entry["resources_checked"] == 2
