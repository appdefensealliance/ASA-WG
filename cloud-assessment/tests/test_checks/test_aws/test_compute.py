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
