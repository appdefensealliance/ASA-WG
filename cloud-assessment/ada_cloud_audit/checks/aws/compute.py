"""AWS Compute and Networking checks for ADA Cloud assessment.

Covers 5 requirements:
- 1.2.1: Lambda functions use current runtimes
- 4.2.5: EC2 Metadata Service only allows IMDSv2
- 4.3.6: No security groups allow 0.0.0.0/0 ingress to admin ports
- 4.3.7: No security groups allow ::/0 ingress to admin ports
- 4.3.8: CIFS access restricted to trusted networks
"""

from __future__ import annotations

import boto3

from ada_cloud_audit.checks.base import RegionResult, region_result, run_multi_region

# Deprecated Lambda runtimes as of late 2024
# See: https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
DEPRECATED_RUNTIMES = {
    "dotnetcore1.0", "dotnetcore2.0", "dotnetcore2.1", "dotnetcore3.1",
    "dotnet5.0", "dotnet6",
    "go1.x",
    "java8", "java8.al2",
    "nodejs", "nodejs4.3", "nodejs4.3-edge", "nodejs6.10", "nodejs8.10",
    "nodejs10.x", "nodejs12.x", "nodejs14.x", "nodejs16.x",
    "python2.7", "python3.6", "python3.7", "python3.8",
    "ruby2.5", "ruby2.7",
    "provided",
}

# Admin ports to check for unrestricted access
ADMIN_PORTS = {22, 3389}


def check_lambda_runtimes(session: boto3.Session) -> "RequirementResult":
    """ADA 1.2.1: Ensure that all AWS Lambda functions are configured to use a current runtime."""

    def _check_region(session: boto3.Session, region: str) -> RegionResult:
        lam = session.client("lambda", region_name=region)
        failing = []
        deprecated: dict[str, str] = {}
        total = 0
        for page in lam.get_paginator("list_functions").paginate(FunctionVersion="ALL"):
            for fn in page["Functions"]:
                total += 1
                runtime = fn.get("Runtime", "")
                if runtime in DEPRECATED_RUNTIMES:
                    arn = fn.get("FunctionArn") or fn["FunctionName"]
                    failing.append(arn)
                    deprecated[arn] = runtime

        if failing:
            evidence = "Functions with deprecated runtimes: " + ", ".join(
                f"{arn} (runtime: {deprecated[arn]})" for arn in failing
            )
        else:
            evidence = "No functions with deprecated runtimes"
        return region_result(evidence, total, failing, [])

    return run_multi_region(
        session,
        "1.2.1",
        "Ensure that all AWS Lambda functions are configured to use a current (not deprecated) runtime",
        "AWS",
        _check_region,
    )


def check_ec2_imdsv2(session: boto3.Session) -> "RequirementResult":
    """ADA 4.2.5: Ensure that EC2 Metadata Service only allows IMDSv2."""

    def _check_region(session: boto3.Session, region: str) -> RegionResult:
        ec2 = session.client("ec2", region_name=region)
        failing = []
        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate(
            Filters=[
                {"Name": "metadata-options.http-tokens", "Values": ["optional"]},
                {"Name": "metadata-options.state", "Values": ["applied"]},
            ]
        ):
            for reservation in page["Reservations"]:
                for instance in reservation["Instances"]:
                    if instance.get("State", {}).get("Name", "") == "terminated":
                        continue
                    failing.append(instance["InstanceId"])

        # The filter returns only instances that do not require IMDSv2, so the
        # number of instances examined is the number that failed.
        if failing:
            evidence = f"Instances not requiring IMDSv2: {', '.join(failing)}"
        else:
            evidence = "All instances require IMDSv2 (or no instances found)"
        return region_result(evidence, len(failing), failing, [])

    return run_multi_region(
        session,
        "4.2.5",
        "Ensure that EC2 Metadata Service only allows IMDSv2",
        "AWS",
        _check_region,
    )


def _port_in_range(port_range_from: int, port_range_to: int, target_port: int) -> bool:
    """Check if a target port falls within a port range."""
    return port_range_from <= target_port <= port_range_to


def _exposed_security_groups(
    ec2, ports: set[int], cidrs: list[tuple[str, str]]
) -> tuple[int, dict[str, list[str]]]:
    """(security groups examined, {group id: exposures}) for ports open to any of the CIDRs.

    cidrs holds (key, value) pairs, for example ("CidrIp", "0.0.0.0/0").
    """
    total = 0
    exposed: dict[str, list[str]] = {}
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            total += 1
            sg_id = sg["GroupId"]
            sg_name = sg.get("GroupName", "")
            for rule in sg.get("IpPermissions", []):
                ip_protocol = rule.get("IpProtocol", "")
                from_port = rule.get("FromPort", 0)
                to_port = rule.get("ToPort", 65535)

                # -1 means all traffic
                if ip_protocol == "-1":
                    from_port = 0
                    to_port = 65535

                # Only check TCP/UDP/all protocols
                if ip_protocol not in ("-1", "tcp", "udp", "6", "17"):
                    continue

                open_ports = sorted(p for p in ports if _port_in_range(from_port, to_port, p))
                if not open_ports:
                    continue

                for cidr_key, cidr_value in cidrs:
                    ranges = rule.get("IpRanges", []) if cidr_key == "CidrIp" else rule.get("Ipv6Ranges", [])
                    if any(r.get(cidr_key) == cidr_value for r in ranges):
                        exposed.setdefault(sg_id, []).append(
                            f"{sg_id} ({sg_name}): ports {open_ports} open to {cidr_value}"
                        )
    return total, exposed


def _security_group_check(
    session: boto3.Session,
    spec_id: str,
    title: str,
    ports: set[int],
    cidrs: list[tuple[str, str]],
    what: str,
) -> "RequirementResult":
    """Run the security group exposure check in every enabled region."""
    cidr_text = " or ".join(value for _, value in cidrs)

    def _check_region(session: boto3.Session, region: str) -> RegionResult:
        ec2 = session.client("ec2", region_name=region)
        total, exposed = _exposed_security_groups(ec2, ports, cidrs)
        lines = [line for group in exposed.values() for line in group]
        if exposed:
            evidence = f"Security groups with unrestricted {what}: {'; '.join(lines)}"
        else:
            evidence = f"No security groups allow {cidr_text} ingress to {what}"
        return region_result(
            evidence, total, list(exposed), [], {"non_compliant": lines} if lines else None
        )

    return run_multi_region(session, spec_id, title, "AWS", _check_region)


def check_sg_ipv4_admin_ports(session: boto3.Session) -> "RequirementResult":
    """ADA 4.3.6: Ensure no security groups allow ingress from 0.0.0.0/0 to admin ports."""
    return _security_group_check(
        session,
        "4.3.6",
        "Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports",
        ADMIN_PORTS,
        [("CidrIp", "0.0.0.0/0")],
        "admin ports",
    )


def check_sg_ipv6_admin_ports(session: boto3.Session) -> "RequirementResult":
    """ADA 4.3.7: Ensure no security groups allow ingress from ::/0 to admin ports."""
    return _security_group_check(
        session,
        "4.3.7",
        "Ensure no security groups allow ingress from ::/0 to remote server administration ports",
        ADMIN_PORTS,
        [("CidrIpv6", "::/0")],
        "admin ports",
    )


# Port 445 (CIFS) restriction
CIFS_PORTS = {445}


def check_cifs_restricted(session: boto3.Session) -> "RequirementResult":
    """ADA 4.3.8: Ensure CIFS access is restricted to trusted networks (IPv4 and IPv6)."""
    return _security_group_check(
        session,
        "4.3.8",
        "Ensure CIFS access is restricted to trusted networks to prevent unauthorized access",
        CIFS_PORTS,
        [("CidrIp", "0.0.0.0/0"), ("CidrIpv6", "::/0")],
        "CIFS (port 445)",
    )
