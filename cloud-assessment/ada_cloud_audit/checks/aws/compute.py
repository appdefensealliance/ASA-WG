"""AWS Compute and Networking checks for ADA Cloud assessment.

Covers 5 requirements:
- 1.2.1: Lambda functions use current runtimes
- 4.2.5: EC2 Metadata Service only allows IMDSv2
- 4.3.6: No security groups allow 0.0.0.0/0 ingress to admin ports
- 4.3.7: No security groups allow ::/0 ingress to admin ports
- 4.3.8: CIFS access restricted to trusted networks
"""

from __future__ import annotations

from datetime import date, datetime, timezone

import boto3

from ada_cloud_audit.checks.base import RegionResult, region_result, run_multi_region

# Every Lambda runtime identifier, with the date AWS deprecates (or deprecated) it.
# Source: the AWS Lambda runtimes and Runtime deprecation pages, as of 2026-12-18.
# The first group are the runtimes supported on that date; every other runtime
# is deprecated (dotnet9, dotnet7 and dotnet5.0 were offered for container
# images only). A runtime not in this table is not judged: the function is
# unread (INC), so an unknown runtime never passes.
LAMBDA_RUNTIME_DEPRECATION: dict[str, date] = {
    # Supported on 2026-12-18
    "nodejs26.x": date(2029, 4, 30),
    "nodejs24.x": date(2028, 4, 30),
    "nodejs22.x": date(2027, 5, 30),
    "python3.15": date(2029, 6, 30),
    "python3.14": date(2029, 6, 30),
    "python3.13": date(2029, 6, 30),
    "python3.12": date(2028, 10, 31),
    "python3.11": date(2027, 6, 30),
    "java25": date(2029, 6, 30),
    "java21": date(2029, 6, 30),
    "java17.al2023": date(2029, 6, 30),
    "java11.al2023": date(2029, 6, 30),
    "java8.al2023": date(2029, 6, 30),
    "java17": date(2027, 6, 30),
    "java11": date(2027, 6, 30),
    "java8.al2": date(2027, 6, 30),
    "dotnet10": date(2028, 11, 14),
    "ruby4.0": date(2029, 3, 31),
    "ruby3.4": date(2028, 3, 31),
    "ruby3.3": date(2027, 3, 31),
    "provided.al2023": date(2029, 6, 30),
    # Deprecated
    "dotnet8": date(2026, 11, 10),
    "dotnet9": date(2026, 11, 10),
    "python3.10": date(2026, 10, 31),
    "provided.al2": date(2026, 7, 31),
    "nodejs20.x": date(2026, 4, 30),
    "ruby3.2": date(2026, 3, 31),
    "python3.9": date(2025, 12, 15),
    "nodejs18.x": date(2025, 9, 1),
    "dotnet6": date(2024, 12, 20),
    "python3.8": date(2024, 10, 14),
    "nodejs16.x": date(2024, 6, 12),
    "dotnet7": date(2024, 5, 14),
    "java8": date(2024, 1, 8),
    "go1.x": date(2024, 1, 8),
    "provided": date(2024, 1, 8),
    "ruby2.7": date(2023, 12, 7),
    "nodejs14.x": date(2023, 12, 4),
    "python3.7": date(2023, 12, 4),
    "dotnetcore3.1": date(2023, 4, 3),
    "nodejs12.x": date(2023, 3, 31),
    "python3.6": date(2022, 7, 18),
    "dotnet5.0": date(2022, 5, 10),
    "dotnetcore2.1": date(2022, 1, 5),
    "nodejs10.x": date(2021, 7, 30),
    "ruby2.5": date(2021, 7, 30),
    "python2.7": date(2021, 7, 15),
    "nodejs8.10": date(2020, 3, 6),
    "nodejs4.3": date(2020, 3, 5),
    "nodejs4.3-edge": date(2020, 3, 5),
    "nodejs6.10": date(2019, 8, 12),
    "dotnetcore1.0": date(2019, 6, 27),
    "dotnetcore2.0": date(2019, 5, 30),
    "nodejs": date(2016, 8, 30),
}

# A customer-managed runtime: its deprecation schedule is its publisher's, not Lambda's.
CUSTOM_RUNTIME = "custom"
_NOT_MANAGED = "not a Lambda-managed runtime; not assessed by this check"

# Admin ports to check for unrestricted access
ADMIN_PORTS = {22, 3389}


def check_lambda_runtimes(session: boto3.Session, run_date: date | None = None) -> "RequirementResult":
    """ADA 1.2.1: Ensure that all AWS Lambda functions are configured to use a current runtime.

    A function fails if its runtime's deprecation date (``LAMBDA_RUNTIME_DEPRECATION``)
    is on or before the run date (UTC today unless ``run_date`` is given). A
    runtime not in the table is unread, so the region is INC naming it.
    Container-image functions (no ``Runtime``) and customer-managed runtimes
    (``Runtime`` "custom") have no Lambda-managed runtime: they are counted
    and listed under ``not_assessed``, but not judged.
    """
    today = run_date or datetime.now(timezone.utc).date()

    def _check_region(session: boto3.Session, region: str) -> RegionResult:
        lam = session.client("lambda", region_name=region)
        failing = []
        deprecated: dict[str, str] = {}
        unread = []
        not_assessed = []
        total = 0
        for page in lam.get_paginator("list_functions").paginate(FunctionVersion="ALL"):
            for fn in page["Functions"]:
                total += 1
                arn = fn.get("FunctionArn") or fn["FunctionName"]
                runtime = fn.get("Runtime", "")
                if not runtime or runtime == CUSTOM_RUNTIME:
                    kind = "container image" if not runtime else "custom runtime"
                    not_assessed.append(f"{arn} ({kind})")
                    continue
                if runtime not in LAMBDA_RUNTIME_DEPRECATION:
                    unread.append(f"{arn}: runtime {runtime!r} is not in the tool's Lambda runtime "
                                  "table (AWS Lambda runtimes and Runtime deprecation pages, as of "
                                  "2026-12-18)")
                    continue
                ends = LAMBDA_RUNTIME_DEPRECATION[runtime]
                if ends <= today:
                    failing.append(arn)
                    deprecated[arn] = f"{runtime}, deprecated {ends.isoformat()}"

        lines = []
        if failing:
            lines.append("Functions with deprecated runtimes: " + ", ".join(
                f"{arn} (runtime: {deprecated[arn]})" for arn in failing))
        if unread:
            lines.append("Could not judge: " + "; ".join(unread))
        if not failing and not unread:
            lines.append(f"No functions with deprecated runtimes (run date {today.isoformat()})")
        if not_assessed:
            lines.append(f"Not assessed ({_NOT_MANAGED}): " + ", ".join(not_assessed))
        details = {}
        if deprecated:
            details["deprecated_runtimes"] = deprecated
        if not_assessed:
            details["not_assessed"] = not_assessed
        return region_result("\n".join(lines), total, failing, unread, details)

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
        total = 0
        for page in ec2.get_paginator("describe_instances").paginate():
            for reservation in page["Reservations"]:
                for instance in reservation["Instances"]:
                    if instance.get("State", {}).get("Name", "") == "terminated":
                        continue
                    total += 1
                    options = instance.get("MetadataOptions", {})
                    if options.get("HttpTokens") == "optional" and options.get("State") == "applied":
                        failing.append(instance["InstanceId"])

        if failing:
            evidence = f"Instances not requiring IMDSv2: {', '.join(failing)}"
        elif total:
            evidence = f"All {total} instances require IMDSv2"
        else:
            evidence = "No instances found"
        return region_result(evidence, total, failing, [])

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
