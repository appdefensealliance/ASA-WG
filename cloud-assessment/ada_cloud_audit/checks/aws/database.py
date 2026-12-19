"""AWS Database checks for ADA Cloud assessment.

Covers 5 requirements:
- 6.4.1: RDS encryption-at-rest enabled
- 6.5.1: RDS not publicly accessible
- 6.12.1: RDS auto minor version upgrade enabled
- 6.15.8: Database logging enabled
- 6.1.2: RDS Multi-AZ deployments
"""

from __future__ import annotations

import boto3

from ada_cloud_audit.checks.base import RegionResult, region_result, run_multi_region


def _check_rds_instances(
    session: boto3.Session,
    spec_id: str,
    title: str,
    is_failing,
    problem: str,
    good: str,
) -> "RequirementResult":
    """Run an RDS instance check in every enabled region.

    is_failing(db) is True for an instance that fails; problem names what the
    failing instances lack, good what the passing ones have.
    """

    def _check_region(session: boto3.Session, region: str) -> RegionResult:
        rds = session.client("rds", region_name=region)
        failing = []
        total = 0
        for page in rds.get_paginator("describe_db_instances").paginate():
            for db in page["DBInstances"]:
                total += 1
                if is_failing(db):
                    failing.append(db.get("DBInstanceArn") or db["DBInstanceIdentifier"])

        if total == 0:
            evidence = "No RDS instances found"
        elif failing:
            evidence = f"{problem}: {', '.join(failing)}"
        else:
            evidence = f"All {total} RDS instances {good}"
        return region_result(evidence, total, failing, [])

    return run_multi_region(session, spec_id, title, "AWS", _check_region)


def check_rds_encryption(session: boto3.Session) -> "RequirementResult":
    """ADA 6.4.1: Ensure that encryption-at-rest is enabled for RDS Instances."""
    return _check_rds_instances(
        session,
        "6.4.1",
        "Ensure that encryption-at-rest is enabled for RDS Instances",
        lambda db: not db.get("StorageEncrypted", False),
        "Unencrypted RDS instances",
        "have encryption at rest enabled",
    )


def check_rds_public_access(session: boto3.Session) -> "RequirementResult":
    """ADA 6.5.1: Ensure that public access is not given to RDS Instance."""
    return _check_rds_instances(
        session,
        "6.5.1",
        "Ensure that public access is not given to RDS Instance",
        lambda db: db.get("PubliclyAccessible", False),
        "Publicly accessible RDS instances",
        "are not publicly accessible",
    )


def check_rds_auto_minor_upgrade(session: boto3.Session) -> "RequirementResult":
    """ADA 6.12.1: Ensure Auto Minor Version Upgrade feature is Enabled for RDS Instances."""
    return _check_rds_instances(
        session,
        "6.12.1",
        "Ensure Auto Minor Version Upgrade feature is Enabled for RDS Instances",
        lambda db: not db.get("AutoMinorVersionUpgrade", False),
        "RDS instances without auto minor upgrade",
        "have auto minor version upgrade enabled",
    )


def check_rds_logging_enabled(session: boto3.Session) -> "RequirementResult":
    """ADA 6.15.8: Database logging should be enabled."""
    return _check_rds_instances(
        session,
        "6.15.8",
        "Database logging should be enabled",
        lambda db: not db.get("EnabledCloudwatchLogsExports", []),
        "RDS instances without CloudWatch log exports",
        "have database logging enabled",
    )


def check_rds_multi_az(session: boto3.Session) -> "RequirementResult":
    """ADA 6.1.2: Ensure Multi-AZ deployments are used for enhanced availability in Amazon RDS."""
    return _check_rds_instances(
        session,
        "6.1.2",
        "Ensure Multi-AZ deployments are used for enhanced availability in Amazon RDS",
        lambda db: not db.get("MultiAZ", False),
        "RDS instances without Multi-AZ",
        "have Multi-AZ enabled",
    )
