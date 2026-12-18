"""AWS Storage checks for ADA Cloud assessment.

Covers 3 requirements:
- 5.4.1: EBS volume encryption enabled in all regions
- 5.4.2: EFS file system encryption enabled
- 5.5.1: S3 buckets configured with Block Public Access
"""

from __future__ import annotations

import boto3
from botocore.exceptions import ClientError

from ada_cloud_audit.checks.base import (
    RegionResult,
    make_result,
    region_result,
    run_multi_region,
    unread_label,
    verdict_for,
)
from ada_cloud_audit.models import Verdict


def check_ebs_encryption(session: boto3.Session) -> "RequirementResult":
    """ADA 5.4.1: Ensure EBS Volume Encryption is Enabled in all Regions.

    The setting is per region and required in every assessed region, even one
    with no volumes.
    """

    def _check_region(session: boto3.Session, region: str) -> RegionResult:
        ec2 = session.client("ec2", region_name=region)
        enabled = ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault", False)
        if enabled:
            return region_result(
                "EBS encryption by default is enabled", 1, [], [], {"EbsEncryptionByDefault": True}
            )
        return region_result(
            "EBS encryption by default is NOT enabled",
            1,
            ["ebs-encryption-by-default"],
            [],
            {"EbsEncryptionByDefault": False},
        )

    return run_multi_region(
        session,
        "5.4.1",
        "Ensure EBS Volume Encryption is Enabled in all Regions",
        "AWS",
        _check_region,
    )


def check_efs_encryption(session: boto3.Session) -> "RequirementResult":
    """ADA 5.4.2: Ensure that encryption is enabled for EFS file systems."""

    def _check_region(session: boto3.Session, region: str) -> RegionResult:
        efs = session.client("efs", region_name=region)
        failing = []
        total = 0
        for page in efs.get_paginator("describe_file_systems").paginate():
            for fs in page["FileSystems"]:
                total += 1
                if not fs.get("Encrypted", False):
                    failing.append(fs.get("FileSystemArn") or fs["FileSystemId"])

        if total == 0:
            evidence = "No EFS file systems found"
        elif failing:
            evidence = f"Unencrypted EFS file systems: {', '.join(failing)}"
        else:
            evidence = f"All {total} EFS file systems are encrypted"
        return region_result(evidence, total, failing, [])

    return run_multi_region(
        session,
        "5.4.2",
        "Ensure that encryption is enabled for EFS file systems",
        "AWS",
        _check_region,
    )


def check_s3_block_public_access(session: boto3.Session) -> "RequirementResult":
    """ADA 5.5.1: Ensure that S3 Buckets are configured with 'Block public access (bucket settings)'."""
    s3 = session.client("s3")
    try:
        buckets = s3.list_buckets().get("Buckets", [])
        if not buckets:
            return make_result(
                "5.5.1",
                "Ensure that S3 Buckets are configured with 'Block public access (bucket settings)'",
                "AWS",
                Verdict.PASS,
                "No S3 buckets found in the account",
            )

        non_compliant = []
        compliant = []
        unread = []
        required_settings = [
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        ]

        for bucket in buckets:
            name = bucket["Name"]
            try:
                config = s3.get_public_access_block(Bucket=name)[
                    "PublicAccessBlockConfiguration"
                ]
                missing = [s for s in required_settings if not config.get(s, False)]
                if missing:
                    non_compliant.append(f"{name} (missing: {', '.join(missing)})")
                else:
                    compliant.append(name)
            except ClientError as e:
                if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                    non_compliant.append(f"{name} (no public access block configured)")
                else:
                    unread.append(unread_label(e, name, "s3"))

        title = "Ensure that S3 Buckets are configured with 'Block public access (bucket settings)'"
        verdict = verdict_for(non_compliant, unread)
        unread_note = ("\nCould not read:\n" + "\n".join(unread)) if unread else ""
        if verdict == Verdict.PASS:
            return make_result(
                "5.5.1", title, "AWS", verdict,
                f"All {len(compliant)} S3 buckets have Block Public Access enabled",
                {"compliant_count": len(compliant)},
            )
        if verdict == Verdict.FAIL:
            return make_result(
                "5.5.1", title, "AWS", verdict,
                "S3 buckets without full Block Public Access:\n" + "\n".join(non_compliant)
                + unread_note,
                {"non_compliant": non_compliant, "compliant_count": len(compliant), "unread": unread},
            )
        return make_result(
            "5.5.1", title, "AWS", verdict,
            "Could not read the Block Public Access setting of every S3 bucket" + unread_note,
            {"compliant_count": len(compliant), "unread": unread},
        )
    except ClientError as e:
        return make_result(
            "5.5.1",
            "Ensure that S3 Buckets are configured with 'Block public access (bucket settings)'",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking S3 public access: {e}",
        )
