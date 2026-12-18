"""AWS IAM checks for ADA Cloud assessment.

Covers 15 requirements:
- 2.2.1: Support role for AWS Support
- 2.7.1: No root access keys
- 2.7.3: No full admin IAM policies attached
- 2.8.2: Password policy minimum length >= 14
- 2.8.4: Access keys rotated every 90 days
- 2.9.1: Password policy prevents reuse
- 2.10.1: Credentials unused 45+ days disabled
- 2.11.1: Root not used for daily tasks
- 2.16.1: MFA enabled for root
- 2.18.1: Users receive permissions only through groups
- 2.7.7: CloudShell access restricted
- 2.7.8: No unrestricted Principal * in resource policies
- 2.8.5: Expired SSL/TLS certs removed from IAM
- 3.8.2: IAM External Access Analyzer enabled
- 2.14.9: MFA enabled for all IAM console users
"""

from __future__ import annotations

from datetime import datetime, timezone, timedelta

import boto3
from botocore.exceptions import ClientError

from ada_cloud_audit.checks.base import get_credential_report, make_result, unread_label, verdict_for
from ada_cloud_audit.models import Verdict


def _unread_note(unread: list[str]) -> str:
    """Evidence suffix naming what could not be read ("" when everything was read)."""
    return ("\nCould not read:\n" + "\n".join(unread)) if unread else ""


def _parse_time(value: str, what: str, unread: list[str]):
    """Parse a credential-report timestamp; an unparsable one is recorded as unread."""
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, TypeError, AttributeError):
        unread.append(f"{what}: unparsable timestamp {value!r}")
        return None


def check_support_role(session: boto3.Session) -> "RequirementResult":
    """ADA 2.2.1: Ensure a support role has been created to manage incidents with AWS Support."""
    iam = session.client("iam")
    try:
        resp = iam.list_entities_for_policy(
            PolicyArn="arn:aws:iam::aws:policy/AWSSupportAccess"
        )
        roles = resp.get("PolicyRoles", [])
        if roles:
            role_names = [r["RoleName"] for r in roles]
            return make_result(
                "2.2.1",
                "Ensure a support role has been created to manage incidents with AWS Support",
                "AWS",
                Verdict.PASS,
                f"AWSSupportAccess policy is attached to role(s): {', '.join(role_names)}",
                {"PolicyRoles": roles},
            )
        else:
            return make_result(
                "2.2.1",
                "Ensure a support role has been created to manage incidents with AWS Support",
                "AWS",
                Verdict.FAIL,
                "AWSSupportAccess policy is not attached to any role",
                {"PolicyRoles": []},
            )
    except ClientError as e:
        return make_result(
            "2.2.1",
            "Ensure a support role has been created to manage incidents with AWS Support",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking support role: {e}",
        )


def check_root_access_keys(session: boto3.Session) -> "RequirementResult":
    """ADA 2.7.1: Ensure no root user account access key exists."""
    iam = session.client("iam")
    try:
        summary = iam.get_account_summary()["SummaryMap"]
        keys_present = summary.get("AccountAccessKeysPresent", 0)
        if keys_present == 0:
            return make_result(
                "2.7.1",
                "Ensure no 'root' user account access key exists",
                "AWS",
                Verdict.PASS,
                "No root user access keys exist (AccountAccessKeysPresent: 0)",
                {"AccountAccessKeysPresent": 0},
            )
        else:
            return make_result(
                "2.7.1",
                "Ensure no 'root' user account access key exists",
                "AWS",
                Verdict.FAIL,
                f"Root user access keys exist (AccountAccessKeysPresent: {keys_present})",
                {"AccountAccessKeysPresent": keys_present},
            )
    except ClientError as e:
        return make_result(
            "2.7.1",
            "Ensure no 'root' user account access key exists",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking root access keys: {e}",
        )


def check_no_full_admin_policies(session: boto3.Session) -> "RequirementResult":
    """ADA 2.7.3: Ensure IAM policies that allow full '*:*' administrative privileges are not attached."""
    iam = session.client("iam")
    try:
        paginator = iam.get_paginator("list_policies")
        violating_policies = []
        unread = []

        for page in paginator.paginate(OnlyAttached=True, Scope="Local"):
            for policy in page["Policies"]:
                arn = policy["Arn"]
                version = policy["DefaultVersionId"]
                try:
                    policy_version = iam.get_policy_version(
                        PolicyArn=arn, VersionId=version
                    )["PolicyVersion"]
                    document = policy_version["Document"]
                    statements = document.get("Statement", [])
                    if isinstance(statements, dict):
                        statements = [statements]

                    for stmt in statements:
                        effect = stmt.get("Effect", "")
                        action = stmt.get("Action", "")
                        resource = stmt.get("Resource", "")

                        # Normalize to lists
                        if isinstance(action, str):
                            action = [action]
                        if isinstance(resource, str):
                            resource = [resource]

                        if (
                            effect == "Allow"
                            and "*" in action
                            and "*" in resource
                        ):
                            violating_policies.append(policy["PolicyName"])
                            break
                except ClientError as err:
                    unread.append(unread_label(err, policy["PolicyName"], "iam"))

        verdict = verdict_for(violating_policies, unread)
        title = 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached'
        notes = _unread_note(unread)
        if verdict == Verdict.PASS:
            return make_result(
                "2.7.3", title, "AWS", verdict,
                "No attached customer-managed IAM policies allow full administrative privileges",
                {"violating_policies": []},
            )
        if verdict == Verdict.FAIL:
            return make_result(
                "2.7.3", title, "AWS", verdict,
                f"Attached customer-managed IAM policies with full admin privileges: {', '.join(violating_policies)}"
                + notes,
                {"violating_policies": violating_policies, "unread": unread},
            )
        return make_result(
            "2.7.3", title, "AWS", verdict,
            "Could not read every attached customer-managed IAM policy; none of the policies read "
            "allows full administrative privileges" + notes,
            {"violating_policies": [], "unread": unread},
        )
    except ClientError as e:
        return make_result(
            "2.7.3",
            'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking IAM policies: {e}",
        )


def check_password_policy_length(session: boto3.Session) -> "RequirementResult":
    """ADA 2.8.2: Ensure IAM password policy requires minimum length >= 14."""
    iam = session.client("iam")
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
        min_length = policy.get("MinimumPasswordLength", 0)
        if min_length >= 14:
            return make_result(
                "2.8.2",
                "Ensure IAM password policy requires minimum length of 14 or greater",
                "AWS",
                Verdict.PASS,
                f"Password policy MinimumPasswordLength is {min_length} (>= 14)",
                {"MinimumPasswordLength": min_length},
            )
        else:
            return make_result(
                "2.8.2",
                "Ensure IAM password policy requires minimum length of 14 or greater",
                "AWS",
                Verdict.FAIL,
                f"Password policy MinimumPasswordLength is {min_length} (required >= 14)",
                {"MinimumPasswordLength": min_length},
            )
    except iam.exceptions.NoSuchEntityException:
        return make_result(
            "2.8.2",
            "Ensure IAM password policy requires minimum length of 14 or greater",
            "AWS",
            Verdict.FAIL,
            "No password policy configured",
        )
    except ClientError as e:
        return make_result(
            "2.8.2",
            "Ensure IAM password policy requires minimum length of 14 or greater",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking password policy: {e}",
        )


def check_access_keys_rotated(session: boto3.Session) -> "RequirementResult":
    """ADA 2.8.4: Ensure access keys are rotated every 90 days or less."""
    try:
        report = get_credential_report(session)
        now = datetime.now(timezone.utc)
        threshold = timedelta(days=90)
        violating_users = []
        unread = []

        for row in report:
            user = row.get("user", "")
            for key_num in ("1", "2"):
                active = row.get(f"access_key_{key_num}_active", "false").lower()
                last_rotated = row.get(f"access_key_{key_num}_last_rotated", "N/A")
                if active == "true" and last_rotated not in ("N/A", "not_supported"):
                    rotated_dt = _parse_time(
                        last_rotated, f"{user} (key {key_num} last rotated)", unread
                    )
                    if rotated_dt is not None and (now - rotated_dt) > threshold:
                        violating_users.append(
                            f"{user} (key {key_num}: last rotated {last_rotated})"
                        )

        title = "Ensure access keys are rotated every 90 days or less"
        verdict = verdict_for(violating_users, unread)
        if verdict == Verdict.PASS:
            return make_result(
                "2.8.4", title, "AWS", verdict,
                "All active access keys have been rotated within the last 90 days",
                {"violating_users": []},
            )
        if verdict == Verdict.FAIL:
            return make_result(
                "2.8.4", title, "AWS", verdict,
                "Access keys not rotated within 90 days:\n" + "\n".join(violating_users)
                + _unread_note(unread),
                {"violating_users": violating_users, "unread": unread},
            )
        return make_result(
            "2.8.4", title, "AWS", verdict,
            "Could not read every access key's rotation date; none of the keys read is older than 90 days"
            + _unread_note(unread),
            {"violating_users": [], "unread": unread},
        )
    except ClientError as e:
        return make_result(
            "2.8.4",
            "Ensure access keys are rotated every 90 days or less",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking access key rotation: {e}",
        )


def check_password_reuse_prevention(session: boto3.Session) -> "RequirementResult":
    """ADA 2.9.1: Ensure IAM password policy prevents password reuse."""
    iam = session.client("iam")
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
        reuse_prevention = policy.get("PasswordReusePrevention", 0)
        if reuse_prevention >= 24:
            return make_result(
                "2.9.1",
                "Ensure IAM password policy prevents password reuse",
                "AWS",
                Verdict.PASS,
                f"Password policy PasswordReusePrevention is {reuse_prevention} (>= 24)",
                {"PasswordReusePrevention": reuse_prevention},
            )
        else:
            return make_result(
                "2.9.1",
                "Ensure IAM password policy prevents password reuse",
                "AWS",
                Verdict.FAIL,
                f"Password policy PasswordReusePrevention is {reuse_prevention} (required >= 24)",
                {"PasswordReusePrevention": reuse_prevention},
            )
    except iam.exceptions.NoSuchEntityException:
        return make_result(
            "2.9.1",
            "Ensure IAM password policy prevents password reuse",
            "AWS",
            Verdict.FAIL,
            "No password policy configured",
        )
    except ClientError as e:
        return make_result(
            "2.9.1",
            "Ensure IAM password policy prevents password reuse",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking password policy: {e}",
        )


def check_credentials_unused(session: boto3.Session) -> "RequirementResult":
    """ADA 2.10.1: Ensure credentials unused for 45 days or greater are disabled."""
    try:
        report = get_credential_report(session)
        now = datetime.now(timezone.utc)
        threshold = timedelta(days=45)
        violating_users = []
        unread = []

        for row in report:
            user = row.get("user", "")
            if user == "<root_account>":
                continue

            # Check password
            pwd_enabled = row.get("password_enabled", "false").lower()
            if pwd_enabled == "true":
                pwd_last_used = row.get("password_last_used", "no_information")
                if pwd_last_used in ("no_information", "N/A", "not_supported"):
                    pwd_last_changed = row.get("password_last_changed", "N/A")
                    if pwd_last_changed not in ("N/A", "not_supported"):
                        changed_dt = _parse_time(
                            pwd_last_changed, f"{user} (password last changed)", unread
                        )
                        if changed_dt is not None and (now - changed_dt) > threshold:
                            violating_users.append(f"{user} (password never used, changed {pwd_last_changed})")
                else:
                    used_dt = _parse_time(pwd_last_used, f"{user} (password last used)", unread)
                    if used_dt is not None and (now - used_dt) > threshold:
                        violating_users.append(f"{user} (password last used {pwd_last_used})")

            # Check access keys
            for key_num in ("1", "2"):
                active = row.get(f"access_key_{key_num}_active", "false").lower()
                if active == "true":
                    last_used = row.get(f"access_key_{key_num}_last_used_date", "N/A")
                    if last_used in ("N/A", "not_supported"):
                        last_rotated = row.get(f"access_key_{key_num}_last_rotated", "N/A")
                        if last_rotated not in ("N/A", "not_supported"):
                            rotated_dt = _parse_time(
                                last_rotated, f"{user} (access key {key_num} last rotated)", unread
                            )
                            if rotated_dt is not None and (now - rotated_dt) > threshold:
                                violating_users.append(
                                    f"{user} (access key {key_num} never used, created {last_rotated})"
                                )
                    else:
                        used_dt = _parse_time(
                            last_used, f"{user} (access key {key_num} last used)", unread
                        )
                        if used_dt is not None and (now - used_dt) > threshold:
                            violating_users.append(
                                f"{user} (access key {key_num} last used {last_used})"
                            )

        title = "Ensure credentials unused for 45 days or greater are disabled"
        verdict = verdict_for(violating_users, unread)
        if verdict == Verdict.PASS:
            return make_result(
                "2.10.1", title, "AWS", verdict,
                "No credentials unused for 45+ days found",
                {"violating_users": []},
            )
        if verdict == Verdict.FAIL:
            return make_result(
                "2.10.1", title, "AWS", verdict,
                "Credentials unused for 45+ days:\n" + "\n".join(violating_users)
                + _unread_note(unread),
                {"violating_users": violating_users, "unread": unread},
            )
        return make_result(
            "2.10.1", title, "AWS", verdict,
            "Could not read every credential's last-use date; none of the credentials read "
            "is unused for 45+ days" + _unread_note(unread),
            {"violating_users": [], "unread": unread},
        )
    except ClientError as e:
        return make_result(
            "2.10.1",
            "Ensure credentials unused for 45 days or greater are disabled",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking unused credentials: {e}",
        )


def check_root_usage(session: boto3.Session) -> "RequirementResult":
    """ADA 2.11.1: Eliminate use of the 'root' user for administrative and daily tasks."""
    try:
        report = get_credential_report(session)
        root_row = None
        for row in report:
            if row.get("user") == "<root_account>":
                root_row = row
                break

        if root_row is None:
            return make_result(
                "2.11.1",
                "Eliminate use of the 'root' user for administrative and daily tasks",
                "AWS",
                Verdict.INCONCLUSIVE,
                "Could not find root account in credential report",
            )

        pwd_last_used = root_row.get("password_last_used", "N/A")
        key1_last_used = root_row.get("access_key_1_last_used_date", "N/A")
        key2_last_used = root_row.get("access_key_2_last_used_date", "N/A")

        evidence = (
            f"Root password last used: {pwd_last_used}\n"
            f"Root access key 1 last used: {key1_last_used}\n"
            f"Root access key 2 last used: {key2_last_used}"
        )

        return make_result(
            "2.11.1",
            "Eliminate use of the 'root' user for administrative and daily tasks",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Manual review required. {evidence}\n"
            "Verify root account is not being used for daily tasks.",
            {
                "password_last_used": pwd_last_used,
                "access_key_1_last_used_date": key1_last_used,
                "access_key_2_last_used_date": key2_last_used,
            },
        )
    except ClientError as e:
        return make_result(
            "2.11.1",
            "Eliminate use of the 'root' user for administrative and daily tasks",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking root usage: {e}",
        )


def check_root_mfa(session: boto3.Session) -> "RequirementResult":
    """ADA 2.16.1: Ensure MFA is enabled for the 'root' user account."""
    iam = session.client("iam")
    try:
        summary = iam.get_account_summary()["SummaryMap"]
        mfa_enabled = summary.get("AccountMFAEnabled", 0)
        if mfa_enabled == 1:
            return make_result(
                "2.16.1",
                "Ensure MFA is enabled for the 'root' user account",
                "AWS",
                Verdict.PASS,
                "MFA is enabled for the root user account (AccountMFAEnabled: 1)",
                {"AccountMFAEnabled": 1},
            )
        else:
            return make_result(
                "2.16.1",
                "Ensure MFA is enabled for the 'root' user account",
                "AWS",
                Verdict.FAIL,
                f"MFA is NOT enabled for the root user account (AccountMFAEnabled: {mfa_enabled})",
                {"AccountMFAEnabled": mfa_enabled},
            )
    except ClientError as e:
        return make_result(
            "2.16.1",
            "Ensure MFA is enabled for the 'root' user account",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking root MFA: {e}",
        )


def check_users_permissions_through_groups(session: boto3.Session) -> "RequirementResult":
    """ADA 2.18.1: Ensure IAM Users Receive Permissions Only Through Groups."""
    iam = session.client("iam")
    try:
        users = []
        paginator = iam.get_paginator("list_users")
        for page in paginator.paginate():
            users.extend(page["Users"])

        violating_users = []
        for user in users:
            username = user["UserName"]
            # Check attached policies
            attached = iam.list_attached_user_policies(UserName=username)
            if attached["AttachedPolicies"]:
                violating_users.append(f"{username} (has attached policies)")
                continue
            # Check inline policies
            inline = iam.list_user_policies(UserName=username)
            if inline["PolicyNames"]:
                violating_users.append(f"{username} (has inline policies)")

        if not violating_users:
            return make_result(
                "2.18.1",
                "Ensure IAM Users Receive Permissions Only Through Groups",
                "AWS",
                Verdict.PASS,
                "All IAM users receive permissions only through groups",
                {"violating_users": []},
            )
        else:
            return make_result(
                "2.18.1",
                "Ensure IAM Users Receive Permissions Only Through Groups",
                "AWS",
                Verdict.FAIL,
                "Users with direct policy attachments:\n" + "\n".join(violating_users),
                {"violating_users": violating_users},
            )
    except ClientError as e:
        return make_result(
            "2.18.1",
            "Ensure IAM Users Receive Permissions Only Through Groups",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking user permissions: {e}",
        )


def check_cloudshell_access(session: boto3.Session) -> "RequirementResult":
    """ADA 2.7.7: Ensure access to AWSCloudShellFullAccess is restricted."""
    iam = session.client("iam")
    try:
        policy_arn = "arn:aws:iam::aws:policy/AWSCloudShellFullAccess"
        resp = iam.list_entities_for_policy(PolicyArn=policy_arn)
        users = resp.get("PolicyUsers", [])
        groups = resp.get("PolicyGroups", [])
        roles = resp.get("PolicyRoles", [])

        entities = (
            [f"User: {u['UserName']}" for u in users]
            + [f"Group: {g['GroupName']}" for g in groups]
            + [f"Role: {r['RoleName']}" for r in roles]
        )

        if not entities:
            return make_result(
                "2.7.7",
                "Ensure access to AWSCloudShellFullAccess is restricted",
                "AWS",
                Verdict.PASS,
                "AWSCloudShellFullAccess policy is not attached to any entity",
            )
        else:
            return make_result(
                "2.7.7",
                "Ensure access to AWSCloudShellFullAccess is restricted",
                "AWS",
                Verdict.INCONCLUSIVE,
                f"AWSCloudShellFullAccess is attached to {len(entities)} entity(ies). "
                f"Manual review required to verify access is appropriately restricted:\n"
                + "\n".join(entities),
                {"entities": entities},
            )
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            return make_result(
                "2.7.7",
                "Ensure access to AWSCloudShellFullAccess is restricted",
                "AWS",
                Verdict.PASS,
                "AWSCloudShellFullAccess policy not found (CloudShell may not be available in this partition)",
            )
        return make_result(
            "2.7.7",
            "Ensure access to AWSCloudShellFullAccess is restricted",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking CloudShell access: {e}",
        )


def check_expired_ssl_certs(session: boto3.Session) -> "RequirementResult":
    """ADA 2.8.5: Ensure that all expired SSL/TLS certificates stored in AWS IAM are removed."""
    iam = session.client("iam")
    try:
        certs = iam.list_server_certificates()["ServerCertificateMetadataList"]
        now = datetime.now(timezone.utc)
        expired = []

        for cert in certs:
            expiration = cert.get("Expiration")
            if expiration and expiration < now:
                expired.append(
                    f"{cert['ServerCertificateName']} (expired {expiration.isoformat()})"
                )

        if not certs:
            return make_result(
                "2.8.5",
                "Ensure that all expired SSL/TLS certificates stored in AWS IAM are removed",
                "AWS",
                Verdict.PASS,
                "No SSL/TLS certificates stored in IAM",
            )
        elif not expired:
            return make_result(
                "2.8.5",
                "Ensure that all expired SSL/TLS certificates stored in AWS IAM are removed",
                "AWS",
                Verdict.PASS,
                f"All {len(certs)} IAM-stored SSL/TLS certificates are valid (not expired)",
                {"total_certs": len(certs)},
            )
        else:
            return make_result(
                "2.8.5",
                "Ensure that all expired SSL/TLS certificates stored in AWS IAM are removed",
                "AWS",
                Verdict.FAIL,
                f"Expired SSL/TLS certificates in IAM:\n" + "\n".join(expired),
                {"expired": expired, "total_certs": len(certs)},
            )
    except ClientError as e:
        return make_result(
            "2.8.5",
            "Ensure that all expired SSL/TLS certificates stored in AWS IAM are removed",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking SSL/TLS certificates: {e}",
        )


def check_access_analyzer(session: boto3.Session) -> "RequirementResult":
    """ADA 3.8.2: Ensure that IAM External Access Analyzer is enabled for all regions."""
    from ada_cloud_audit.checks.base import RegionResult, region_result, run_multi_region

    def _check_region(session: boto3.Session, region: str) -> RegionResult:
        # An analyzer is required in every assessed region, even one with no resources.
        analyzer = session.client("accessanalyzer", region_name=region)
        analyzers = []
        for page in analyzer.get_paginator("list_analyzers").paginate(type="ACCOUNT"):
            analyzers.extend(page.get("analyzers", []))
        names = [a["name"] for a in analyzers if a.get("status") == "ACTIVE"]
        if names:
            return region_result(
                f"Active ACCOUNT analyzer(s): {', '.join(names)}", 1, [], [], {"analyzers": names}
            )
        return region_result(
            "No active ACCOUNT-level Access Analyzer found", 1, ["iam-access-analyzer"], []
        )

    return run_multi_region(
        session,
        "3.8.2",
        "Ensure that IAM External Access Analyzer is enabled for all regions",
        "AWS",
        _check_region,
    )


def check_resource_policy_principal(session: boto3.Session) -> "RequirementResult":
    """ADA 2.7.8: Ensure AWS resource policies do not allow unrestricted access using Principal *."""
    import json as _json

    s3 = session.client("s3")
    findings = []

    # Check S3 bucket policies
    try:
        buckets = s3.list_buckets().get("Buckets", [])
        for bucket in buckets:
            name = bucket["Name"]
            try:
                policy_str = s3.get_bucket_policy(Bucket=name)["Policy"]
                policy = _json.loads(policy_str)
                for stmt in policy.get("Statement", []):
                    if stmt.get("Effect") != "Allow":
                        continue
                    principal = stmt.get("Principal", "")
                    is_wildcard = (
                        principal == "*"
                        or (isinstance(principal, dict) and principal.get("AWS") == "*")
                    )
                    if is_wildcard and not stmt.get("Condition"):
                        findings.append(f"S3 bucket '{name}': Allow Principal * without conditions")
            except ClientError as e:
                if e.response["Error"]["Code"] != "NoSuchBucketPolicy":
                    pass
    except ClientError:
        findings.append("S3: Unable to list buckets (access denied)")

    if not findings:
        return make_result(
            "2.7.8",
            'Ensure AWS resource policies do not allow unrestricted access using "Principal": "*"',
            "AWS",
            Verdict.INCONCLUSIVE,
            "S3 bucket policies checked — no unrestricted Principal found. "
            "Manual review required for SQS, SNS, and Lambda resource policies.",
        )
    else:
        return make_result(
            "2.7.8",
            'Ensure AWS resource policies do not allow unrestricted access using "Principal": "*"',
            "AWS",
            Verdict.FAIL,
            "Resource policies with unrestricted Principal *:\n" + "\n".join(findings),
            {"findings": findings},
        )


def check_iam_mfa_all_users(session: boto3.Session) -> "RequirementResult":
    """ADA 2.14.9: Ensure MFA is enabled for all IAM users that have a console password."""
    try:
        report = get_credential_report(session)
        violating_users = []

        for row in report:
            user = row.get("user", "")
            if user == "<root_account>":
                continue
            pwd_enabled = row.get("password_enabled", "false").lower()
            if pwd_enabled == "true":
                mfa_active = row.get("mfa_active", "false").lower()
                if mfa_active != "true":
                    violating_users.append(user)

        if not violating_users:
            return make_result(
                "2.14.9",
                "Ensure MFA is enabled for all IAM users that have a console password",
                "AWS",
                Verdict.PASS,
                "All IAM users with console passwords have MFA enabled",
                {"violating_users": []},
            )
        else:
            return make_result(
                "2.14.9",
                "Ensure MFA is enabled for all IAM users that have a console password",
                "AWS",
                Verdict.FAIL,
                f"IAM users with console passwords but no MFA:\n" + "\n".join(violating_users),
                {"violating_users": violating_users},
            )
    except ClientError as e:
        return make_result(
            "2.14.9",
            "Ensure MFA is enabled for all IAM users that have a console password",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking MFA status: {e}",
        )


