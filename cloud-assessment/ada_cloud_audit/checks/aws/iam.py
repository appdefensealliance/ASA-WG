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

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from ada_cloud_audit.checks.base import (
    RegionResult,
    assess_services,
    finding_result,
    get_credential_report,
    make_result,
    run_multi_region,
    unread_label,
    unread_note,
)
from ada_cloud_audit.models import Verdict

ROOT_USE_WINDOW_DAYS = 90


def _parse_time(value: str, what: str, unread: list[str]):
    """Parse a credential-report timestamp; an unparsable one is recorded as unread."""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, TypeError, AttributeError):
        parsed = None
    if parsed is None or parsed.tzinfo is None:  # a naive value can't be compared with now
        unread.append(f"{what}: unparsable timestamp {value!r}")
        return None
    return parsed


def _policy_entities(iam, policy_arn: str) -> dict[str, list[dict]]:
    """The users, groups and roles a managed policy is attached to, from every page."""
    entities: dict[str, list[dict]] = {"PolicyUsers": [], "PolicyGroups": [], "PolicyRoles": []}
    for page in iam.get_paginator("list_entities_for_policy").paginate(PolicyArn=policy_arn):
        for key, found in entities.items():
            found.extend(page.get(key, []))
    return entities


def check_support_role(session: boto3.Session) -> "RequirementResult":
    """ADA 2.2.1: Ensure a support role has been created to manage incidents with AWS Support."""
    iam = session.client("iam")
    try:
        roles = _policy_entities(iam, "arn:aws:iam::aws:policy/AWSSupportAccess")["PolicyRoles"]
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

        title = 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached'
        return finding_result(
            "2.7.3", title, "AWS", violating_policies, unread,
            fail_evidence="Attached customer-managed IAM policies with full admin privileges: "
            + ", ".join(violating_policies),
            pass_evidence="No attached customer-managed IAM policies allow full administrative privileges",
            unread_what="every attached customer-managed IAM policy; none of the policies read "
            "allows full administrative privileges",
            details={"violating_policies": []}, failing_key="violating_policies")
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
        return finding_result(
            "2.8.4", title, "AWS", violating_users, unread,
            fail_evidence="Access keys not rotated within 90 days:\n" + "\n".join(violating_users),
            pass_evidence="All active access keys have been rotated within the last 90 days",
            unread_what="every access key's rotation date; none of the keys read is older than 90 days",
            details={"violating_users": []}, failing_key="violating_users")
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
        return finding_result(
            "2.10.1", title, "AWS", violating_users, unread,
            fail_evidence="Credentials unused for 45+ days:\n" + "\n".join(violating_users),
            pass_evidence="No credentials unused for 45+ days found",
            unread_what="every credential's last-use date; none of the credentials read "
            "is unused for 45+ days",
            details={"violating_users": []}, failing_key="violating_users")
    except ClientError as e:
        return make_result(
            "2.10.1",
            "Ensure credentials unused for 45 days or greater are disabled",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking unused credentials: {e}",
        )


_ROOT_USE_FIELDS = ("password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date")
# Credential-report values that record no use: empty, no such credential or never used, no data.
_NO_USE_VALUES = ("", "N/A", "no_information")


def check_root_usage(session: boto3.Session) -> "RequirementResult":
    """ADA 2.11.1: Eliminate use of the 'root' user for administrative and daily tasks.

    Reads the ``<root_account>`` row of the credential report, as the guide
    does: the root user fails if its password or either access key was used
    within ``ROOT_USE_WINDOW_DAYS`` days of the run.
    """
    title = "Eliminate use of the 'root' user for administrative and daily tasks"
    try:
        report = get_credential_report(session)
    except ClientError as err:
        unread = [unread_label(err, service="iam")]
        return make_result("2.11.1", title, "AWS", Verdict.INCONCLUSIVE,
                           "Could not read the credential report" + unread_note(unread),
                           {"unread": unread})

    root_row = next((row for row in report if row.get("user") == "<root_account>"), None)
    if root_row is None:
        unread = ["credential report: no <root_account> row"]
        return make_result("2.11.1", title, "AWS", Verdict.INCONCLUSIVE,
                           "Could not find the <root_account> row in the credential report"
                           + unread_note(unread), {"unread": unread})

    now = datetime.now(timezone.utc)
    window = timedelta(days=ROOT_USE_WINDOW_DAYS)
    values = {name: root_row.get(name) for name in _ROOT_USE_FIELDS}
    recent: list[str] = []
    unread: list[str] = []
    for name, value in values.items():
        if value is None:
            unread.append(f"<root_account> {name}: missing from the credential report")
        elif value.strip() not in _NO_USE_VALUES:
            used = _parse_time(value, f"<root_account> {name}", unread)
            if used is not None and now - used <= window:
                recent.append(f"{name}: {value}")

    since = (now - window).date().isoformat()
    listed = "\n".join(f"{name}: {value}" for name, value in values.items())
    return finding_result(
        "2.11.1", title, "AWS", recent, unread,
        fail_evidence=f"The root user was used within the last {ROOT_USE_WINDOW_DAYS} days "
        f"(since {since}; run date {now.date().isoformat()}):\n" + "\n".join(recent),
        pass_evidence=f"The root user was not used within the last {ROOT_USE_WINDOW_DAYS} days "
        f"(since {since}):\n{listed}",
        unread_what=f"every root last-use date; none of those read is within the last "
        f"{ROOT_USE_WINDOW_DAYS} days",
        details={**values, "window_days": ROOT_USE_WINDOW_DAYS}, failing_key="recent_use")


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
            # Check attached policies (IAM can return an empty page with more to follow,
            # so read pages until one has a policy)
            attached = iam.get_paginator("list_attached_user_policies").paginate(UserName=username)
            if any(page["AttachedPolicies"] for page in attached):
                violating_users.append(f"{username} (has attached policies)")
                continue
            # Check inline policies
            inline = iam.get_paginator("list_user_policies").paginate(UserName=username)
            if any(page["PolicyNames"] for page in inline):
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
        resp = _policy_entities(iam, policy_arn)
        users = resp["PolicyUsers"]
        groups = resp["PolicyGroups"]
        roles = resp["PolicyRoles"]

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
        certs = [
            cert
            for page in iam.get_paginator("list_server_certificates").paginate()
            for cert in page["ServerCertificateMetadataList"]
        ]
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


def _is_wildcard_principal(principal) -> bool:
    """True for "*", or a principal map with "*" as (or among) a value: {"AWS": "*"}, {"AWS": [..., "*"]}."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for value in principal.values():
            if value == "*" or (isinstance(value, list) and "*" in value):
                return True
    return False


# A wildcard grant limited to the caller's own account is not public: AWS's
# default SNS topic policy is {"AWS": "*"} with StringEquals AWS:SourceOwner =
# the account. Condition blocks are ANDed, so one such entry is enough.
_OWN_ACCOUNT_OPERATORS = ("StringEquals", "StringEqualsIgnoreCase")
_OWN_ACCOUNT_KEYS = ("aws:sourceowner", "aws:sourceaccount", "aws:principalaccount")


def _limited_to_account(condition, account: str | None) -> bool:
    """True if the Condition requires an account key to equal ``account`` (every listed value)."""
    if not account or not isinstance(condition, dict):
        return False
    for operator in _OWN_ACCOUNT_OPERATORS:
        entries = condition.get(operator)
        if not isinstance(entries, dict):
            continue
        for key, values in entries.items():
            if key.lower() not in _OWN_ACCOUNT_KEYS:
                continue
            values = values if isinstance(values, list) else [values]
            if values and all(value == account for value in values):
                return True
    return False


@dataclass
class _Grants:
    """What a resource policy's Allow statements grant beyond named principals."""

    public: bool = False  # wildcard principal, no Condition
    conditioned: bool = False  # wildcard principal with a Condition that needs manual review
    not_principal: bool = False  # NotPrincipal: everyone except the listed principals


def _wildcard_grants(policy_text: str, account: str | None) -> _Grants:
    """Classify the policy's Allow statements. Raises ValueError if it is not a JSON policy document."""
    import json

    try:
        policy = json.loads(policy_text)
    except (TypeError, ValueError):
        raise ValueError("policy is not valid JSON") from None
    statements = policy.get("Statement", []) if isinstance(policy, dict) else None
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not all(isinstance(st, dict) for st in statements):
        raise ValueError("policy has no readable Statement list")
    grants = _Grants()
    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        if "NotPrincipal" in stmt:
            grants.not_principal = True
        elif _is_wildcard_principal(stmt.get("Principal")):
            condition = stmt.get("Condition")
            if not condition:
                grants.public = True
            elif not _limited_to_account(condition, account):
                grants.conditioned = True
    return grants


class _PolicyScan:
    """Resource policies read in one region (or the global part) and what they grant."""

    def __init__(self, account: str | None, account_error: str | None) -> None:
        self.account = account
        self.account_error = account_error  # why the own account ID is unknown
        self.checked = 0
        self.failing: list[str] = []
        self.conditioned: list[str] = []
        self.not_principal: list[str] = []
        self.unread: list[str] = []

    def unreadable(self, label: str) -> None:
        """A resource whose policy could not be read."""
        self.checked += 1
        self.unread.append(label)

    def add(self, arn: str, policy_text: str | None) -> None:
        """Assess one resource's policy (None or "" means the resource has none)."""
        self.checked += 1
        if not policy_text:
            return
        try:
            grants = _wildcard_grants(policy_text, self.account)
        except ValueError as err:
            self.unread.append(f"{arn}: {err}")
            return
        if grants.public:
            self.failing.append(arn)
        if grants.conditioned:
            self.conditioned.append(arn)
        if grants.not_principal:
            self.not_principal.append(arn)

    def result(self, kinds: str) -> RegionResult:
        """F on a public grant; else INC on grants needing manual review or unread data; else P."""
        lines = []
        if self.failing:
            lines.append('Allow "Principal": "*" without a Condition: ' + ", ".join(self.failing))
        if self.conditioned:
            note = ""
            if self.account_error:
                note = (f"; own account ID unknown ({self.account_error}), "
                        "so own-account conditions were not recognised")
            lines.append('Allow "Principal": "*" with a Condition (condition adequacy needs manual '
                         f"review{note}): " + ", ".join(self.conditioned))
        if self.not_principal:
            lines.append('Allow with "NotPrincipal" (grants every principal not listed; needs manual '
                         "review): " + ", ".join(self.not_principal))
        if self.unread:
            lines.append("Could not read: " + "; ".join(self.unread))
        if not lines:
            lines.append(f'No {kinds} policy allows "Principal": "*" to other accounts '
                         f"({self.checked} resources checked)")
        if self.failing:
            verdict = Verdict.FAIL
        elif self.conditioned or self.not_principal or self.unread:
            verdict = Verdict.INCONCLUSIVE
        else:
            verdict = Verdict.PASS
        details = {}
        if self.conditioned:
            details["conditioned_wildcards"] = list(self.conditioned)
        if self.not_principal:
            details["not_principal_grants"] = list(self.not_principal)
        return RegionResult(verdict, "\n".join(lines), self.checked, list(self.failing),
                            list(self.unread), details)


def _own_account(session: boto3.Session) -> tuple[str | None, str | None]:
    """(account ID, None), or (None, label of the failed call) if it can't be read."""
    try:
        return session.client("sts").get_caller_identity()["Account"], None
    except (ClientError, BotoCoreError) as err:
        return None, unread_label(err, service="sts")


def check_resource_policy_principal(session: boto3.Session) -> "RequirementResult":
    """ADA 2.7.8: Ensure AWS resource policies do not allow unrestricted access using Principal *.

    The guide's four resource types: S3 bucket policies (global part), and SQS
    queue, SNS topic and Lambda function policies in every enabled region. An
    Allow statement for a wildcard principal fails without a Condition. With a
    Condition that limits it to the caller's own account (StringEquals on
    aws:SourceOwner, aws:SourceAccount or aws:PrincipalAccount) it is not
    public. With any other Condition the guide asks for manual review, so the
    resource is listed in ``conditioned_wildcards`` and the part is INC unless
    it fails; an Allow with NotPrincipal is listed in ``not_principal_grants``
    the same way.
    """
    account, account_error = _own_account(session)

    def _check_s3(session: boto3.Session) -> RegionResult:
        s3 = session.client("s3")
        scan = _PolicyScan(account, account_error)
        # A page size keeps ListBuckets paginated, which AWS requires above the default bucket quota.
        for page in s3.get_paginator("list_buckets").paginate(PaginationConfig={"PageSize": 1000}):
            for bucket in page.get("Buckets", []):
                arn = f"arn:aws:s3:::{bucket['Name']}"
                try:
                    policy = s3.get_bucket_policy(Bucket=bucket["Name"])["Policy"]
                except ClientError as err:
                    if err.response.get("Error", {}).get("Code") != "NoSuchBucketPolicy":
                        scan.unreadable(unread_label(err, arn, "s3"))
                        continue
                    policy = None
                scan.add(arn, policy)
        return scan.result("S3 bucket")

    def _check_region(session: boto3.Session, region: str) -> RegionResult:
        scan = _PolicyScan(account, account_error)

        def sqs_queues() -> None:
            sqs = session.client("sqs", region_name=region)
            # Without MaxResults (the page size) ListQueues returns at most 1,000 queues and no NextToken.
            for page in sqs.get_paginator("list_queues").paginate(PaginationConfig={"PageSize": 1000}):
                for url in page.get("QueueUrls", []):
                    try:
                        attrs = sqs.get_queue_attributes(
                            QueueUrl=url, AttributeNames=["Policy", "QueueArn"])["Attributes"]
                    except ClientError as err:
                        scan.unreadable(unread_label(err, url, "sqs"))
                        continue
                    scan.add(attrs.get("QueueArn") or url, attrs.get("Policy"))

        def sns_topics() -> None:
            sns = session.client("sns", region_name=region)
            for page in sns.get_paginator("list_topics").paginate():
                for topic in page.get("Topics", []):
                    arn = topic["TopicArn"]
                    try:
                        attrs = sns.get_topic_attributes(TopicArn=arn)["Attributes"]
                    except ClientError as err:
                        scan.unreadable(unread_label(err, arn, "sns"))
                        continue
                    scan.add(arn, attrs.get("Policy"))

        def lambda_functions() -> None:
            lam = session.client("lambda", region_name=region)
            for page in lam.get_paginator("list_functions").paginate():
                for fn in page.get("Functions", []):
                    arn = fn.get("FunctionArn") or fn["FunctionName"]
                    try:
                        policy = lam.get_policy(FunctionName=arn)["Policy"]
                    except ClientError as err:
                        if err.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                            scan.unreadable(unread_label(err, arn, "lambda"))
                            continue
                        policy = None
                    scan.add(arn, policy)

        assess_services([("sqs", sqs_queues), ("sns", sns_topics), ("lambda", lambda_functions)],
                        scan.unread)
        return scan.result("SQS queue, SNS topic or Lambda function")

    return run_multi_region(
        session,
        "2.7.8",
        'Ensure AWS resource policies do not allow unrestricted access using "Principal": "*"',
        "AWS",
        _check_region,
        global_check=_check_s3,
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


