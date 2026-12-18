"""AWS Logging and Monitoring checks for ADA Cloud assessment.

Covers 13 requirements:
- 3.4.1: CloudTrail S3 bucket access logging
- 3.9.1-3.9.9: CloudWatch metric filter monitoring (9 checks)
- 3.9.12: Security group changes monitored
- 3.9.13: NACL changes monitored
- 3.10.6: Audit logs retained >= 90 days
- 3.11.1: CloudTrail enabled in all regions
- 3.11.18: Web front-end access logging enabled
"""

from __future__ import annotations

import re
from datetime import datetime, timezone, timedelta

import boto3
from botocore.exceptions import ClientError

from ada_cloud_audit.checks.base import (
    RegionResult,
    assess_services,
    finding_result,
    make_result,
    region_result,
    run_multi_region,
    unread_label,
    unread_note,
)
from ada_cloud_audit.models import Verdict


def _find_multi_region_trails(session: boto3.Session, unread: list[str]) -> list[dict]:
    """Every active multi-region CloudTrail with management events (readable ones).

    A trail whose status or event selectors could not be read is not treated as
    absent: a label naming it is appended to ``unread``, so the caller can
    report INC instead of "no trail". Each trail is read through a client in
    its home region, so the answer does not depend on the session's region.
    """
    ct = session.client("cloudtrail")
    found = []
    for trail in ct.describe_trails()["trailList"]:
        if not trail.get("IsMultiRegionTrail", False):
            continue
        name = trail.get("TrailARN") or trail.get("Name")
        home = trail.get("HomeRegion")
        trail_ct = session.client("cloudtrail", region_name=home) if home else ct
        try:
            if not trail_ct.get_trail_status(Name=name).get("IsLogging", False):
                continue
            selectors = trail_ct.get_event_selectors(TrailName=name)
        except ClientError as err:
            unread.append(unread_label(err, name, "cloudtrail"))
            continue
        if _captures_management_events(selectors):
            found.append(trail)
    return found


def _captures_management_events(selectors: dict) -> bool:
    for sel in selectors.get("EventSelectors", []):
        if sel.get("IncludeManagementEvents", False) and sel.get("ReadWriteType") == "All":
            return True
    for sel in selectors.get("AdvancedEventSelectors", []):
        for field_sel in sel.get("FieldSelectors", []):
            if field_sel.get("Field") == "eventCategory" and "Management" in field_sel.get("Equals", []):
                return True
    return False


def _find_multi_region_trail(session: boto3.Session, unread: list[str]) -> dict | None:
    """The first active multi-region CloudTrail with management events, or None.

    Unreadable trails are named in ``unread`` (see ``_find_multi_region_trails``).
    """
    trails = _find_multi_region_trails(session, unread)
    return trails[0] if trails else None


def _get_log_group_name(trail: dict) -> str | None:
    """Extract CloudWatch Logs log group name from a trail."""
    arn = trail.get("CloudWatchLogsLogGroupArn", "")
    if not arn:
        return None
    # Format: arn:aws:logs:region:account:log-group:NAME:*
    match = re.search(r":log-group:([^:]+)", arn)
    return match.group(1) if match else None


def _log_group_region(trail: dict) -> str | None:
    """Region of a trail's CloudWatch Logs log group (from its ARN), or None."""
    parts = trail.get("CloudWatchLogsLogGroupArn", "").split(":")
    return parts[3] if len(parts) > 3 and parts[3] else None


def _log_group_account(trail: dict) -> str | None:
    """Account that owns a trail's CloudWatch Logs log group (from its ARN), or None."""
    parts = trail.get("CloudWatchLogsLogGroupArn", "").split(":")
    return parts[4] if len(parts) > 4 and parts[4] else None


def _trail_label(trail: dict) -> str:
    return trail.get("Name") or trail.get("TrailARN") or "unknown"


def _across_trails(
    session: boto3.Session,
    spec_id: str,
    title: str,
    assess,
    what: str,
    no_trail: tuple[Verdict, str],
    no_log_group: str,
) -> "RequirementResult":
    """Assess every qualifying trail's log group; the requirement holds if any one does.

    ``assess(trail, log_group_name, region)`` returns a RequirementResult for one
    log group. ``no_trail`` is the (verdict, evidence) when there is no qualifying
    trail and none was unreadable; ``no_log_group`` is the F evidence when trails
    exist but none has a log group. The outcome is P if any passes; else INC if a trail or log group
    could not be read (the unread one may be the monitored one), naming it; else
    F. Trails that share a log group are assessed once.

    A log group in another account (an organization trail seen from a member
    account names the management account's group) can't be read from this
    one, so it is unread, never looked up by name here. If the caller's
    account can't be read, no log group can be placed, so each is unread.
    """
    from ada_cloud_audit.checks.aws.iam import own_account

    unread: list[str] = []
    trails = _find_multi_region_trails(session, unread)
    results = []
    lines = []
    seen = set()
    without_group = []
    caller: tuple[str | None, str | None] | None = None
    for trail in trails:
        group = _get_log_group_name(trail)
        if not group:
            without_group.append(_trail_label(trail))
            continue
        arn = trail["CloudWatchLogsLogGroupArn"]
        region = _log_group_region(trail)
        owner = _log_group_account(trail)
        if (owner, region, group) in seen:
            continue
        seen.add((owner, region, group))
        if caller is None:
            caller = own_account(session)
        account, account_error = caller
        if account is None:
            unread.append(f"{arn}: could not tell whether the log group is in this account ({account_error})")
            lines.append(f"[{_trail_label(trail)}] Log group {arn} not read: the caller's account "
                         f"could not be read ({account_error})")
            continue
        if owner != account:
            unread.append(f"{arn} (log group in account {owner}, not in the account assessed, {account})")
            lines.append(f"[{_trail_label(trail)}] Log group {arn} is in account {owner}; "
                         f"it can't be read from account {account}")
            continue
        result = assess(trail, group, region)
        if result.verdict == Verdict.PASS:
            return result
        results.append(result)
        lines.append(f"[{_trail_label(trail)}] {result.evidence}")
        unread.extend(result.details.get("unread", []))

    if without_group:
        lines.append("No CloudWatch Logs integration: " + ", ".join(without_group))
    regions = {r.data_region for r in results}
    data_region = regions.pop() if len(regions) == 1 else None
    if unread:
        verdict = Verdict.INCONCLUSIVE
        evidence = f"Could not read {what} for every multi-region CloudTrail"
        evidence += ("\n" + "\n".join(lines) if lines else "") + unread_note(unread)
        return make_result(spec_id, title, "AWS", verdict, evidence, {"unread": unread}, data_region=data_region)
    if not trails:
        return make_result(spec_id, title, "AWS", no_trail[0], no_trail[1])
    if not results:
        return make_result(spec_id, title, "AWS", Verdict.FAIL, no_log_group)
    details = results[0].details if len(results) == 1 else {"trails": [r.details for r in results]}
    return make_result(spec_id, title, "AWS", Verdict.FAIL, "\n".join(lines), details, data_region=data_region)


def _normalize_pattern(pattern: str) -> str:
    """A metric filter pattern with the JSON-path prefix, quotes, brackets and
    whitespace removed: ``{ ($.eventName = "X") }`` becomes ``eventName=X``."""
    return re.sub(r"""\s+|["'(){}]""", "", pattern.replace("$.", ""))


def _has_term(normalized: str, term: str) -> bool:
    """The term as a whole token: ``eventName=CreateVpc`` is not found in
    ``eventName=CreateVpcPeeringConnection``."""
    return re.search(rf"(?<![A-Za-z0-9_]){re.escape(term)}(?![A-Za-z0-9_])", normalized) is not None


def _missing_terms(pattern: str, terms: list[str]) -> list[str]:
    normalized = _normalize_pattern(pattern)
    return [t for t in terms if not _has_term(normalized, t)]


def _display_term(term: str) -> str:
    """A normalized term shown as the guide writes it (``eventName = X``)."""
    return term.replace("!=", " != ").replace("=", " = ")


def _check_metric_filter_and_alarm(
    session: boto3.Session,
    log_group_name: str,
    region: str | None,
    terms: list[str],
    spec_id: str,
    title: str,
    description: str,
) -> "RequirementResult":
    """Common helper for 3.9.x checks: verify metric filter + alarm + SNS subscriber.

    The log group, its metric filters and the alarm live in ``region`` (the
    log group's region); the SNS topic is read in the topic ARN's own region.
    ``terms`` are the normalized terms the guide's filter pattern requires; a
    filter must contain every one. Any such filter, any alarm on its metric
    (name and namespace) and any SNS action whose topic has a confirmed
    subscriber satisfies the check.
    """
    result = _assess_metric_filter(session, log_group_name, region, terms, spec_id, title, description)
    result.data_region = region
    return result


def _assess_metric_filter(
    session: boto3.Session,
    log_group_name: str,
    region: str | None,
    terms: list[str],
    spec_id: str,
    title: str,
    description: str,
) -> "RequirementResult":
    logs = session.client("logs", region_name=region)
    cloudwatch = session.client("cloudwatch", region_name=region)

    try:
        filters = []
        for page in logs.get_paginator("describe_metric_filters").paginate(logGroupName=log_group_name):
            filters.extend(page["metricFilters"])

        matching = [mf for mf in filters if not _missing_terms(mf.get("filterPattern", ""), terms)]
        if not matching:
            if filters:
                # The closest filter is the one missing the fewest terms.
                missing = min((_missing_terms(mf.get("filterPattern", ""), terms) for mf in filters), key=len)
            else:
                missing = list(terms)
            shown = ", ".join(_display_term(t) for t in missing)
            return make_result(
                spec_id, title, "AWS", Verdict.FAIL,
                f"No metric filter found for {description}. Log group '{log_group_name}' "
                + ("has no metric filters." if not filters else
                   f"has no filter containing every required term; missing: {shown}."),
                {"log_group": log_group_name, "filter_found": False, "missing_terms": missing},
            )

        alarms = []  # (alarm, metric name) pairs on the matching filters' metrics
        wanted = {
            (t["metricName"], t.get("metricNamespace", ""))
            for mf in matching for t in mf.get("metricTransformations", [])
        }
        # DescribeAlarms cannot filter by metric (the API has no such parameters):
        # list the region's metric alarms and keep those on a wanted metric.
        try:
            for page in cloudwatch.get_paginator("describe_alarms").paginate(AlarmTypes=["MetricAlarm"]):
                for alarm in page["MetricAlarms"]:
                    if (alarm.get("MetricName"), alarm.get("Namespace", "")) in wanted or (
                        (alarm.get("MetricName"), "") in wanted
                    ):
                        alarms.append(alarm)
        except ClientError as err:
            unread = [unread_label(err, region or "", "cloudwatch")]
            return make_result(
                spec_id, title, "AWS", Verdict.INCONCLUSIVE,
                f"Could not read the CloudWatch alarms for {description}" + unread_note(unread),
                {"unread": unread},
            )
        metric_desc = ", ".join(sorted(name for name, _ in wanted))

        if not alarms:
            return make_result(
                spec_id, title, "AWS", Verdict.FAIL,
                f"Metric filter found for {description} (metric: {metric_desc}), "
                f"but no CloudWatch alarm is configured for this metric.",
                {"metric_name": metric_desc, "alarm_found": False},
            )

        topics: list[tuple[dict, str]] = []
        for alarm in alarms:
            for action in alarm.get("AlarmActions", []):
                if ":sns:" in action:
                    topics.append((alarm, action))
        if not topics:
            return make_result(
                spec_id, title, "AWS", Verdict.FAIL,
                f"Metric filter and alarm found for {description}, "
                f"but no alarm has an SNS topic action configured.",
                {"metric_name": metric_desc, "alarm_name": alarms[0]["AlarmName"]},
            )

        unread: list[str] = []
        checked: set[str] = set()
        for alarm, topic_arn in topics:
            if topic_arn in checked:
                continue
            checked.add(topic_arn)
            try:
                sns = session.client("sns", region_name=topic_arn.split(":")[3] or region)
                subs = [
                    sub
                    for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
                    for sub in page["Subscriptions"]
                ]
            except ClientError as err:
                unread.append(unread_label(err, topic_arn, "sns"))
                continue
            active = [
                s for s in subs
                if s["SubscriptionArn"] != "PendingConfirmation" and "arn:aws:" in s.get("SubscriptionArn", "")
            ]
            if active:
                return make_result(
                    spec_id, title, "AWS", Verdict.PASS,
                    f"Metric filter, alarm, and SNS subscriber configured for {description}. "
                    f"Metric: {alarm.get('MetricName')}, Alarm: {alarm['AlarmName']}, "
                    f"SNS topic: {topic_arn} ({len(active)} active subscriber(s)).",
                    {
                        "metric_name": alarm.get("MetricName"),
                        "alarm_name": alarm["AlarmName"],
                        "sns_topic": topic_arn,
                        "subscribers": len(active),
                    },
                )
        if unread:
            return make_result(
                spec_id, title, "AWS", Verdict.INCONCLUSIVE,
                f"Could not read the SNS subscribers of the alarm topics for {description}"
                + unread_note(unread),
                {"metric_name": metric_desc, "unread": unread},
            )
        return make_result(
            spec_id, title, "AWS", Verdict.FAIL,
            f"Metric filter and alarm found for {description}, but no alarm topic "
            f"({', '.join(sorted(checked))}) has an active subscriber.",
            {"metric_name": metric_desc, "sns_topics": sorted(checked)},
        )

    except ClientError as err:
        unread = [unread_label(err, log_group_name, "logs")]
        return make_result(
            spec_id, title, "AWS", Verdict.INCONCLUSIVE,
            f"Could not read the metric filters, alarms or SNS topics for {description}" + unread_note(unread),
            {"unread": unread},
        )


def check_cloudtrail_s3_access_logging(session: boto3.Session) -> "RequirementResult":
    """ADA 3.4.1: Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket."""
    ct = session.client("cloudtrail")
    s3 = session.client("s3")
    try:
        trails = ct.describe_trails()["trailList"]
        if not trails:
            return make_result(
                "3.4.1",
                "Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket",
                "AWS",
                Verdict.FAIL,
                "No CloudTrail trails configured",
            )

        failing_buckets = []
        passing_buckets = []
        unread = []
        for trail in trails:
            bucket = trail.get("S3BucketName", "")
            if not bucket:
                continue
            try:
                logging_config = s3.get_bucket_logging(Bucket=bucket)
                if logging_config.get("LoggingEnabled"):
                    passing_buckets.append(bucket)
                else:
                    failing_buckets.append(bucket)
            except ClientError as err:
                unread.append(unread_label(err, bucket, "s3"))

        title = "Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket"
        return finding_result(
            "3.4.1", title, "AWS", failing_buckets, unread,
            fail_evidence=f"Access logging NOT enabled on CloudTrail S3 bucket(s): {', '.join(failing_buckets)}",
            pass_evidence=f"Access logging enabled on CloudTrail S3 bucket(s): {', '.join(passing_buckets)}",
            unread_what="the access logging setting of every CloudTrail S3 bucket",
            details={"passing_buckets": passing_buckets}, failing_key="failing_buckets")
    except ClientError as e:
        return make_result(
            "3.4.1",
            "Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket",
            "AWS",
            Verdict.INCONCLUSIVE,
            f"Error checking CloudTrail S3 bucket logging: {e}",
        )


# 3.9.x Metric filter checks - each uses the common helper.
#
# "terms" are what the guide's filter pattern for the requirement contains,
# normalized (see _normalize_pattern): every eventName it lists, plus the
# eventSource or other conditions it sets. A filter must contain every term.

def _event_terms(*names: str, source: str | None = None) -> list[str]:
    return ([f"eventSource={source}"] if source else []) + [f"eventName={n}" for n in names]


_METRIC_FILTER_CHECKS = {
    "3.9.1": {
        "title": "Ensure management console sign-in without MFA is monitored",
        "description": "console sign-in without MFA",
        "terms": ["eventName=ConsoleLogin", "additionalEventData.MFAUsed!=Yes"],
    },
    "3.9.2": {
        "title": "Ensure usage of 'root' account is monitored",
        "description": "root account usage",
        "terms": ["userIdentity.type=Root", "userIdentity.invokedByNOTEXISTS", "eventType!=AwsServiceEvent"],
    },
    "3.9.3": {
        "title": "Ensure IAM policy changes are monitored",
        "description": "IAM policy changes",
        "terms": _event_terms(
            "DeleteGroupPolicy", "DeleteRolePolicy", "DeleteUserPolicy", "PutGroupPolicy",
            "PutRolePolicy", "PutUserPolicy", "CreatePolicy", "DeletePolicy",
            "CreatePolicyVersion", "DeletePolicyVersion", "AttachRolePolicy", "DetachRolePolicy",
            "AttachUserPolicy", "DetachUserPolicy", "AttachGroupPolicy", "DetachGroupPolicy"),
    },
    "3.9.4": {
        "title": "Ensure CloudTrail configuration changes are monitored",
        "description": "CloudTrail configuration changes",
        "terms": _event_terms("CreateTrail", "UpdateTrail", "DeleteTrail", "StartLogging", "StopLogging"),
    },
    "3.9.5": {
        "title": "Ensure S3 bucket policy changes are monitored",
        "description": "S3 bucket policy changes",
        "terms": _event_terms(
            "PutBucketAcl", "PutBucketPolicy", "PutBucketCors", "PutBucketLifecycle",
            "PutBucketReplication", "DeleteBucketPolicy", "DeleteBucketCors",
            "DeleteBucketLifecycle", "DeleteBucketReplication", source="s3.amazonaws.com"),
    },
    "3.9.6": {
        "title": "Ensure changes to network gateways are monitored",
        "description": "network gateway changes",
        "terms": _event_terms(
            "CreateCustomerGateway", "DeleteCustomerGateway", "AttachInternetGateway",
            "CreateInternetGateway", "DeleteInternetGateway", "DetachInternetGateway"),
    },
    "3.9.7": {
        "title": "Ensure route table changes are monitored",
        "description": "route table changes",
        "terms": _event_terms(
            "CreateRoute", "CreateRouteTable", "ReplaceRoute", "ReplaceRouteTableAssociation",
            "DeleteRouteTable", "DeleteRoute", "DisassociateRouteTable"),
    },
    "3.9.8": {
        "title": "Ensure VPC changes are monitored",
        "description": "VPC changes",
        "terms": _event_terms(
            "CreateVpc", "DeleteVpc", "ModifyVpcAttribute", "AcceptVpcPeeringConnection",
            "CreateVpcPeeringConnection", "DeleteVpcPeeringConnection", "RejectVpcPeeringConnection",
            "AttachClassicLinkVpc", "DetachClassicLinkVpc", "DisableVpcClassicLink",
            "EnableVpcClassicLink"),
    },
    "3.9.9": {
        "title": "Ensure AWS Organizations changes are monitored",
        "description": "AWS Organizations changes",
        "terms": _event_terms(
            "AcceptHandshake", "AttachPolicy", "CreateAccount", "CreateOrganizationalUnit",
            "CreatePolicy", "DeclineHandshake", "DeleteOrganization", "DeleteOrganizationalUnit",
            "DeletePolicy", "DetachPolicy", "DisablePolicyType", "EnablePolicyType",
            "InviteAccountToOrganization", "LeaveOrganization", "MoveAccount",
            "RemoveAccountFromOrganization", "UpdatePolicy", "UpdateOrganizationalUnit",
            source="organizations.amazonaws.com"),
    },
    "3.9.12": {
        "title": "Ensure security group changes are monitored",
        "description": "security group changes",
        "terms": _event_terms(
            "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress",
            "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress",
            "CreateSecurityGroup", "DeleteSecurityGroup"),
    },
    "3.9.13": {
        "title": "Ensure Network Access Control Lists (NACL) changes are monitored",
        "description": "NACL changes",
        "terms": _event_terms(
            "CreateNetworkAcl", "CreateNetworkAclEntry", "DeleteNetworkAcl",
            "DeleteNetworkAclEntry", "ReplaceNetworkAclEntry", "ReplaceNetworkAclAssociation"),
    },
}


def _make_metric_filter_check(spec_id: str, config: dict):
    """Factory to create a check function for a specific 3.9.x requirement."""

    def check_fn(session: boto3.Session) -> "RequirementResult":
        def assess(trail: dict, log_group: str, region: str | None):
            return _check_metric_filter_and_alarm(
                session, log_group, region, config["terms"], spec_id, config["title"], config["description"]
            )

        return _across_trails(
            session, spec_id, config["title"], assess,
            f"the monitoring of {config['description']}",
            (Verdict.FAIL,
             f"No active multi-region CloudTrail found. Cannot verify monitoring for {config['description']}."),
            f"Multi-region CloudTrail exists but has no CloudWatch Logs integration. "
            f"Cannot verify monitoring for {config['description']}.",
        )

    check_fn.__doc__ = f"ADA {spec_id}: {config['title']}"
    return check_fn


# Generate the 11 metric filter check functions
check_console_signin_no_mfa = _make_metric_filter_check("3.9.1", _METRIC_FILTER_CHECKS["3.9.1"])
check_root_account_usage = _make_metric_filter_check("3.9.2", _METRIC_FILTER_CHECKS["3.9.2"])
check_iam_policy_changes = _make_metric_filter_check("3.9.3", _METRIC_FILTER_CHECKS["3.9.3"])
check_cloudtrail_config_changes = _make_metric_filter_check("3.9.4", _METRIC_FILTER_CHECKS["3.9.4"])
check_s3_policy_changes = _make_metric_filter_check("3.9.5", _METRIC_FILTER_CHECKS["3.9.5"])
check_network_gateway_changes = _make_metric_filter_check("3.9.6", _METRIC_FILTER_CHECKS["3.9.6"])
check_route_table_changes = _make_metric_filter_check("3.9.7", _METRIC_FILTER_CHECKS["3.9.7"])
check_vpc_changes = _make_metric_filter_check("3.9.8", _METRIC_FILTER_CHECKS["3.9.8"])
check_organizations_changes = _make_metric_filter_check("3.9.9", _METRIC_FILTER_CHECKS["3.9.9"])
check_security_group_changes = _make_metric_filter_check("3.9.12", _METRIC_FILTER_CHECKS["3.9.12"])
check_nacl_changes = _make_metric_filter_check("3.9.13", _METRIC_FILTER_CHECKS["3.9.13"])


def check_audit_log_retention(session: boto3.Session) -> "RequirementResult":
    """ADA 3.10.6: Ensure that audit logs are retained for a minimum of 90 days.

    Each active multi-region trail's log group is read in its own region, which
    is recorded as ``data_region``. The requirement holds if any one meets it.
    """
    title = "Ensure That Audit Logs are retained for a Minimum of 90 Days"

    def assess(trail: dict, log_group_name: str, region: str | None):
        def result(verdict: Verdict, evidence: str, details: dict | None = None):
            return make_result("3.10.6", title, "AWS", verdict, evidence, details, data_region=region)

        try:
            logs = session.client("logs", region_name=region)
            # the prefix match can return other groups, on any page: take the exact one
            pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=log_group_name)
            group = next((g for page in pages for g in page["logGroups"]
                          if g.get("logGroupName") == log_group_name), None)
        except ClientError as err:
            unread = [unread_label(err, log_group_name, "logs")]
            return result(Verdict.INCONCLUSIVE,
                          f"Could not read the retention of log group '{log_group_name}'" + unread_note(unread),
                          {"unread": unread})
        if group is None:
            return result(Verdict.FAIL, f"Log group '{log_group_name}' not found in {region}.")
        retention = group.get("retentionInDays")
        if retention is None:
            # None means "Never expire" which is valid
            return result(Verdict.PASS, f"Log group '{log_group_name}' retention is set to 'Never expire'.",
                          {"retentionInDays": "Never expire"})
        if retention >= 90:
            return result(Verdict.PASS, f"Log group '{log_group_name}' retention is {retention} days (>= 90).",
                          {"retentionInDays": retention})
        return result(Verdict.FAIL, f"Log group '{log_group_name}' retention is {retention} days (required >= 90).",
                      {"retentionInDays": retention})

    return _across_trails(
        session, "3.10.6", title, assess, "the audit log retention",
        (Verdict.INCONCLUSIVE, "No active multi-region CloudTrail found to determine audit log group."),
        "CloudTrail is not integrated with CloudWatch Logs; no log group to check retention.",
    )


def check_cloudtrail_all_regions(session: boto3.Session) -> "RequirementResult":
    """ADA 3.11.1: Ensure CloudTrail is enabled in all regions."""
    unread: list[str] = []
    trail = _find_multi_region_trail(session, unread)
    if not trail and unread:
        return make_result(
            "3.11.1",
            "Ensure CloudTrail is enabled in all regions",
            "AWS",
            Verdict.INCONCLUSIVE,
            "Could not read every multi-region CloudTrail, so cannot tell whether one is active"
            + unread_note(unread),
            {"unread": unread},
        )
    if trail:
        name = trail.get("Name", trail.get("TrailARN", "unknown"))
        return make_result(
            "3.11.1",
            "Ensure CloudTrail is enabled in all regions",
            "AWS",
            Verdict.PASS,
            f"Active multi-region CloudTrail found: {name}. "
            f"IsMultiRegionTrail=True, IsLogging=True, management events capture all read/write.",
            {"trail_name": name, "trail_arn": trail.get("TrailARN", "")},
        )
    else:
        return make_result(
            "3.11.1",
            "Ensure CloudTrail is enabled in all regions",
            "AWS",
            Verdict.FAIL,
            "No active multi-region CloudTrail with management event logging found.",
        )


def check_web_frontend_logging(session: boto3.Session) -> "RequirementResult":
    """ADA 3.11.18: Ensure all AWS-managed web front-end services have access logging enabled.

    CloudFront distributions are global (``DistributionConfig.Logging.Enabled``).
    In every enabled region: Application and Network Load Balancers
    (``access_logs.s3.enabled``; Gateway Load Balancers have no access logs and
    are skipped), REST API stages (``accessLogSettings.destinationArn``) and
    HTTP and WebSocket API stages (``AccessLogSettings.DestinationArn``). A
    resource whose settings could not be read is unread; the others are still
    assessed. An error listing one resource type makes only that type unread in
    the region (see ``assess_services``).
    """

    def _summary(kinds: str, none_found: str, checked: int, failing: list[str], unread: list[str]) -> str:
        lines = []
        if failing:
            lines.append(f"{kinds} without access logging: " + ", ".join(failing))
        if unread:
            lines.append("Could not read: " + "; ".join(unread))
        if not lines:
            lines.append(f"All {checked} {kinds} have access logging enabled" if checked else none_found)
        return "\n".join(lines)

    def _check_cloudfront(session: boto3.Session) -> RegionResult:
        cf = session.client("cloudfront")
        failing: list[str] = []
        unread: list[str] = []
        checked = 0
        for page in cf.get_paginator("list_distributions").paginate():
            for dist in page.get("DistributionList", {}).get("Items", []):
                checked += 1
                ref = dist.get("ARN") or dist["Id"]
                try:
                    config = cf.get_distribution(Id=dist["Id"])["Distribution"]["DistributionConfig"]
                except ClientError as err:
                    unread.append(unread_label(err, ref, "cloudfront"))
                    continue
                if not config.get("Logging", {}).get("Enabled", False):
                    failing.append(ref)
        summary = _summary("CloudFront distributions", "No CloudFront distributions found",
                           checked, failing, unread)
        return region_result(summary, checked, failing, unread)

    def _check_region(session: boto3.Session, region: str) -> RegionResult:
        failing: list[str] = []
        unread: list[str] = []
        counts = {"load_balancers": 0, "rest_api_stages": 0, "http_websocket_api_stages": 0}

        def load_balancers() -> None:
            elbv2 = session.client("elbv2", region_name=region)
            for page in elbv2.get_paginator("describe_load_balancers").paginate():
                for lb in page.get("LoadBalancers", []):
                    if lb.get("Type") == "gateway":
                        continue
                    counts["load_balancers"] += 1
                    arn = lb["LoadBalancerArn"]
                    try:
                        attrs = elbv2.describe_load_balancer_attributes(LoadBalancerArn=arn)["Attributes"]
                    except ClientError as err:
                        unread.append(unread_label(err, arn, "elbv2"))
                        continue
                    if not any(a.get("Key") == "access_logs.s3.enabled" and a.get("Value") == "true"
                               for a in attrs):
                        failing.append(arn)

        def rest_api_stages() -> None:
            rest = session.client("apigateway", region_name=region)
            for page in rest.get_paginator("get_rest_apis").paginate():
                for api in page.get("items", []):
                    api_arn = f"arn:aws:apigateway:{region}::/restapis/{api['id']}"
                    try:
                        stages = rest.get_stages(restApiId=api["id"]).get("item", [])
                    except ClientError as err:
                        unread.append(unread_label(err, api_arn, "apigateway"))
                        continue
                    for stage in stages:
                        counts["rest_api_stages"] += 1
                        if not stage.get("accessLogSettings", {}).get("destinationArn"):
                            failing.append(f"{api_arn}/stages/{stage['stageName']}")

        def http_websocket_api_stages() -> None:
            http = session.client("apigatewayv2", region_name=region)
            for page in http.get_paginator("get_apis").paginate():
                for api in page.get("Items", []):
                    api_arn = f"arn:aws:apigateway:{region}::/apis/{api['ApiId']}"
                    try:
                        stages = [stage for stage_page in http.get_paginator("get_stages").paginate(
                            ApiId=api["ApiId"]) for stage in stage_page.get("Items", [])]
                    except ClientError as err:
                        unread.append(unread_label(err, api_arn, "apigatewayv2"))
                        continue
                    for stage in stages:
                        counts["http_websocket_api_stages"] += 1
                        if not stage.get("AccessLogSettings", {}).get("DestinationArn"):
                            failing.append(f"{api_arn}/stages/{stage['StageName']}")

        assess_services([("elbv2", load_balancers), ("apigateway", rest_api_stages),
                         ("apigatewayv2", http_websocket_api_stages)], unread)
        checked = sum(counts.values())
        summary = _summary("ALB/NLB load balancers and API Gateway stages",
                           "No ALB/NLB load balancers or API Gateway stages found",
                           checked, failing, unread)
        return region_result(summary, checked, failing, unread, counts)

    return run_multi_region(
        session,
        "3.11.18",
        "Ensure all AWS-managed web front-end services have access logging enabled",
        "AWS",
        _check_region,
        global_check=_check_cloudfront,
    )
