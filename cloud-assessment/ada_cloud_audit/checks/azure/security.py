"""Azure Security checks for ADA Cloud assessment.

Covers 4 requirements:
Defender:
- 3.2.1: Notify severity High
- 3.3.1: All users with Owner role
- 3.3.2: Additional email addresses
- 3.7.1: Defender VM updates check
"""

from __future__ import annotations

from ada_cloud_audit.checks.base import make_result
from ada_cloud_audit.checks.azure.base import AzureSession
from ada_cloud_audit.models import RequirementResult, Verdict


# --- Defender checks ---

def check_notify_severity_high(session: AzureSession) -> RequirementResult:
    """ADA 3.2.1: Ensure Notify about alerts severity High is enabled."""
    try:
        from azure.mgmt.security import SecurityCenter

        client = SecurityCenter(session.credential, session.subscription_id)
        contacts = list(client.security_contacts.list())

        if not contacts:
            return make_result("3.2.1",
                "Ensure 'Notify about alerts with the following severity' is Set to 'High'",
                "Azure", Verdict.FAIL, "No security contacts configured")

        for contact in contacts:
            alert_notifs = getattr(contact, "alert_notifications", None)
            if alert_notifs:
                state = getattr(alert_notifs, "state", "")
                severity = getattr(alert_notifs, "minimal_severity", "")
                if state == "On" and severity in ("High", "Medium", "Low"):
                    return make_result("3.2.1",
                        "Ensure 'Notify about alerts with the following severity' is Set to 'High'",
                        "Azure", Verdict.PASS,
                        f"Alert notifications enabled with severity: {severity}")

        return make_result("3.2.1",
            "Ensure 'Notify about alerts with the following severity' is Set to 'High'",
            "Azure", Verdict.FAIL, "Alert severity notifications not properly configured")
    except Exception as e:
        return make_result("3.2.1",
            "Ensure 'Notify about alerts with the following severity' is Set to 'High'",
            "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_owner_role_notifications(session: AzureSession) -> RequirementResult:
    """ADA 3.3.1: Ensure 'All users with the following roles' is set to 'Owner'."""
    try:
        from azure.mgmt.security import SecurityCenter

        client = SecurityCenter(session.credential, session.subscription_id)
        contacts = list(client.security_contacts.list())

        for contact in contacts:
            notifs_by_role = getattr(contact, "notifications_by_role", None)
            if notifs_by_role:
                state = getattr(notifs_by_role, "state", "")
                roles = getattr(notifs_by_role, "roles", [])
                if state == "On" and "Owner" in [str(r) for r in roles]:
                    return make_result("3.3.1",
                        "Ensure That 'All users with the following roles' is set to 'Owner'",
                        "Azure", Verdict.PASS, "Owner role notifications enabled")

        return make_result("3.3.1",
            "Ensure That 'All users with the following roles' is set to 'Owner'",
            "Azure", Verdict.FAIL, "Owner role not configured for security notifications")
    except Exception as e:
        return make_result("3.3.1",
            "Ensure That 'All users with the following roles' is set to 'Owner'",
            "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_additional_email(session: AzureSession) -> RequirementResult:
    """ADA 3.3.2: Ensure additional email addresses are configured."""
    try:
        from azure.mgmt.security import SecurityCenter

        client = SecurityCenter(session.credential, session.subscription_id)
        contacts = list(client.security_contacts.list())

        for contact in contacts:
            emails = getattr(contact, "emails", "")
            if emails:
                return make_result("3.3.2",
                    "Ensure 'Additional email addresses' is Configured with a Security Contact Email",
                    "Azure", Verdict.PASS, f"Additional email configured: {emails}")

        return make_result("3.3.2",
            "Ensure 'Additional email addresses' is Configured with a Security Contact Email",
            "Azure", Verdict.FAIL, "No additional security contact email configured")
    except Exception as e:
        return make_result("3.3.2",
            "Ensure 'Additional email addresses' is Configured with a Security Contact Email",
            "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_defender_vm_updates(session: AzureSession) -> RequirementResult:
    """ADA 3.7.1: Ensure Defender is configured to check VM OS for updates."""
    try:
        from azure.mgmt.security import SecurityCenter

        client = SecurityCenter(session.credential, session.subscription_id)
        settings = list(client.auto_provisioning_settings.list())

        for setting in settings:
            if getattr(setting, "auto_provision", "") == "On":
                return make_result("3.7.1",
                    "Ensure Microsoft Defender for Cloud is configured to check VM operating systems for updates",
                    "Azure", Verdict.PASS, "Auto provisioning is enabled")

        return make_result("3.7.1",
            "Ensure Microsoft Defender for Cloud is configured to check VM operating systems for updates",
            "Azure", Verdict.FAIL, "Auto provisioning is not enabled")
    except Exception as e:
        return make_result("3.7.1",
            "Ensure Microsoft Defender for Cloud is configured to check VM operating systems for updates",
            "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")
