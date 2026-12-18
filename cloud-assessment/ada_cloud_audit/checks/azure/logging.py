"""Azure Logging and Monitoring checks for ADA Cloud assessment.

Covers 14 requirements:
- 3.11.4: Key Vault logging enabled
- 3.11.5-3.11.14: Activity Log Alerts (10 checks)
- 3.11.15: Diagnostic Setting for Subscription Activity Logs
- 3.11.17: Activity Log Alert for Service Health
- 3.11.19: Batch account diagnostics enabled
"""

from __future__ import annotations

from ada_cloud_audit.checks.base import finding_result, make_result, unread_label
from ada_cloud_audit.checks.azure.base import AzureSession
from ada_cloud_audit.models import RequirementResult, Verdict


def _check_activity_log_alert(session: AzureSession, spec_id: str, title: str,
                               operation_name: str) -> RequirementResult:
    """Common helper for Activity Log Alert checks."""
    try:
        from azure.mgmt.monitor import MonitorManagementClient

        client = MonitorManagementClient(session.credential, session.subscription_id)
        alerts = list(client.activity_log_alerts.list_by_subscription_id())

        for alert in alerts:
            if not getattr(alert, "enabled", True):
                continue
            condition = getattr(alert, "condition", None)
            if not condition:
                continue
            all_of = getattr(condition, "all_of", [])
            for cond in all_of:
                field = getattr(cond, "field", "")
                equals = getattr(cond, "equals", "")
                if field == "operationName" and equals == operation_name:
                    return make_result(spec_id, title, "Azure", Verdict.PASS,
                                     f"Activity Log Alert configured for {operation_name}")

        return make_result(spec_id, title, "Azure", Verdict.FAIL,
                         f"No Activity Log Alert found for {operation_name}")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE,
                         f"Error checking activity log alerts: {e}")


# Key Vault's AuditEvent log category, and the category groups that include it.
_AUDIT_EVENT = "auditevent"
_AUDIT_GROUPS = ("audit", "alllogs")


def _enables_audit_events(setting) -> bool:
    """True if the diagnostic setting's logs enable AuditEvent, directly or through a category group."""
    for log in getattr(setting, "logs", None) or []:  # a setting with only metrics has logs=None
        if getattr(log, "enabled", False) is not True:
            continue
        category = (getattr(log, "category", None) or "").lower()
        group = (getattr(log, "category_group", None) or "").lower()
        if category == _AUDIT_EVENT or group in _AUDIT_GROUPS:
            return True
    return False


def _key_vault_logging_problem(settings: list) -> str | None:
    """Why a vault's diagnostic settings don't meet 3.11.4, or None if one setting does.

    The guide asks for "Archive to a storage account" and the AuditEvent
    category on the same setting: ``storage_account_id`` set, and AuditEvent
    (or the ``audit`` or ``allLogs`` category group) enabled. Its "retention
    days 180 or as appropriate" is not checked: Azure has retired retention in
    diagnostic settings, so the setting no longer carries it.
    """
    if not settings:
        return "no diagnostic settings"
    to_storage = [s for s in settings if getattr(s, "storage_account_id", None)]
    if not to_storage:
        return "no diagnostic setting archives to a storage account"
    if not any(_enables_audit_events(s) for s in to_storage):
        return "no diagnostic setting to a storage account enables AuditEvent"
    return None


def check_key_vault_logging(session: AzureSession) -> RequirementResult:
    """ADA 3.11.4: Ensure logging for Azure Key Vault is enabled.

    ``vaults.list()`` returns ``TrackedResource`` objects; only their ``id`` and
    ``name`` are read. A vault complies if one of its diagnostic settings
    archives to a storage account and enables AuditEvent (see
    ``_key_vault_logging_problem``). A vault whose diagnostic settings could
    not be read is unread.
    """
    spec_id = "3.11.4"
    title = "Ensure that logging for Azure Key Vault is 'Enabled'"
    try:
        from azure.mgmt.monitor import MonitorManagementClient
        from azure.mgmt.keyvault import KeyVaultManagementClient

        kv_client = KeyVaultManagementClient(session.credential, session.subscription_id)
        monitor_client = MonitorManagementClient(session.credential, session.subscription_id)

        vaults = list(kv_client.vaults.list())
        if not vaults:
            return make_result(spec_id, title, "Azure", Verdict.PASS, "No Key Vaults found")

        non_compliant = []
        unread = []
        for vault in vaults:
            try:
                settings = list(monitor_client.diagnostic_settings.list(vault.id))
            except Exception as e:
                unread.append(unread_label(e, f"{vault.name}: diagnostic settings"))
                continue
            problem = _key_vault_logging_problem(settings)
            if problem:
                non_compliant.append(f"{vault.name} ({problem})")

        return finding_result(
            spec_id, title, "Azure", non_compliant, unread,
            fail_evidence="Key Vaults without AuditEvent logging archived to a storage account:\n"
            + "\n".join(non_compliant),
            pass_evidence=f"All {len(vaults)} Key Vaults have a diagnostic setting that archives "
            "AuditEvent logs to a storage account",
            unread_what="the diagnostic settings of every Key Vault")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


# Activity Log Alert checks (3.11.5 - 3.11.14)
_ACTIVITY_ALERT_CHECKS = {
    "3.11.5": ("Ensure that Activity Log Alert exists for Create Policy Assignment",
               "Microsoft.Authorization/policyAssignments/write"),
    "3.11.6": ("Ensure that Activity Log Alert exists for Delete Policy Assignment",
               "Microsoft.Authorization/policyAssignments/delete"),
    "3.11.7": ("Ensure that Activity Log Alert exists for Create or Update Network Security Group",
               "Microsoft.Network/networkSecurityGroups/write"),
    "3.11.8": ("Ensure that Activity Log Alert exists for Delete Network Security Group",
               "Microsoft.Network/networkSecurityGroups/delete"),
    "3.11.9": ("Ensure that Activity Log Alert exists for Create or Update Security Solution",
               "Microsoft.Security/securitySolutions/write"),
    "3.11.10": ("Ensure that Activity Log Alert exists for Delete Security Solution",
                "Microsoft.Security/securitySolutions/delete"),
    "3.11.11": ("Ensure that Activity Log Alert exists for Create or Update SQL Server Firewall Rule",
                "Microsoft.Sql/servers/firewallRules/write"),
    "3.11.12": ("Ensure that Activity Log Alert exists for Delete SQL Server Firewall Rule",
                "Microsoft.Sql/servers/firewallRules/delete"),
    "3.11.13": ("Ensure that Activity Log Alert exists for Create or Update Public IP Address rule",
                "Microsoft.Network/publicIPAddresses/write"),
    "3.11.14": ("Ensure that Activity Log Alert exists for Delete Public IP Address rule",
                "Microsoft.Network/publicIPAddresses/delete"),
}


def _make_alert_check(spec_id: str, title: str, operation_name: str):
    def check_fn(session: AzureSession) -> RequirementResult:
        return _check_activity_log_alert(session, spec_id, title, operation_name)
    check_fn.__doc__ = f"ADA {spec_id}: {title}"
    return check_fn


# Generate alert check functions
check_alert_create_policy = _make_alert_check("3.11.5", *_ACTIVITY_ALERT_CHECKS["3.11.5"])
check_alert_delete_policy = _make_alert_check("3.11.6", *_ACTIVITY_ALERT_CHECKS["3.11.6"])
check_alert_create_nsg = _make_alert_check("3.11.7", *_ACTIVITY_ALERT_CHECKS["3.11.7"])
check_alert_delete_nsg = _make_alert_check("3.11.8", *_ACTIVITY_ALERT_CHECKS["3.11.8"])
check_alert_create_security = _make_alert_check("3.11.9", *_ACTIVITY_ALERT_CHECKS["3.11.9"])
check_alert_delete_security = _make_alert_check("3.11.10", *_ACTIVITY_ALERT_CHECKS["3.11.10"])
check_alert_create_sql_fw = _make_alert_check("3.11.11", *_ACTIVITY_ALERT_CHECKS["3.11.11"])
check_alert_delete_sql_fw = _make_alert_check("3.11.12", *_ACTIVITY_ALERT_CHECKS["3.11.12"])
check_alert_create_public_ip = _make_alert_check("3.11.13", *_ACTIVITY_ALERT_CHECKS["3.11.13"])
check_alert_delete_public_ip = _make_alert_check("3.11.14", *_ACTIVITY_ALERT_CHECKS["3.11.14"])


# New v5 logging checks

def check_diagnostic_setting_exists(session: AzureSession) -> RequirementResult:
    """ADA 3.11.15: Ensure Diagnostic Setting exists for Subscription Activity Logs."""
    try:
        from azure.mgmt.monitor import MonitorManagementClient

        client = MonitorManagementClient(session.credential, session.subscription_id)
        sub_resource_id = f"/subscriptions/{session.subscription_id}"
        settings = list(client.diagnostic_settings.list(sub_resource_id))

        if settings:
            names = [s.name for s in settings]
            return make_result("3.11.15",
                "Ensure that a 'Diagnostic Setting' exists for Subscription Activity Logs",
                "Azure", Verdict.PASS,
                f"Diagnostic setting(s) found: {', '.join(names)}")
        return make_result("3.11.15",
            "Ensure that a 'Diagnostic Setting' exists for Subscription Activity Logs",
            "Azure", Verdict.FAIL,
            "No diagnostic settings configured for subscription activity logs")
    except Exception as e:
        return make_result("3.11.15",
            "Ensure that a 'Diagnostic Setting' exists for Subscription Activity Logs",
            "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_alert_service_health(session: AzureSession) -> RequirementResult:
    """ADA 3.11.17: Ensure Activity Log Alert exists for Service Health."""
    return _check_activity_log_alert(session, "3.11.17",
        "Ensure that an Activity Log Alert exists for Service Health",
        "Microsoft.Resourcehealth/healthevent/Activated/action")


def check_batch_diagnostics(session: AzureSession) -> RequirementResult:
    """ADA 3.11.19: Ensure diagnostic settings are enabled for Batch accounts."""
    spec_id = "3.11.19"
    title = "Ensure Diagnostics Logs Are Enabled for Batch Accounts"
    try:
        from azure.mgmt.batch import BatchManagementClient
        from azure.mgmt.monitor import MonitorManagementClient

        batch_client = BatchManagementClient(session.credential, session.subscription_id)
        monitor_client = MonitorManagementClient(session.credential, session.subscription_id)
        accounts = list(batch_client.batch_account.list())

        if not accounts:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No Batch accounts found")

        non_compliant = []
        for acct in accounts:
            settings = list(monitor_client.diagnostic_settings.list(acct.id))
            has_logging = any(
                any(getattr(log, "enabled", False)
                    for log in getattr(s, "logs", []))
                for s in settings
            )
            if not has_logging:
                non_compliant.append(acct.name)

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "Batch accounts without diagnostic settings:\n" +
                             "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(accounts)} Batch accounts have diagnostic settings enabled")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")
