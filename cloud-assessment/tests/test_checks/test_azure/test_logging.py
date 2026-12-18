"""Tests for Azure Logging checks."""

from unittest.mock import MagicMock

import pytest

from ada_cloud_audit.checks.azure.logging import (
    check_key_vault_logging,
    check_alert_create_policy,
    check_alert_delete_policy,
    check_alert_create_nsg,
    check_diagnostic_setting_exists,
    check_alert_service_health,
)
from ada_cloud_audit.models import Verdict


def _mock_activity_alert(operation_name, enabled=True):
    alert = MagicMock()
    alert.enabled = enabled
    cond = MagicMock()
    field_cond = MagicMock()
    field_cond.field = "operationName"
    field_cond.equals = operation_name
    cond.all_of = [field_cond]
    alert.condition = cond
    return alert


def test_alert_create_policy_pass(azure_session, mock_azure_modules):
    mock_monitor = mock_azure_modules["azure.mgmt.monitor"]
    mock_client = MagicMock()
    mock_monitor.MonitorManagementClient.return_value = mock_client

    alert = _mock_activity_alert("Microsoft.Authorization/policyAssignments/write")
    mock_client.activity_log_alerts.list_by_subscription_id.return_value = [alert]

    result = check_alert_create_policy(azure_session)
    assert result.spec_id == "3.11.5"
    assert result.verdict == Verdict.PASS


def test_alert_create_policy_fail(azure_session, mock_azure_modules):
    mock_monitor = mock_azure_modules["azure.mgmt.monitor"]
    mock_client = MagicMock()
    mock_monitor.MonitorManagementClient.return_value = mock_client
    mock_client.activity_log_alerts.list_by_subscription_id.return_value = []

    result = check_alert_create_policy(azure_session)
    assert result.verdict == Verdict.FAIL


def test_alert_delete_policy_pass(azure_session, mock_azure_modules):
    mock_monitor = mock_azure_modules["azure.mgmt.monitor"]
    mock_client = MagicMock()
    mock_monitor.MonitorManagementClient.return_value = mock_client

    alert = _mock_activity_alert("Microsoft.Authorization/policyAssignments/delete")
    mock_client.activity_log_alerts.list_by_subscription_id.return_value = [alert]

    result = check_alert_delete_policy(azure_session)
    assert result.spec_id == "3.11.6"
    assert result.verdict == Verdict.PASS


def test_alert_create_nsg_fail(azure_session, mock_azure_modules):
    mock_monitor = mock_azure_modules["azure.mgmt.monitor"]
    mock_client = MagicMock()
    mock_monitor.MonitorManagementClient.return_value = mock_client

    # Alert exists but for wrong operation
    alert = _mock_activity_alert("Microsoft.Authorization/policyAssignments/write")
    mock_client.activity_log_alerts.list_by_subscription_id.return_value = [alert]

    result = check_alert_create_nsg(azure_session)
    assert result.spec_id == "3.11.7"
    assert result.verdict == Verdict.FAIL


def test_diagnostic_setting_pass(azure_session, mock_azure_modules):
    mock_monitor = mock_azure_modules["azure.mgmt.monitor"]
    mock_client = MagicMock()
    mock_monitor.MonitorManagementClient.return_value = mock_client

    setting = MagicMock()
    setting.name = "activity-log-export"
    mock_client.diagnostic_settings.list.return_value = [setting]

    result = check_diagnostic_setting_exists(azure_session)
    assert result.spec_id == "3.11.15"
    assert result.verdict == Verdict.PASS


def test_diagnostic_setting_fail(azure_session, mock_azure_modules):
    mock_monitor = mock_azure_modules["azure.mgmt.monitor"]
    mock_client = MagicMock()
    mock_monitor.MonitorManagementClient.return_value = mock_client
    mock_client.diagnostic_settings.list.return_value = []

    result = check_diagnostic_setting_exists(azure_session)
    assert result.verdict == Verdict.FAIL


def test_key_vault_logging_no_vaults(azure_session, mock_azure_modules):
    mock_kv = mock_azure_modules["azure.mgmt.keyvault"]
    mock_monitor = mock_azure_modules["azure.mgmt.monitor"]
    mock_kv_client = MagicMock()
    mock_mon_client = MagicMock()
    mock_kv.KeyVaultManagementClient.return_value = mock_kv_client
    mock_monitor.MonitorManagementClient.return_value = mock_mon_client
    mock_kv_client.vaults.list.return_value = []

    result = check_key_vault_logging(azure_session)
    assert result.spec_id == "3.11.4"
    assert result.verdict == Verdict.PASS


# --- 3.11.4 with the real Key Vault and Monitor clients and models ---------------------
# vaults.list() returns TrackedResource objects (id, name, type, location; no properties),
# and a diagnostic setting with only metrics has logs=None.

import azure.mgmt.monitor.v2021_05_01_preview  # noqa: E402,F401  (imported lazily; load before the module mocks)
from azure.mgmt.keyvault import KeyVaultManagementClient as RealKeyVaultClient  # noqa: E402
from azure.mgmt.monitor import MonitorManagementClient as RealMonitorClient  # noqa: E402

from tests import azure_fakes  # noqa: E402

_VAULTS = f"/subscriptions/{azure_fakes.SUBSCRIPTION}/resources"


def _vault(name):
    return {"id": f"/subscriptions/{azure_fakes.SUBSCRIPTION}/resourceGroups/rg/providers/"
                  f"Microsoft.KeyVault/vaults/{name}",
            "name": name, "type": "Microsoft.KeyVault/vaults", "location": "eastus"}


def _setting(vault, name="diag", *, logs=None, metrics=None, storage=True, workspace=False):
    """One diagnostic setting as Azure Monitor returns it (archive to storage unless storage=False)."""
    properties = {}
    if storage:
        properties["storageAccountId"] = ("/subscriptions/x/resourceGroups/rg/providers/"
                                          "Microsoft.Storage/storageAccounts/audit")
    if workspace:
        properties["workspaceId"] = ("/subscriptions/x/resourceGroups/rg/providers/"
                                     "Microsoft.OperationalInsights/workspaces/logs")
    if logs is not None:
        properties["logs"] = logs
    if metrics is not None:
        properties["metrics"] = metrics
    return {"id": vault["id"] + f"/providers/microsoft.insights/diagnosticSettings/{name}",
            "name": name, "properties": properties}


def _settings(vault, **kw):
    return {"value": [_setting(vault, **kw)]}


AUDIT_EVENT = [{"category": "AuditEvent", "enabled": True}]


def _install_kv(mock_azure_modules, vaults, settings):
    routes = [(_VAULTS, {"value": vaults})]
    routes += [(v["id"] + "/providers/Microsoft.Insights/diagnosticSettings", answer)
               for v, answer in zip(vaults, settings)]
    transport = azure_fakes.FakeTransport(routes)
    kv = azure_fakes.client(RealKeyVaultClient, transport)
    monitor = azure_fakes.client(RealMonitorClient, transport)
    mock_azure_modules["azure.mgmt.keyvault"].KeyVaultManagementClient = lambda cred, sub: kv
    mock_azure_modules["azure.mgmt.monitor"].MonitorManagementClient = lambda cred, sub: monitor
    return transport


def test_key_vault_logging_reads_tracked_resources(azure_session, mock_azure_modules):
    vault = _vault("kv1")
    _install_kv(mock_azure_modules, [vault],
                [_settings(vault, logs=[{"category": "AuditEvent", "enabled": True}])])
    result = check_key_vault_logging(azure_session)
    assert result.verdict == Verdict.PASS, result.evidence


def test_key_vault_logging_metrics_only_setting_fails(azure_session, mock_azure_modules):
    vault = _vault("kv1")
    _install_kv(mock_azure_modules, [vault],
                [_settings(vault, metrics=[{"category": "AllMetrics", "enabled": True}])])
    result = check_key_vault_logging(azure_session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "kv1" in result.evidence


def test_key_vault_logging_unreadable_vault_is_named_and_failure_elsewhere_stands(
        azure_session, mock_azure_modules):
    locked, plain = _vault("locked"), _vault("plain")
    _install_kv(mock_azure_modules, [locked, plain], [403, {"value": []}])
    result = check_key_vault_logging(azure_session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "plain" in result.evidence
    assert any("locked" in entry for entry in result.details["unread"])


# --- 3.11.4: archive to a storage account and the AuditEvent category ------------------

def test_key_vault_logging_fakes_return_real_monitor_models(mock_azure_modules):
    from azure.mgmt.monitor.v2021_05_01_preview.models import DiagnosticSettingsResource, LogSettings

    vault = _vault("kv1")
    transport = azure_fakes.FakeTransport(
        [(vault["id"] + "/providers/Microsoft.Insights/diagnosticSettings", _settings(vault, logs=AUDIT_EVENT))])
    [setting] = list(azure_fakes.client(RealMonitorClient, transport).diagnostic_settings.list(vault["id"]))
    assert isinstance(setting, DiagnosticSettingsResource)
    assert all(isinstance(log, LogSettings) for log in setting.logs)
    assert setting.storage_account_id and setting.logs[0].category == "AuditEvent"


@pytest.mark.parametrize("logs", [
    AUDIT_EVENT,
    [{"categoryGroup": "audit", "enabled": True}],
    [{"categoryGroup": "allLogs", "enabled": True}],
], ids=["AuditEvent", "audit-group", "allLogs-group"])
def test_key_vault_logging_storage_and_audit_events_pass(azure_session, mock_azure_modules, logs):
    vault = _vault("kv1")
    _install_kv(mock_azure_modules, [vault], [_settings(vault, logs=logs)])
    result = check_key_vault_logging(azure_session)
    assert result.verdict == Verdict.PASS, result.evidence


def test_key_vault_logging_audit_events_only_to_log_analytics_fails(azure_session, mock_azure_modules):
    vault = _vault("kv1")
    _install_kv(mock_azure_modules, [vault], [_settings(vault, logs=AUDIT_EVENT, storage=False, workspace=True)])
    result = check_key_vault_logging(azure_session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "kv1 (no diagnostic setting archives to a storage account)" in result.evidence


@pytest.mark.parametrize("setting", [
    {"metrics": [{"category": "AllMetrics", "enabled": True}]},
    {"logs": [{"category": "AzurePolicyEvaluationDetails", "enabled": True}]},
    {"logs": [{"category": "AuditEvent", "enabled": False}]},
], ids=["metrics-only", "other-category", "AuditEvent-disabled"])
def test_key_vault_logging_storage_without_audit_events_fails(azure_session, mock_azure_modules, setting):
    vault = _vault("kv1")
    _install_kv(mock_azure_modules, [vault], [_settings(vault, **setting)])
    result = check_key_vault_logging(azure_session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "kv1 (no diagnostic setting to a storage account enables AuditEvent)" in result.evidence


def test_key_vault_logging_needs_both_in_one_setting(azure_session, mock_azure_modules):
    """Storage on one setting and AuditEvent on another (to Log Analytics) is not compliant."""
    vault = _vault("kv1")
    _install_kv(mock_azure_modules, [vault], [{"value": [
        _setting(vault, "to-storage", logs=[{"category": "AzurePolicyEvaluationDetails", "enabled": True}]),
        _setting(vault, "to-workspace", logs=AUDIT_EVENT, storage=False, workspace=True),
    ]}])
    result = check_key_vault_logging(azure_session)
    assert result.verdict == Verdict.FAIL, result.evidence


def test_key_vault_logging_no_diagnostic_setting_fails(azure_session, mock_azure_modules):
    vault = _vault("kv1")
    _install_kv(mock_azure_modules, [vault], [{"value": []}])
    result = check_key_vault_logging(azure_session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "kv1 (no diagnostic settings)" in result.evidence


def test_key_vault_logging_unread_settings_is_inconclusive(azure_session, mock_azure_modules):
    vault = _vault("locked")
    _install_kv(mock_azure_modules, [vault], [403])
    result = check_key_vault_logging(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE, result.evidence
    assert any("locked" in entry for entry in result.details["unread"])
