"""Tests for Azure Logging checks."""

from unittest.mock import MagicMock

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


def _settings(vault, *, logs=None, metrics=None):
    properties = {"storageAccountId": "/subscriptions/x/resourceGroups/rg/providers/"
                                      "Microsoft.Storage/storageAccounts/audit"}
    if logs is not None:
        properties["logs"] = logs
    if metrics is not None:
        properties["metrics"] = metrics
    return {"value": [{"id": vault["id"] + "/providers/microsoft.insights/diagnosticSettings/diag",
                       "name": "diag", "properties": properties}]}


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
