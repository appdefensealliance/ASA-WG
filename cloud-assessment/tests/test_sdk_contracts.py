"""Contract tests against the real Azure management SDKs (no mocks, no network).

The unit tests mock every cloud client, so they cannot notice when a released
SDK drops an operation group the checks rely on.  These tests construct each
management client the Azure checks use and assert the operation groups exist.
They skip cleanly when the ``azure`` extra is not installed.
"""

from __future__ import annotations

import importlib

import pytest

pytest.importorskip("azure.mgmt.core")

# client class -> (module, operation groups used by checks/azure/*.py).
# Derived by parsing checks/azure/*.py: for every function, map each variable
# assigned from a *Client(...) / SecurityCenter(...) constructor to its class,
# then collect <var>.<group>.<attr> accesses.  Keep in sync when a check starts
# using a new client or operation group.
AZURE_CLIENT_GROUPS = {
    "AuthorizationManagementClient": (
        "azure.mgmt.authorization",
        ["role_assignments", "role_definitions"],
    ),
    "AzureDatabricksManagementClient": ("azure.mgmt.databricks", ["workspaces"]),
    "BatchManagementClient": ("azure.mgmt.batch", ["batch_account"]),
    "ComputeManagementClient": (
        "azure.mgmt.compute",
        ["disks", "virtual_machine_extensions", "virtual_machines"],
    ),
    "ContainerInstanceManagementClient": ("azure.mgmt.containerinstance", ["container_groups"]),
    "CosmosDBManagementClient": ("azure.mgmt.cosmosdb", ["database_accounts"]),
    "DataFactoryManagementClient": ("azure.mgmt.datafactory", ["factories"]),
    "KeyVaultManagementClient": ("azure.mgmt.keyvault", ["vaults"]),
    "ManagementLockClient": ("azure.mgmt.resource.locks", ["management_locks"]),
    "MonitorManagementClient": (
        "azure.mgmt.monitor",
        ["activity_log_alerts", "diagnostic_settings"],
    ),
    "MySQLManagementClient": (
        "azure.mgmt.rdbms.mysql_flexibleservers",
        ["configurations", "servers"],
    ),
    "NetworkManagementClient": (
        "azure.mgmt.network",
        [
            "application_gateways",
            "network_security_groups",
            "public_ip_addresses",
            "subnets",
            "virtual_networks",
        ],
    ),
    "PostgreSQLManagementClient": (
        "azure.mgmt.rdbms.postgresql_flexibleservers",
        ["configurations", "servers"],
    ),
    "RedisManagementClient": ("azure.mgmt.redis", ["redis"]),
    "SecurityCenter": ("azure.mgmt.security", ["auto_provisioning_settings", "security_contacts"]),
    "SqlManagementClient": (
        "azure.mgmt.sql",
        [
            "databases",
            "firewall_rules",
            "server_azure_ad_administrators",
            "server_blob_auditing_policies",
            "servers",
            "transparent_data_encryptions",
        ],
    ),
    "StorageManagementClient": (
        "azure.mgmt.storage",
        ["blob_services", "file_services", "storage_accounts"],
    ),
    "WebSiteManagementClient": ("azure.mgmt.web", ["app_service_environments", "web_apps"]),
}


class _DummyCredential:
    def get_token(self, *scopes, **kwargs):  # pragma: no cover - never called
        raise AssertionError("contract tests must not make network calls")


@pytest.mark.parametrize("client_name", sorted(AZURE_CLIENT_GROUPS))
def test_azure_client_has_operation_groups(client_name):
    module_name, groups = AZURE_CLIENT_GROUPS[client_name]
    module = importlib.import_module(module_name)
    client_cls = getattr(module, client_name)
    client = client_cls(_DummyCredential(), "00000000-0000-0000-0000-000000000000")
    missing = [g for g in groups if not hasattr(client, g)]
    assert not missing, f"{client_name} lacks operation groups used by checks: {missing}"


def test_lock_client_import_path_matches_storage_check():
    from azure.mgmt.resource.locks import ManagementLockClient  # noqa: F401

    from ada_cloud_audit.checks.azure import storage

    with open(storage.__file__, encoding="utf-8") as fh:
        source = fh.read()
    assert "from azure.mgmt.resource.locks import ManagementLockClient" in source


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Known gap: azure-mgmt-rdbms (all releases >=10) has no MySQL flexible-server "
        "azure_ad_administrators operation group, so check 6.3.8 reports every server "
        "as 'unable to check'. Remove this xfail when the check is reworked."
    ),
)
def test_mysql_flexible_server_has_azure_ad_administrators():
    from azure.mgmt.rdbms.mysql_flexibleservers import MySQLManagementClient

    client = MySQLManagementClient(_DummyCredential(), "00000000-0000-0000-0000-000000000000")
    assert hasattr(client, "azure_ad_administrators")
