"""SDK call-signature contract test for the GCP and Azure checks (no network, no mocks).

The check unit tests mock every client with MagicMock, which accepts any method
and keyword: GCP 2.7.6 called ``KeyManagementServiceClient.get_iam_policy``
with a keyword the installed library rejects, and the swallowed TypeError went
unnoticed.  ``sdk_call_scanner`` follows each SDK object the checks create and
checks every call on it against the installed SDK (see its docstring for how
receivers are resolved).  Each resolved call is one case below.

A call the scanner can't resolve is not failed, but must be listed in
``REVIEWED_UNRESOLVED`` with the reason it was accepted.
"""

from __future__ import annotations

import importlib
from collections import Counter

import pytest

pytest.importorskip("azure.mgmt.core")
pytest.importorskip("msgraph")
pytest.importorskip("google.cloud.kms_v1")
pytest.importorskip("googleapiclient.discovery")

from tests.sdk_call_scanner import Scanner, scan_checks  # noqa: E402
from tests.test_sdk_contracts import AZURE_CLIENT_GROUPS, _DummyCredential  # noqa: E402

RESULT = scan_checks(_DummyCredential)

# Calls the installed SDKs reject.  Each is a strict xfail: fixing the call turns
# its case into an XPASS failure until the entry is removed.
_GRAPH_GET = (
    "msgraph request builders are async: get() returns a coroutine, which has no "
    "result(); the AttributeError makes the check INC on every run")
_ADAPTER_CALL = (
    "kiota send_primitive_async(request_info, response_type, error_map) requires "
    "error_map; called with two arguments it raises TypeError, so the check is INC on every run")
_ADAPTER_RESULT = (
    "send_primitive_async is async: its coroutine has no result() (not reached today, "
    "because the call itself raises TypeError)")

KNOWN_MISMATCHES = {
    "gcp/logging.py::check_audit_logging::iam_policy_pb2.GetPolicyOptions(...)": (
        "3.9.10: GetPolicyOptions is in google.iam.v1.options_pb2, not iam_policy_pb2; "
        "the AttributeError makes the check INC on every run"),
    "gcp/logging.py::check_dns_logging::dns_client.list_policies()": (
        "3.9.11: google.cloud.dns.Client has no list_policies (the library has no DNS "
        "server policies); the AttributeError makes the check INC on every run"),
    # Azure identity checks that use Microsoft Graph
    "azure/identity.py::check_user_consent::"
    "client.policies.authorization_policy.get().result()": _GRAPH_GET,
    "azure/identity.py::check_register_apps::"
    "client.policies.authorization_policy.get().result()": _GRAPH_GET,
    "azure/identity.py::check_restrict_tenant_creation::"
    "client.policies.authorization_policy.get().result()": _GRAPH_GET,
    "azure/identity.py::check_guest_access_restrictions::"
    "client.policies.authorization_policy.get().result()": _GRAPH_GET,
    "azure/identity.py::check_security_defaults::"
    "client.policies.identity_security_defaults_enforcement_policy.get().result()": _GRAPH_GET,
    "azure/identity.py::check_bad_password_list::adapter.send_primitive_async(...)": _ADAPTER_CALL,
    "azure/identity.py::check_bad_password_list::"
    "adapter.send_primitive_async(...).result()": _ADAPTER_RESULT,
    "azure/identity.py::check_guest_users_reviewed::adapter.send_primitive_async(...)": _ADAPTER_CALL,
    "azure/identity.py::check_guest_users_reviewed::"
    "adapter.send_primitive_async(...).result()": _ADAPTER_RESULT,
    "azure/identity.py::check_disabled_accounts_permissions.get_pages::"
    "adapter.send_primitive_async(...)": _ADAPTER_CALL,
    "azure/identity.py::check_disabled_accounts_permissions.get_pages::"
    "adapter.send_primitive_async(...).result()": _ADAPTER_RESULT,
    "azure/identity.py::check_tenant_creator_role::client.directory_roles.get().result()": _GRAPH_GET,
    "azure/identity.py::check_tenant_creator_role::"
    "client.directory_roles.by_directory_role_id(...).members.get().result()": _GRAPH_GET,
    "azure/identity.py::check_notify_admin_password_reset::"
    "adapter.send_primitive_async(...)": _ADAPTER_CALL,
    "azure/identity.py::check_notify_admin_password_reset::"
    "adapter.send_primitive_async(...).result()": _ADAPTER_RESULT,
    "azure/identity.py::check_notify_admin_password_reset::"
    "adapter.send_primitive_async(...)#2": _ADAPTER_CALL,
    "azure/identity.py::check_notify_admin_password_reset::"
    "adapter.send_primitive_async(...).result()#2": _ADAPTER_RESULT,
    "azure/identity.py::check_restrict_admin_portal::"
    "client.policies.authorization_policy.get().result()": _GRAPH_GET,
    "azure/identity.py::check_restrict_admin_portal::adapter.send_primitive_async(...)": _ADAPTER_CALL,
    "azure/identity.py::check_restrict_admin_portal::"
    "adapter.send_primitive_async(...).result()": _ADAPTER_RESULT,
    "azure/identity.py::check_admin_accounts_cloud_only::"
    "client.directory_roles.get().result()": _GRAPH_GET,
    "azure/identity.py::check_admin_accounts_cloud_only::"
    "client.directory_roles.by_directory_role_id(...).members.get().result()": _GRAPH_GET,
    "azure/identity.py::check_privileged_role_assignments_reviewed::"
    "client.directory_roles.get().result()": _GRAPH_GET,
    "azure/identity.py::check_privileged_role_assignments_reviewed::"
    "client.directory_roles.by_directory_role_id(...).members.get().result()": _GRAPH_GET,
    "azure/identity.py::check_fewer_than_five_global_admins::"
    "client.directory_roles.get().result()": _GRAPH_GET,
    "azure/identity.py::check_fewer_than_five_global_admins::"
    "client.directory_roles.by_directory_role_id(...).members.get().result()": _GRAPH_GET,
    "azure/identity.py::check_reconfirm_auth_info::adapter.send_primitive_async(...)": _ADAPTER_CALL,
    "azure/identity.py::check_reconfirm_auth_info::"
    "adapter.send_primitive_async(...).result()": _ADAPTER_RESULT,
    "azure/identity.py::check_reconfirm_auth_info::adapter.send_primitive_async(...)#2": _ADAPTER_CALL,
    "azure/identity.py::check_reconfirm_auth_info::"
    "adapter.send_primitive_async(...).result()#2": _ADAPTER_RESULT,
    "azure/identity.py::check_reset_methods::adapter.send_primitive_async(...)": _ADAPTER_CALL,
    "azure/identity.py::check_reset_methods::"
    "adapter.send_primitive_async(...).result()": _ADAPTER_RESULT,
    "azure/identity.py::check_mfa_register_devices::adapter.send_primitive_async(...)": _ADAPTER_CALL,
    "azure/identity.py::check_mfa_register_devices::"
    "adapter.send_primitive_async(...).result()": _ADAPTER_RESULT,
    # _get_conditional_access_policies serves 2.14.3, 2.14.4 and 2.14.8
    "azure/identity.py::_get_conditional_access_policies::"
    "adapter.send_primitive_async(...)": _ADAPTER_CALL,
    "azure/identity.py::_get_conditional_access_policies::"
    "adapter.send_primitive_async(...).result()": _ADAPTER_RESULT,
    "azure/identity.py::check_mfa_remember_disabled::adapter.send_primitive_async(...)": _ADAPTER_CALL,
    "azure/identity.py::check_mfa_remember_disabled::"
    "adapter.send_primitive_async(...).result()": _ADAPTER_RESULT,
    "azure/identity.py::check_notify_password_resets::adapter.send_primitive_async(...)": _ADAPTER_CALL,
    "azure/identity.py::check_notify_password_resets::"
    "adapter.send_primitive_async(...).result()": _ADAPTER_RESULT,
}

# Calls on SDK values the scanner can't type, each with the reason it was accepted.
REVIEWED_UNRESOLVED: dict[str, str] = {}


def _counts() -> str:
    by = Counter((r.provider, r.status) for r in RESULT.records)
    lines = []
    for provider in ("gcp", "azure"):
        ok, bad, unresolved = (by[provider, s] for s in ("ok", "mismatch", "unresolved"))
        lines.append(
            f"{provider}: {ok + bad + unresolved} SDK calls, {ok + bad} resolved "
            f"({bad} mismatches), {unresolved} unresolved; "
            f"{RESULT.data_calls[provider]} calls on returned data not counted")
    return "\n".join(lines)


def _cases():
    for record in RESULT.records:
        if record.status == "unresolved":
            continue
        marks = ()
        if record.key in KNOWN_MISMATCHES:
            marks = pytest.mark.xfail(strict=True, reason=KNOWN_MISMATCHES[record.key])
        yield pytest.param(record, id=record.key, marks=marks)


@pytest.mark.parametrize("record", list(_cases()))
def test_sdk_call_matches_installed_sdk(record):
    assert record.status == "ok", f"{record.path}:{record.line}: {record.problem}"


def test_known_mismatches_name_current_calls():
    resolved = {r.key for r in RESULT.records if r.status != "unresolved"}
    stale = sorted(set(KNOWN_MISMATCHES) - resolved)
    assert not stale, f"KNOWN_MISMATCHES entries with no matching call: {stale}"


def test_unresolved_calls_are_reviewed():
    found = {r.key: f"{r.path}:{r.line}: {r.problem}" for r in RESULT.records
             if r.status == "unresolved"}
    print(_counts())
    for key in sorted(found):
        print("unresolved:", found[key])
    new = sorted(set(found) - set(REVIEWED_UNRESOLVED))
    stale = sorted(set(REVIEWED_UNRESOLVED) - set(found))
    assert not new, "unresolved SDK calls to review:\n" + "\n".join(found[k] for k in new)
    assert not stale, f"REVIEWED_UNRESOLVED entries no longer unresolved: {stale}"


def test_check_sdk_imports_resolve():
    assert not RESULT.import_problems


def test_azure_client_groups_table_matches_checks():
    """``AZURE_CLIENT_GROUPS`` in test_sdk_contracts lists exactly the groups the checks use."""
    table = {}
    for name, (module, groups) in AZURE_CLIENT_GROUPS.items():
        cls = getattr(importlib.import_module(module), name.rsplit(".", 1)[-1])
        table[f"{cls.__module__}.{cls.__name__}"] = sorted(groups)
    used = {f"{cls.__module__}.{cls.__name__}": sorted(groups)
            for cls, groups in RESULT.azure_groups.items()}
    assert used == table


@pytest.mark.parametrize("target", [
    "KeyManagementServiceClient.get_iam_policy",  # GAPIC client method
    "google.cloud.asset_v1.SearchAllResourcesRequest",  # proto-plus request message
    "Bucket.get_iam_policy",  # element of storage.Client.list_buckets()
    "googleapiclient iam v1.projects.serviceAccounts.keys: list",  # discovery method
    "googleapiclient sqladmin v1beta4.instances: list_next",  # discovery paging
    "ConfigurationsOperations.get",  # Azure operation group method
    "KeyClient.list_properties_of_keys",  # Azure data-plane client
    "MembersRequestBuilder.get",  # Graph request-builder chain
    "GraphRequestAdapter.send_primitive_async",  # Graph request adapter
])
def test_scanner_resolves_each_receiver_pattern(target):
    """The checks' own calls exercise every resolution path, so none can pass vacuously."""
    assert target in {r.target for r in RESULT.records if r.status != "unresolved"}


# --- the scanner flags the mistakes it exists to catch ---------------------------------

_KMS = """
from google.cloud import kms_v1
def check(session):
    client = kms_v1.KeyManagementServiceClient(credentials=session.credentials)
    client.{call}
"""
_IAM = """
from googleapiclient import discovery
def check(session):
    service = discovery.build("iam", "v1", credentials=session.credentials)
    service.projects().serviceAccounts().keys().list({call}).execute()
"""
_PG = """
from azure.mgmt.rdbms.postgresql_flexibleservers import PostgreSQLManagementClient
def check(session):
    client = PostgreSQLManagementClient(session.credential, session.subscription_id)
    {call}
"""
_GRAPH = """
from msgraph import GraphServiceClient
def check(session):
    client = GraphServiceClient(session.credential)
    {call}
"""
_STORAGE = """
from google.cloud import storage
def check(session):
    client = storage.Client(project=session.project_id, credentials=session.credentials)
    for bucket in client.list_buckets():
        {call}
"""


@pytest.mark.parametrize("template, call, text, status", [
    # GCP 2.7.6 before 152ddff: get_iam_policy is an IAM mixin with no flattened fields
    (_KMS, "get_iam_policy(resource=name)", "client.get_iam_policy(...)", "mismatch"),
    (_KMS, 'get_iam_policy(request={"resource": name})', "client.get_iam_policy(...)", "ok"),
    (_KMS, 'get_iam_policy(request={"resorce": name})', "client.get_iam_policy(...)", "mismatch"),
    (_KMS, 'list_key_rings({"parent": p})', "client.list_key_rings(...)", "ok"),
    (_KMS, 'list_key_rings({"parnt": p})', "client.list_key_rings(...)", "mismatch"),
    (_KMS, 'list_key_rings(request={"parent": p}, parent=p)', "client.list_key_rings(...)", "mismatch"),
    (_KMS, "list_key_rings(p)", "client.list_key_rings(...)", "ok"),
    (_KMS, "list_key_rings(p, p)", "client.list_key_rings(...)", "mismatch"),
    (_IAM, 'name=sa, keyTypes=["USER_MANAGED"]', "service.projects().serviceAccounts().keys().list(...)", "ok"),
    (_IAM, 'name=sa, keyType=["USER_MANAGED"]', "service.projects().serviceAccounts().keys().list(...)", "mismatch"),
    (_IAM, 'keyTypes=["USER_MANAGED"]', "service.projects().serviceAccounts().keys().list(...)", "mismatch"),
    (_IAM, 'name=sa, keyTypes=["USER"]', "service.projects().serviceAccounts().keys().list(...)", "mismatch"),
    (_PG, "client.configurations.get(rg, server, name)", "client.configurations.get(...)", "ok"),
    (_PG, "client.configurations.get(rg, server)", "client.configurations.get(...)", "mismatch"),
    (_PG, "client.servers.list_everything()", "client.servers.list_everything()", "mismatch"),
    (_PG, "client.no_such_group.list()", "client.no_such_group.list()", "mismatch"),
    (_GRAPH, "client.directory_roles.get()", "client.directory_roles.get()", "ok"),
    (_GRAPH, "client.directory_roles.get().result()", "client.directory_roles.get().result()", "mismatch"),
    (_STORAGE, "bucket.get_iam_policy(requested_policy_version=3)", "bucket.get_iam_policy(...)", "ok"),
    (_STORAGE, "bucket.get_iam_policy(version=3)", "bucket.get_iam_policy(...)", "mismatch"),
    (_STORAGE, "bucket.no_such_method()", "bucket.no_such_method()", "mismatch"),
])
def test_scanner_flags_wrong_calls(template, call, text, status):
    scanner = Scanner(_DummyCredential)
    scanner.scan_source(template.format(call=call), "gcp/snippet.py")
    found = {r.key.split("::", 2)[2]: r for r in scanner.result.records}
    assert found[text].status == status, found[text].problem


def test_scanner_reports_untyped_sdk_values_as_unresolved():
    scanner = Scanner(_DummyCredential)
    scanner.scan_source(_STORAGE.replace("client.list_buckets()", 'client.list_blobs("b")').format(
        call="bucket.download_as_bytes()"), "gcp/snippet.py")
    found = {r.key.split("::", 2)[2]: r.status for r in scanner.result.records}
    assert found["bucket.download_as_bytes()"] == "unresolved"
