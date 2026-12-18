"""Azure compute and database checks never pass, and never fail, on data they could not read (REQ-024)."""

from unittest.mock import MagicMock

import pytest
from azure.core.exceptions import ClientAuthenticationError, HttpResponseError

from ada_cloud_audit.checks import base
from ada_cloud_audit.checks.azure.compute import (
    check_app_service_auth,
    check_basic_auth_disabled,
    check_ftp_disabled,
    check_http_version,
    check_java_version,
    check_php_version,
    check_python_version,
)
from ada_cloud_audit.checks.azure.database import (
    check_mysql_entra_only_auth,
    check_mysql_ssl,
    check_mysql_tls,
    check_pg_log_checkpoints,
    check_pg_ssl,
    check_sql_audit_retention,
    check_sql_auditing,
    check_sql_encryption,
)
from ada_cloud_audit.checks.azure import databricks as databricks_mod
from ada_cloud_audit.checks.azure import identity as identity_mod
from ada_cloud_audit.checks.azure import storage as storage_mod
from ada_cloud_audit.checks.azure.databricks import check_nsg_on_subnets
from ada_cloud_audit.checks.azure.identity import check_disabled_accounts_permissions
from ada_cloud_audit.checks.azure.networking import check_https_restricted, check_rdp_restricted
from ada_cloud_audit.checks.azure.security import (
    check_key_expiry_rbac,
    check_secret_expiry_non_rbac,
)
from ada_cloud_audit.checks.azure.storage import check_arm_delete_lock
from ada_cloud_audit.models import Verdict

RG = "/subscriptions/0/resourceGroups/rg/providers/Microsoft"


def _http_error(status=403, code="AuthorizationFailed"):
    response = MagicMock()
    response.status_code = status
    response.reason = "Forbidden"
    response.headers = {}
    response.content_type = None
    response.text.return_value = f'{{"error":{{"code":"{code}","message":"no access"}}}}'
    return HttpResponseError(response=response)


def _named(kind, name):
    obj = MagicMock()
    obj.name = name
    obj.id = f"{RG}.{kind}/{name}"
    return obj


def _assert_named(result, *names):
    for name in names:
        assert name in result.evidence, result.evidence
    assert "Could not read" in result.evidence
    assert result.details["unread"]


# --- unread_label for Azure errors ---

def test_unread_label_http_response_error():
    assert base.unread_label(_http_error(), "app1") == "HttpResponseError: 403 AuthorizationFailed (app1)"


def test_unread_label_other_azure_error_uses_message():
    assert base.unread_label(ClientAuthenticationError("bad  token"), "app1") == \
        "ClientAuthenticationError: bad token (app1)"


def test_unread_label_status_without_code_keeps_shortened_message():
    response = MagicMock()
    response.status_code = 403
    response.reason = "Forbidden"
    response.headers = {}
    response.content_type = None
    response.text.return_value = "not json: missing permission x"
    err = HttpResponseError(response=response)
    assert err.error is None
    label = base.unread_label(err, "app1")
    assert label.startswith("HttpResponseError: 403 ") and "missing permission x" in label


def test_unread_label_status_stand_in_keeps_message_and_truncates():
    class FakeHttpError(Exception):
        status_code = 403

    label = base.unread_label(FakeHttpError("Permission 'compute.disks.list' denied " + "x" * 400), "p")
    assert label.startswith("FakeHttpError: 403 Permission 'compute.disks.list' denied")
    assert len(label) < 280


# --- web apps: shared helper, through 1.3.3 and 1.2.6 ---

@pytest.fixture
def web(mock_azure_modules):
    client = MagicMock()
    mock_azure_modules["azure.mgmt.web"].WebSiteManagementClient.return_value = client
    return client


def _config(**kw):
    config = MagicMock()
    config.ftp_state = kw.get("ftp_state", "Disabled")
    config.http20_enabled = kw.get("http20", True)
    config.php_version = kw.get("php_version", "")
    config.python_version = kw.get("python_version", "")
    config.java_version = kw.get("java_version", "")
    return config


def _configs(**by_name):
    def get(rg, name):
        value = by_name[name]
        if isinstance(value, Exception):
            raise value
        return value
    return get


@pytest.mark.parametrize("check", [check_ftp_disabled, check_http_version])
def test_web_app_unreadable_config_is_inconclusive(azure_session, web, check):
    web.web_apps.list.return_value = [_named("Web/sites", "opaque")]
    web.web_apps.get_configuration.side_effect = _configs(opaque=_http_error())
    result = check(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "opaque", "HttpResponseError: 403 AuthorizationFailed")


@pytest.mark.parametrize("check, bad", [
    (check_ftp_disabled, _config(ftp_state="AllAllowed")),
    (check_http_version, _config(http20=False)),
])
def test_web_app_failure_elsewhere_is_fail_with_unread_named(azure_session, web, check, bad):
    web.web_apps.list.return_value = [_named("Web/sites", "opaque"), _named("Web/sites", "open")]
    web.web_apps.get_configuration.side_effect = _configs(opaque=_http_error(), open=bad)
    result = check(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "open" in result.evidence
    _assert_named(result, "opaque", "AuthorizationFailed")


# --- web apps: unparsable runtime versions ---

VERSION_CASES = [
    (check_php_version, "php_version", "latest", "7.4"),
    (check_python_version, "python_version", "three", "3.8"),
    (check_java_version, "java_version", "jdk-latest", "11"),
]


@pytest.mark.parametrize("check, field, garbage, old", VERSION_CASES)
def test_unparsable_version_is_inconclusive(azure_session, web, check, field, garbage, old):
    web.web_apps.list.return_value = [_named("Web/sites", "odd")]
    web.web_apps.get_configuration.side_effect = _configs(odd=_config(**{field: garbage}))
    result = check(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "odd", garbage)


@pytest.mark.parametrize("check, field, garbage, old", VERSION_CASES)
def test_unparsable_version_with_failure_elsewhere_is_fail(azure_session, web, check, field, garbage, old):
    web.web_apps.list.return_value = [_named("Web/sites", "odd"), _named("Web/sites", "stale")]
    web.web_apps.get_configuration.side_effect = _configs(
        odd=_config(**{field: garbage}), stale=_config(**{field: old}))
    result = check(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "stale" in result.evidence
    _assert_named(result, "odd", garbage)


@pytest.mark.parametrize("check, field, garbage, old", VERSION_CASES)
def test_version_checks_still_pass_when_runtime_unused(azure_session, web, check, field, garbage, old):
    web.web_apps.list.return_value = [_named("Web/sites", "plain")]
    web.web_apps.get_configuration.side_effect = _configs(plain=_config())
    assert check(azure_session).verdict == Verdict.PASS


# --- 1.8.1 and 2.8.9 ---

def test_1_8_1_unreadable_auth_settings_is_inconclusive(azure_session, web):
    web.web_apps.list.return_value = [_named("Web/sites", "opaque")]
    web.web_apps.get_auth_settings_v2.side_effect = _http_error()
    result = check_app_service_auth(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "opaque", "AuthorizationFailed")


def test_1_8_1_failure_elsewhere_is_fail_with_unread_named(azure_session, web):
    web.web_apps.list.return_value = [_named("Web/sites", "opaque"), _named("Web/sites", "open")]

    def auth(rg, name):
        if name == "opaque":
            raise _http_error()
        settings = MagicMock()
        settings.platform.enabled = False
        return settings

    web.web_apps.get_auth_settings_v2.side_effect = auth
    result = check_app_service_auth(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "open" in result.evidence
    _assert_named(result, "opaque", "AuthorizationFailed")


def test_2_8_9_unreadable_credentials_policy_is_inconclusive(azure_session, web):
    web.web_apps.list.return_value = [_named("Web/sites", "opaque")]
    web.web_apps.get_ftp_allowed.side_effect = _http_error()
    result = check_basic_auth_disabled(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "opaque", "AuthorizationFailed")


def test_2_8_9_failure_elsewhere_is_fail_with_unread_named(azure_session, web):
    web.web_apps.list.return_value = [_named("Web/sites", "opaque"), _named("Web/sites", "open")]

    def ftp(rg, name):
        if name == "opaque":
            raise _http_error()
        return MagicMock(allow=True)

    web.web_apps.get_ftp_allowed.side_effect = ftp
    web.web_apps.get_scm_allowed.return_value = MagicMock(allow=False)
    result = check_basic_auth_disabled(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "open" in result.evidence
    _assert_named(result, "opaque", "AuthorizationFailed")


# --- PostgreSQL configuration helper, through 6.3.1 and 6.13.1 ---

@pytest.fixture
def pg(mock_azure_modules):
    client = MagicMock()
    mock_azure_modules["azure.mgmt.rdbms.postgresql_flexibleservers"].PostgreSQLManagementClient.return_value = client
    return client


def _setting(value):
    return MagicMock(value=value)


def _by_server(get_value):
    def get(rg, server, *args):
        value = get_value(server, *args)
        if isinstance(value, Exception):
            raise value
        return value
    return get


@pytest.mark.parametrize("check", [check_pg_ssl, check_pg_log_checkpoints])
def test_pg_config_unreadable_is_inconclusive(azure_session, pg, check):
    pg.servers.list.return_value = [_named("DBforPostgreSQL/flexibleServers", "opaque")]
    pg.configurations.get.side_effect = _by_server(lambda s, p: _http_error())
    result = check(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "opaque", "AuthorizationFailed")


@pytest.mark.parametrize("check", [check_pg_ssl, check_pg_log_checkpoints])
def test_pg_config_failure_elsewhere_is_fail_with_unread_named(azure_session, pg, check):
    pg.servers.list.return_value = [_named("DBforPostgreSQL/flexibleServers", "opaque"),
                                    _named("DBforPostgreSQL/flexibleServers", "off")]
    pg.configurations.get.side_effect = _by_server(
        lambda s, p: _http_error() if s == "opaque" else _setting("off"))
    result = check(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "off" in result.evidence
    _assert_named(result, "opaque", "AuthorizationFailed")


# --- MySQL ---

@pytest.fixture
def mysql(mock_azure_modules):
    client = MagicMock()
    mock_azure_modules["azure.mgmt.rdbms.mysql_flexibleservers"].MySQLManagementClient.return_value = client
    return client


@pytest.mark.parametrize("check", [check_mysql_ssl, check_mysql_tls])
def test_mysql_config_unreadable_is_inconclusive(azure_session, mysql, check):
    mysql.servers.list.return_value = [_named("DBforMySQL/flexibleServers", "opaque")]
    mysql.configurations.get.side_effect = _by_server(lambda s, p: _http_error())
    result = check(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "opaque", "AuthorizationFailed")


@pytest.mark.parametrize("check", [check_mysql_ssl, check_mysql_tls])
def test_mysql_config_failure_elsewhere_is_fail_with_unread_named(azure_session, mysql, check):
    mysql.servers.list.return_value = [_named("DBforMySQL/flexibleServers", "opaque"),
                                       _named("DBforMySQL/flexibleServers", "weak")]
    mysql.configurations.get.side_effect = _by_server(
        lambda s, p: _http_error() if s == "opaque" else _setting("OFF" if p == "require_secure_transport" else "TLSv1"))
    result = check(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "weak" in result.evidence
    _assert_named(result, "opaque", "AuthorizationFailed")


# --- SQL ---

@pytest.fixture
def sql(mock_azure_modules):
    client = MagicMock()
    mock_azure_modules["azure.mgmt.sql"].SqlManagementClient.return_value = client
    return client


def _policy(state="Enabled", retention=365):
    return MagicMock(state=state, retention_days=retention)


@pytest.mark.parametrize("check", [check_sql_auditing, check_sql_audit_retention])
def test_sql_auditing_unreadable_is_inconclusive(azure_session, sql, check):
    sql.servers.list.return_value = [_named("Sql/servers", "opaque")]
    sql.server_blob_auditing_policies.get.side_effect = _by_server(lambda s: _http_error())
    result = check(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "opaque", "AuthorizationFailed")


@pytest.mark.parametrize("check", [check_sql_auditing, check_sql_audit_retention])
def test_sql_auditing_failure_elsewhere_is_fail_with_unread_named(azure_session, sql, check):
    sql.servers.list.return_value = [_named("Sql/servers", "opaque"), _named("Sql/servers", "unaudited")]
    sql.server_blob_auditing_policies.get.side_effect = _by_server(
        lambda s: _http_error() if s == "opaque" else _policy("Disabled"))
    result = check(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "unaudited" in result.evidence
    _assert_named(result, "opaque", "AuthorizationFailed")


def _tde(server, db, name):
    return MagicMock(state="Disabled")


def test_6_4_2_unreadable_encryption_is_inconclusive(azure_session, sql):
    sql.servers.list.return_value = [_named("Sql/servers", "srv")]
    sql.databases.list_by_server.return_value = [_named("Sql/servers/db", "opaque")]
    sql.transparent_data_encryptions.get.side_effect = _http_error()
    result = check_sql_encryption(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "srv/opaque", "AuthorizationFailed")


def test_6_4_2_failure_elsewhere_is_fail_with_unread_named(azure_session, sql):
    sql.servers.list.return_value = [_named("Sql/servers", "srv")]
    sql.databases.list_by_server.return_value = [_named("Sql/servers/db", "opaque"),
                                                 _named("Sql/servers/db", "plain")]

    def tde(rg, server, db, name):
        if db == "opaque":
            raise _http_error()
        return MagicMock(state="Disabled")

    sql.transparent_data_encryptions.get.side_effect = tde
    result = check_sql_encryption(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "srv/plain" in result.evidence
    _assert_named(result, "srv/opaque", "AuthorizationFailed")


# --- 6.3.8: MySQL Entra administrators (azure-mgmt-mysqlflexibleservers) ---

@pytest.fixture
def mysql_admins(mock_azure_modules):
    client = MagicMock()
    mock_azure_modules["azure.mgmt.mysqlflexibleservers"].MySQLManagementClient.return_value = client
    return client


def _admins(by_server):
    def list_by_server(rg, server):
        value = by_server[server]
        if isinstance(value, Exception):
            raise value
        return value
    return list_by_server


def _aad_only(by_server):
    def get(rg, server, name):
        assert name == "aad_auth_only"
        value = by_server[server]
        if isinstance(value, Exception):
            raise value
        return MagicMock(value=value)
    return get


def _run_638(azure_session, client, servers):
    """servers: name -> (administrators or error, aad_auth_only value or error)."""
    client.servers.list.return_value = [_named("DBforMySQL/flexibleServers", n) for n in servers]
    client.azure_ad_administrators.list_by_server.side_effect = _admins({n: v[0] for n, v in servers.items()})
    client.configurations.get.side_effect = _aad_only({n: v[1] for n, v in servers.items()})
    return check_mysql_entra_only_auth(azure_session)


def test_6_3_8_admin_and_entra_only_on_passes(azure_session, mysql_admins):
    result = _run_638(azure_session, mysql_admins, {"good": ([MagicMock()], "ON")})
    assert result.verdict == Verdict.PASS


def test_6_3_8_admin_but_entra_only_off_fails(azure_session, mysql_admins):
    result = _run_638(azure_session, mysql_admins, {"mixed": ([MagicMock()], "OFF")})
    assert result.verdict == Verdict.FAIL
    assert "mixed" in result.evidence and "aad_auth_only" in result.evidence


def test_6_3_8_entra_only_on_value_is_case_insensitive(azure_session, mysql_admins):
    assert _run_638(azure_session, mysql_admins, {"good": ([MagicMock()], "on")}).verdict == Verdict.PASS


def test_6_3_8_server_without_entra_admin_fails(azure_session, mysql_admins):
    result = _run_638(azure_session, mysql_admins, {"bare": ([], "ON")})
    assert result.verdict == Verdict.FAIL
    assert "bare" in result.evidence and "no Entra ID admin" in result.evidence


def test_6_3_8_unreadable_administrators_is_inconclusive(azure_session, mysql_admins):
    result = _run_638(azure_session, mysql_admins, {"opaque": (_http_error(), "ON")})
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "opaque", "AuthorizationFailed")


def test_6_3_8_unreadable_parameter_is_inconclusive(azure_session, mysql_admins):
    result = _run_638(azure_session, mysql_admins, {"opaque": ([MagicMock()], _http_error())})
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "opaque", "AuthorizationFailed", "aad_auth_only")


def test_6_3_8_parameter_not_found_is_inconclusive(azure_session, mysql_admins):
    result = _run_638(azure_session, mysql_admins, {"old": ([MagicMock()], _http_error(404, "ResourceNotFound"))})
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "old", "ResourceNotFound")


def test_6_3_8_failure_elsewhere_is_fail_with_unread_named(azure_session, mysql_admins):
    result = _run_638(azure_session, mysql_admins,
                      {"opaque": (_http_error(), "ON"), "bare": ([], "ON")})
    assert result.verdict == Verdict.FAIL
    assert "bare" in result.evidence
    _assert_named(result, "opaque", "AuthorizationFailed")


def test_6_3_8_no_servers_is_pass(azure_session, mysql_admins):
    mysql_admins.servers.list.return_value = []
    assert check_mysql_entra_only_auth(azure_session).verdict == Verdict.PASS


# --- remaining Azure modules ---

def _nsg_rule(name, ports=None, port_ranges=None, src="*"):
    rule = MagicMock()
    rule.name = name
    rule.direction = "Inbound"
    rule.access = "Allow"
    rule.source_address_prefix = src
    rule.source_address_prefixes = []
    rule.destination_port_range = ports or ""
    rule.destination_port_ranges = port_ranges or []
    return rule


def _nsg(name, *rules):
    nsg = MagicMock()
    nsg.name = name
    nsg.security_rules = list(rules)
    return nsg


@pytest.fixture
def network(mock_azure_modules):
    client = MagicMock()
    mock_azure_modules["azure.mgmt.network"].NetworkManagementClient.return_value = client
    return client


# 4.3.1 / 4.3.2 helper: an unparsable port range

def test_nsg_unparsable_port_range_is_inconclusive(azure_session, network):
    network.network_security_groups.list_all.return_value = [_nsg("nsg1", _nsg_rule("odd", ports="3x-4y"))]
    result = check_rdp_restricted(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "nsg1", "odd", "3x-4y")


def test_nsg_unparsable_port_range_with_failure_elsewhere_is_fail(azure_session, network):
    network.network_security_groups.list_all.return_value = [
        _nsg("nsg1", _nsg_rule("odd", ports="3x-4y"), _nsg_rule("rdp", ports="3389"))]
    result = check_rdp_restricted(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "rdp" in result.evidence
    _assert_named(result, "nsg1", "odd")


def test_nsg_readable_range_still_passes(azure_session, network):
    network.network_security_groups.list_all.return_value = [_nsg("nsg1", _nsg_rule("web", ports="80-90"))]
    assert check_rdp_restricted(azure_session).verdict == Verdict.PASS


# 4.3.10: a non-numeric port

def test_4_3_10_non_numeric_port_is_inconclusive(azure_session, network):
    network.network_security_groups.list_all.return_value = [_nsg("nsg1", _nsg_rule("odd", ports="http"))]
    result = check_https_restricted(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "nsg1", "odd", "http")


def test_4_3_10_non_numeric_port_with_failure_elsewhere_is_fail(azure_session, network):
    network.network_security_groups.list_all.return_value = [
        _nsg("nsg1", _nsg_rule("odd", ports="http"), _nsg_rule("web", port_ranges=["443"]))]
    result = check_https_restricted(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "web" in result.evidence
    _assert_named(result, "nsg1", "odd")


@pytest.mark.parametrize("ports, verdict", [
    ("80-443", Verdict.FAIL), ("1-1000", Verdict.FAIL), ("*", Verdict.FAIL),
    ("8000-9000", Verdict.FAIL), ("9000-9100", Verdict.PASS), ("8081-8442", Verdict.PASS), ("8443", Verdict.FAIL),
])
def test_4_3_10_port_ranges_are_evaluated(azure_session, network, ports, verdict):
    network.network_security_groups.list_all.return_value = [_nsg("nsg1", _nsg_rule("r", ports=ports))]
    result = check_https_restricted(azure_session)
    assert result.verdict == verdict
    assert not result.details.get("unread")


def test_4_3_10_range_in_ranges_list_is_evaluated(azure_session, network):
    network.network_security_groups.list_all.return_value = [_nsg("nsg1", _nsg_rule("r", port_ranges=["22", "400-500"]))]
    assert check_https_restricted(azure_session).verdict == Verdict.FAIL


def test_4_3_10_readable_port_list_still_passes(azure_session, network):
    network.network_security_groups.list_all.return_value = [_nsg("nsg1", _nsg_rule("db", port_ranges=["1433", "5432"]))]
    assert check_https_restricted(azure_session).verdict == Verdict.PASS


# 3.8.4 Databricks NSGs

def _workspace(name, subnet="pub"):
    ws = MagicMock()
    ws.name = name
    ws.parameters.custom_public_subnet_name.value = subnet
    ws.parameters.custom_private_subnet_name.value = None
    ws.parameters.custom_virtual_network_id.value = "/subscriptions/0/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet"
    return ws


def _subnets(**by_name):
    def get(rg, vnet, name):
        value = by_name[name]
        if isinstance(value, Exception):
            raise value
        return value
    return get


def test_databricks_unreadable_subnet_is_inconclusive(azure_session, network, monkeypatch):
    monkeypatch.setattr(databricks_mod, "_list_databricks_workspaces", lambda s: [_workspace("ws1", "hidden")])
    network.subnets.get.side_effect = _subnets(hidden=_http_error())
    result = check_nsg_on_subnets(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "ws1/hidden", "AuthorizationFailed")


def test_databricks_failure_elsewhere_is_fail_with_unread_named(azure_session, network, monkeypatch):
    monkeypatch.setattr(databricks_mod, "_list_databricks_workspaces",
                        lambda s: [_workspace("ws1", "hidden"), _workspace("ws2", "bare")])
    bare = MagicMock()
    bare.network_security_group = None
    network.subnets.get.side_effect = _subnets(hidden=_http_error(), bare=bare)
    result = check_nsg_on_subnets(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "ws2/bare" in result.evidence
    _assert_named(result, "ws1/hidden")


# 2.10.4 disabled accounts with roles

@pytest.fixture
def graph(monkeypatch):
    import json
    for name in ("kiota_abstractions", "kiota_abstractions.request_information",
                 "kiota_abstractions.method", "kiota_abstractions.headers_collection"):
        monkeypatch.setitem(__import__("sys").modules, name, MagicMock())
    adapter = MagicMock()
    monkeypatch.setattr(identity_mod, "_graph_client", lambda s: MagicMock(request_adapter=adapter))

    def respond(users, member_of, user_pages=(), member_pages=None):
        """user_pages / member_pages: further pages (a list of values, or an Exception to raise)."""
        member_pages = member_pages or {}
        user_queue = list(user_pages)
        member_queue = {k: list(v) for k, v in member_pages.items()}

        def reply(value, next_link=None):
            future = MagicMock()
            if isinstance(value, Exception):
                future.result.side_effect = value
            else:
                body = {"value": value}
                if next_link:
                    body["@odata.nextLink"] = next_link
                future.result.return_value = json.dumps(body).encode()
            return future

        def send(req, kind):
            url = req.url
            if "/memberOf" in url:
                uid = url.split("/users/")[1].split("/")[0]
                if "page=2" in url:
                    return reply(member_queue[uid].pop(0))
                value = member_of[uid]
                link = f"https://graph.microsoft.com/v1.0/users/{uid}/memberOf?page=2" if member_queue.get(uid) else None
                return reply(value, link)
            if "page=2" in url:
                value = user_queue.pop(0)
                link = "https://graph.microsoft.com/v1.0/users?page=2" if user_queue else None
                return reply(value, link)
            link = "https://graph.microsoft.com/v1.0/users?page=2" if user_queue else None
            return reply(users, link)
        adapter.send_primitive_async.side_effect = send
    return respond


def _user(uid):
    return {"id": uid, "displayName": uid.title(), "userPrincipalName": f"{uid}@example.com"}


def test_disabled_accounts_unreadable_memberof_is_inconclusive(azure_session, graph):
    graph([_user("ann")], {"ann": _http_error()})
    result = check_disabled_accounts_permissions(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "ann@example.com", "AuthorizationFailed")


def test_disabled_accounts_failure_elsewhere_is_fail_with_unread_named(azure_session, graph):
    role = [{"@odata.type": "#microsoft.graph.directoryRole", "displayName": "Global Administrator"}]
    graph([_user("ann"), _user("bob")], {"ann": _http_error(), "bob": role})
    result = check_disabled_accounts_permissions(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "Global Administrator" in result.evidence
    _assert_named(result, "ann@example.com")


def test_disabled_accounts_readable_without_roles_still_passes(azure_session, graph):
    graph([_user("ann")], {"ann": []})
    assert check_disabled_accounts_permissions(azure_session).verdict == Verdict.PASS


# 2.5.x Key Vault expiry

def _vault(name):
    vault = MagicMock()
    vault.name = name
    vault.properties.vault_uri = f"https://{name}.vault.azure.net/"
    return vault


@pytest.fixture
def key_vault(mock_azure_modules, monkeypatch):
    from ada_cloud_audit.checks.azure import security as security_mod

    keys = mock_azure_modules["azure.keyvault.keys"]
    secrets = mock_azure_modules["azure.keyvault.secrets"]

    def install(vaults, items_by_url):
        monkeypatch.setattr(security_mod, "_list_key_vaults", lambda s: vaults)

        def factory(vault_url, credential):
            client = MagicMock()
            items = items_by_url[vault_url]
            if isinstance(items, Exception):
                client.list_properties_of_keys.side_effect = items
                client.list_properties_of_secrets.side_effect = items
            else:
                client.list_properties_of_keys.return_value = items
                client.list_properties_of_secrets.return_value = items
            return client
        keys.KeyClient.side_effect = factory
        secrets.SecretClient.side_effect = factory
    return install


def _kv_item(name, expires=None):
    item = MagicMock()
    item.name = name
    item.enabled = True
    item.expires_on = expires
    return item


@pytest.mark.parametrize("check", [check_key_expiry_rbac, check_secret_expiry_non_rbac])
def test_key_vault_unreadable_vault_is_inconclusive(azure_session, key_vault, check):
    key_vault([_vault("locked")], {"https://locked.vault.azure.net/": _http_error()})
    result = check(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "locked", "AuthorizationFailed")


@pytest.mark.parametrize("check", [check_key_expiry_rbac, check_secret_expiry_non_rbac])
def test_key_vault_failure_elsewhere_is_fail_with_unread_named(azure_session, key_vault, check):
    key_vault([_vault("locked"), _vault("open")], {
        "https://locked.vault.azure.net/": _http_error(),
        "https://open.vault.azure.net/": [_kv_item("k1")],
    })
    result = check(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "open/k1" in result.evidence
    _assert_named(result, "locked")


# 5.7.3 storage delete locks

def test_delete_lock_unreadable_locks_is_inconclusive(azure_session, mock_azure_modules, monkeypatch):
    locks_mod = MagicMock()
    for name in ("azure.mgmt.resource", "azure.mgmt.resource.locks"):
        monkeypatch.setitem(__import__("sys").modules, name, locks_mod)
    monkeypatch.setattr(storage_mod, "_list_storage_accounts", lambda s: [_named("Storage/storageAccounts", "acct1")])
    locks_mod.ManagementLockClient.return_value.management_locks.list_at_resource_level.side_effect = _http_error()
    result = check_arm_delete_lock(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "acct1", "AuthorizationFailed")


def test_delete_lock_failure_elsewhere_is_fail_with_unread_named(azure_session, mock_azure_modules, monkeypatch):
    locks_mod = MagicMock()
    for name in ("azure.mgmt.resource", "azure.mgmt.resource.locks"):
        monkeypatch.setitem(__import__("sys").modules, name, locks_mod)
    monkeypatch.setattr(storage_mod, "_list_storage_accounts",
                        lambda s: [_named("Storage/storageAccounts", "acct1"), _named("Storage/storageAccounts", "acct2")])

    def list_locks(**kw):
        if kw["resource_name"] == "acct1":
            raise _http_error()
        return []
    locks_mod.ManagementLockClient.return_value.management_locks.list_at_resource_level.side_effect = list_locks
    result = check_arm_delete_lock(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "acct2" in result.evidence
    _assert_named(result, "acct1")


# 2.10.4 paging

def test_disabled_accounts_follow_next_link_for_users(azure_session, graph):
    role = [{"@odata.type": "#microsoft.graph.directoryRole", "displayName": "Global Administrator"}]
    graph([_user("ann")], {"ann": [], "bob": role},
          user_pages=[[_user("bob")]])
    result = check_disabled_accounts_permissions(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "bob@example.com" in result.evidence


def test_disabled_accounts_follow_next_link_for_memberof(azure_session, graph):
    role = [{"@odata.type": "#microsoft.graph.directoryRole", "displayName": "Global Administrator"}]
    graph([_user("ann")], {"ann": []}, member_pages={"ann": [role]})
    result = check_disabled_accounts_permissions(azure_session)
    assert result.verdict == Verdict.FAIL
    assert "Global Administrator" in result.evidence


def test_disabled_accounts_failing_next_page_is_inconclusive(azure_session, graph):
    graph([_user("ann")], {"ann": []}, user_pages=[_http_error()])
    result = check_disabled_accounts_permissions(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "disabled users", "AuthorizationFailed")


def test_disabled_accounts_failing_memberof_next_page_is_inconclusive(azure_session, graph):
    graph([_user("ann")], {"ann": []}, member_pages={"ann": [_http_error()]})
    result = check_disabled_accounts_permissions(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "ann@example.com", "AuthorizationFailed")


def test_disabled_accounts_beyond_one_hundred_are_all_checked(azure_session, graph):
    role = [{"@odata.type": "#microsoft.graph.directoryRole", "displayName": "Global Administrator"}]
    users = [_user(f"u{i}") for i in range(101)]
    graph(users, {**{u["id"]: [] for u in users[:100]}, "u100": role})
    assert check_disabled_accounts_permissions(azure_session).verdict == Verdict.FAIL
