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
