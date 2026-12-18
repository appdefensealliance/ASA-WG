"""App Service runtime and end-to-end TLS checks on the real azure-mgmt-web models.

``WebSiteManagementClient`` runs for real through ``azure_fakes.FakeTransport``:
``web_apps.list()`` deserializes ``Site`` objects and ``get_configuration``
a ``SiteConfigResource``, so the checks read the attributes a real run gets
(for a Linux app the stack is only in ``linux_fx_version``; ``php_version``,
``python_version`` and ``java_version`` are None).
"""

import pytest
from azure.mgmt.web import WebSiteManagementClient as RealWebClient
from azure.mgmt.web.models import Site, SiteConfig

from ada_cloud_audit.checks.azure.compute import (
    check_e2e_tls,
    check_java_version,
    check_php_version,
    check_python_version,
)
from ada_cloud_audit.models import Verdict
from tests import azure_fakes

SUB = azure_fakes.SUBSCRIPTION


def _site(name, **properties):
    return {"id": f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Web/sites/{name}",
            "name": name, "type": "Microsoft.Web/sites", "location": "eastus",
            "properties": {"httpsOnly": True, **properties}}


def _install(mock_azure_modules, apps):
    """``apps`` maps an app name to (site properties, site config properties)."""
    routes = [(f"/subscriptions/{SUB}/providers/Microsoft.Web/sites",
               {"value": [_site(name, **site) for name, (site, _) in apps.items()]})]
    routes += [(f"/sites/{name}/config/web",
                {"id": f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Web/sites/{name}/config/web",
                 "name": "web", "properties": config})
               for name, (_, config) in apps.items()]
    transport = azure_fakes.FakeTransport(routes)
    client = azure_fakes.client(RealWebClient, transport)
    mock_azure_modules["azure.mgmt.web"].WebSiteManagementClient = lambda cred, sub: client
    return transport


def _linux(stack):
    return {}, {"linuxFxVersion": stack}


# --- 1.2.3-1.2.5 Linux apps (R35) ----------------------------------------------------

@pytest.mark.parametrize("check, stack", [
    (check_php_version, "PHP|7.4"),
    (check_python_version, "PYTHON|3.8"),
    (check_java_version, "JAVA|11-java11"),
    (check_java_version, "JAVA|8-jre8"),
    (check_java_version, "TOMCAT|9.0-java11"),
    (check_java_version, "JBOSSEAP|7-java11"),
])
def test_linux_app_on_an_old_version_fails(azure_session, mock_azure_modules, check, stack):
    _install(mock_azure_modules, {"old": _linux(stack)})
    result = check(azure_session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "old" in result.evidence and stack.split("|")[1] in result.evidence


@pytest.mark.parametrize("check, stack", [
    (check_php_version, "PHP|8.2"),
    (check_python_version, "PYTHON|3.12"),
    (check_java_version, "JAVA|17-java17"),
    (check_java_version, "JAVA|21"),
    (check_java_version, "TOMCAT|10.1-java21"),
    (check_java_version, "JBOSSEAP|8-java17"),
])
def test_linux_app_on_a_current_version_passes(azure_session, mock_azure_modules, check, stack):
    _install(mock_azure_modules, {"current": _linux(stack)})
    result = check(azure_session)
    assert result.verdict == Verdict.PASS, result.evidence


@pytest.mark.parametrize("check", [check_php_version, check_python_version, check_java_version])
@pytest.mark.parametrize("stack", ["NODE|20-lts", "DOTNETCORE|8.0", "DOCKER|nginx:1.25",
                                   "COMPOSE|dmVyc2lvbjogJzMn"])
def test_linux_app_on_another_language_is_not_counted(azure_session, mock_azure_modules, check, stack):
    _install(mock_azure_modules, {"other": _linux(stack), "unused": ({}, {})})
    result = check(azure_session)
    assert result.verdict == Verdict.PASS, result.evidence
    assert "2 web apps" in result.evidence and "do not use" in result.evidence


@pytest.mark.parametrize("check, stack", [
    (check_php_version, "PHP|8.2"),
    (check_python_version, "PYTHON|3.12"),
    (check_java_version, "JAVA|17-java17"),
])
def test_another_checks_language_is_not_counted(azure_session, mock_azure_modules, check, stack):
    others = {check_php_version: "PYTHON|3.8", check_python_version: "JAVA|8-jre8",
              check_java_version: "PHP|7.4"}
    _install(mock_azure_modules, {"mine": _linux(stack), "theirs": _linux(others[check])})
    assert check(azure_session).verdict == Verdict.PASS


@pytest.mark.parametrize("check, stack", [
    (check_php_version, "PHP|latest"),
    (check_python_version, "PYTHON3.8"),
    (check_python_version, "|3.8"),
    (check_java_version, "TOMCAT|10.0"),
    (check_java_version, "JAVA|lts"),
])
def test_linux_app_with_unparsable_stack_is_inconclusive(azure_session, mock_azure_modules, check, stack):
    _install(mock_azure_modules, {"odd": _linux(stack)})
    result = check(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE, result.evidence
    assert "odd" in result.evidence and stack in result.evidence


# --- 1.3.5 end-to-end TLS (R39) ------------------------------------------------------

def test_e2e_tls_fields_exist_on_the_installed_models():
    assert SiteConfig(min_tls_version="1.2").min_tls_version == "1.2"
    assert Site(location="eastus", end_to_end_encryption_enabled=True).end_to_end_encryption_enabled is True


@pytest.mark.parametrize("tls", ["1.2", "1.3"])
def test_e2e_tls_passes(azure_session, mock_azure_modules, tls):
    _install(mock_azure_modules, {"good": ({"endToEndEncryptionEnabled": True}, {"minTlsVersion": tls})})
    result = check_e2e_tls(azure_session)
    assert result.spec_id == "1.3.5"
    assert result.verdict == Verdict.PASS, result.evidence


@pytest.mark.parametrize("tls", ["1.0", "1.1"])
def test_e2e_tls_old_minimum_tls_fails(azure_session, mock_azure_modules, tls):
    _install(mock_azure_modules, {"weak": ({"endToEndEncryptionEnabled": True}, {"minTlsVersion": tls})})
    result = check_e2e_tls(azure_session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert f"weak: minimum inbound TLS version {tls}" in result.evidence


def test_e2e_tls_encryption_disabled_fails(azure_session, mock_azure_modules):
    # httpsOnly and client certificates are not what the guide asks for; they don't make it pass.
    _install(mock_azure_modules, {"plain": ({"endToEndEncryptionEnabled": False, "clientCertMode": "Required"},
                                            {"minTlsVersion": "1.2"})})
    result = check_e2e_tls(azure_session)
    assert result.verdict == Verdict.FAIL, result.evidence
    assert "plain: end-to-end TLS encryption is disabled" in result.evidence


@pytest.mark.parametrize("site, config, missing", [
    ({"endToEndEncryptionEnabled": True}, {}, "minTlsVersion"),
    ({}, {"minTlsVersion": "1.2"}, "endToEndEncryptionEnabled"),
])
def test_e2e_tls_missing_value_is_inconclusive(azure_session, mock_azure_modules, site, config, missing):
    _install(mock_azure_modules, {"quiet": (site, config)})
    result = check_e2e_tls(azure_session)
    assert result.verdict == Verdict.INCONCLUSIVE, result.evidence
    assert "quiet" in result.evidence and missing in result.evidence
