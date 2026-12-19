"""Azure Compute checks for ADA Cloud assessment.

Covers 27 requirements (maps to CIS Azure Compute Services Benchmark v2.0.0):

App Service:
- 1.2.3: PHP version latest
- 1.2.4: Python version latest
- 1.2.5: Java version latest
- 1.2.6: HTTP Version latest
- 1.3.1: Web App HTTPS redirect
- 1.3.2: Web App latest TLS
- 1.3.3: FTP deployments disabled
- 1.3.5: End-to-end TLS (minimum inbound TLS 1.2 and end-to-end encryption)
- 1.3.9: Remote debugging disabled
- 1.5.2: Public network access disabled
- 1.5.6: VNet integration enabled
- 1.5.10: Route all traffic through VNet
- 1.6.3: Managed identities configured
- 1.8.1: Register with Azure AD on App Service
- 2.8.9: Basic auth disabled

App Service Environment:
- 1.3.13: ASE v3+ deployed

Container Instances:
- 1.5.14: Container groups in private VNets
- 1.5.15: Container group managed identity

Batch:
- 1.4.2: Batch disk encryption
- 1.4.3: Batch local auth disabled
- 1.5.17: Batch public access disabled
(check_batch_diagnostics here is not registered; 3.11.19 uses the one in logging.py)

Virtual Machines:
- 1.1.2: VM managed disks check
- 1.1.3: Only approved VM extensions
- 1.4.4: Trusted launch enabled
- 1.4.5: Encryption at host enabled
- 1.5.18: VM disk network access restricted
- 1.5.19: VM disk data access auth mode
"""

from __future__ import annotations

import re

from ada_cloud_audit.checks.base import finding_result, make_result, unread_label
from ada_cloud_audit.checks.azure.base import AzureSession
from ada_cloud_audit.models import RequirementResult, Verdict


class _UnreadValue(Exception):
    """A web app setting was read but its value cannot be interpreted (reported as unread)."""


# A check function returns this for an app that does not use the check's language.
_NOT_USED = object()

# Linux stacks that run Java; the Java version is the javaNN (or jreNN) suffix.
_JAVA_HOSTS = ("JAVA", "TOMCAT", "JBOSSEAP")
_JAVA_SUFFIX = re.compile(r"(?:^|-)(?:java|jre)(\d+)$", re.IGNORECASE)


def _linux_stack(config) -> tuple[str, str] | None:
    """(LANGUAGE, version) from ``linux_fx_version`` (``PYTHON|3.12``), or None if it is not set.

    A Linux app keeps its stack here, not in ``php_version``, ``python_version``
    or ``java_version``. A value that is not ``LANGUAGE|VERSION`` is unread.
    """
    value = getattr(config, "linux_fx_version", None)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise _UnreadValue(f"linuxFxVersion {value!r} could not be interpreted")
    language, sep, version = value.partition("|")
    if not sep or not language.strip() or not version.strip():
        raise _UnreadValue(f"linuxFxVersion '{value}' could not be interpreted")
    return language.strip().upper(), version.strip()


def _list_web_apps(session: AzureSession) -> list:
    """List all web apps in the subscription."""
    from azure.mgmt.web import WebSiteManagementClient

    client = WebSiteManagementClient(session.credential, session.subscription_id)
    return list(client.web_apps.list())


def _get_web_app_config(session: AzureSession, rg: str, name: str):
    """Get web app configuration."""
    from azure.mgmt.web import WebSiteManagementClient

    client = WebSiteManagementClient(session.credential, session.subscription_id)
    return client.web_apps.get_configuration(rg, name)


def _check_web_app_property(session: AzureSession, spec_id: str, title: str,
                             check_fn, used_for: str | None = None) -> RequirementResult:
    """Common helper for web app configuration checks.

    ``check_fn(app, config)`` returns a finding (str), None when the app
    complies, or ``_NOT_USED`` when the app does not use the language the
    check is about (``used_for`` names it); it raises ``_UnreadValue`` for a
    value it cannot interpret.
    """
    try:
        apps = _list_web_apps(session)
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE,
                         f"Error listing web apps: {e}")

    if not apps:
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         "No web apps found")

    non_compliant = []
    unread = []
    not_used = 0
    for app in apps:
        rg = app.id.split("/")[4]
        try:
            config = _get_web_app_config(session, rg, app.name)
            result = check_fn(app, config)
            if result is _NOT_USED:
                not_used += 1
            elif result:
                non_compliant.append(f"{app.name}: {result}")
        except _UnreadValue as e:
            unread.append(f"{app.name}: {e}")
        except Exception as e:
            unread.append(unread_label(e, app.name))

    pass_evidence = f"All {len(apps)} web apps are compliant"
    if used_for:
        pass_evidence = (f"{len(apps)} web apps checked: {len(apps) - not_used} use {used_for} and "
                         f"comply; {not_used} do not use {used_for}")
    return finding_result(
        spec_id, title, "Azure", non_compliant, unread,
        fail_evidence="Non-compliant apps:" + "\n" + "\n".join(non_compliant),
        pass_evidence=pass_evidence,
        unread_what="the configuration of every web app")


def check_php_version(session: AzureSession) -> RequirementResult:
    """ADA 1.2.3: Ensure 'PHP version' is the latest.

    A Linux app's stack is ``linux_fx_version`` (``PHP|8.2``); a Windows app's
    is ``php_version``. An app on another stack is not counted.
    """
    def _check(app, config):
        stack = _linux_stack(config)
        if stack is not None:
            language, php = stack
            if language != "PHP":
                return _NOT_USED
            shown = f"{language}|{php}"
        else:
            php = shown = getattr(config, "php_version", "")
            if not php or php == "Off":
                return _NOT_USED
        try:
            major = int(php.split(".")[0])
        except (ValueError, IndexError):
            raise _UnreadValue(f"PHP version '{shown}' could not be interpreted")
        # PHP 8.2+ is current as of 2025
        if major < 8:
            return f"PHP version {shown} (should be 8.x+)"
        return None

    return _check_web_app_property(session, "1.2.3",
        "Ensure That 'PHP version' is the Latest, If Used to Run the Web App", _check, "PHP")


def check_python_version(session: AzureSession) -> RequirementResult:
    """ADA 1.2.4: Ensure 'Python version' is the latest.

    A Linux app's stack is ``linux_fx_version`` (``PYTHON|3.12``); a Windows
    app's is ``python_version``. An app on another stack is not counted.
    """
    def _check(app, config):
        stack = _linux_stack(config)
        if stack is not None:
            language, python = stack
            if language != "PYTHON":
                return _NOT_USED
            shown = f"{language}|{python}"
        else:
            python = shown = getattr(config, "python_version", "")
            if not python or python == "Off":
                return _NOT_USED
        try:
            parts = python.split(".")
            major = int(parts[0])
            minor = int(parts[1]) if len(parts) > 1 else 0
        except (ValueError, IndexError):
            raise _UnreadValue(f"Python version '{shown}' could not be interpreted")
        if major < 3 or (major == 3 and minor < 10):
            return f"Python version {shown} (should be 3.10+)"
        return None

    return _check_web_app_property(session, "1.2.4",
        "Ensure that 'Python version' is the Latest Stable Version, if Used to Run the Web App",
        _check, "Python")


def check_java_version(session: AzureSession) -> RequirementResult:
    """ADA 1.2.5: Ensure 'Java version' is the latest.

    A Linux app's stack is ``linux_fx_version``: ``JAVA|17-java17``, or a
    Java-hosting stack (``TOMCAT|10.1-java21``, ``JBOSSEAP|8-java17``) whose
    Java version is the ``javaNN`` (or ``jreNN``) suffix. A Windows app's is
    ``java_version``. An app on another stack is not counted.
    """
    def _check(app, config):
        stack = _linux_stack(config)
        if stack is not None:
            language, version = stack
            if language not in _JAVA_HOSTS:
                return _NOT_USED
            suffix = _JAVA_SUFFIX.search(version)
            if suffix:
                major = int(suffix.group(1))
            elif language == "JAVA" and re.fullmatch(r"\d+(\.\d+)*", version):
                major = int(version.split(".")[0])
            else:
                raise _UnreadValue(f"Java version in linuxFxVersion '{language}|{version}' "
                                   "could not be interpreted")
            java = f"{language}|{version}"
        else:
            java = getattr(config, "java_version", "")
            if not java or java == "Off":
                return _NOT_USED
            try:
                major = int(java.split(".")[0])
            except (ValueError, IndexError):
                raise _UnreadValue(f"Java version '{java}' could not be interpreted")
        if major < 17:
            return f"Java version {java} (should be 17+)"
        return None

    return _check_web_app_property(session, "1.2.5",
        "Ensure that 'Java version' is the latest, if used to run the Web App", _check, "Java")


def check_http_version(session: AzureSession) -> RequirementResult:
    """ADA 1.2.6: Ensure 'HTTP Version' is the latest."""
    def _check(app, config):
        http20 = getattr(config, "http20_enabled", False)
        if not http20:
            return "HTTP/2.0 not enabled"
        return None

    return _check_web_app_property(session, "1.2.6",
        "Ensure that 'HTTP Version' is the Latest, if Used to Run the Web App", _check)


def check_https_only(session: AzureSession) -> RequirementResult:
    """ADA 1.3.1: Ensure Web App Redirects All HTTP traffic to HTTPS."""
    def _check(app, config):
        if not getattr(app, "https_only", False):
            return "HTTPS Only not enabled"
        return None

    return _check_web_app_property(session, "1.3.1",
        "Ensure Web App Redirects All HTTP traffic to HTTPS in Azure App Service", _check)


def check_tls_version(session: AzureSession) -> RequirementResult:
    """ADA 1.3.2: Ensure Web App is using the latest version of TLS encryption."""
    def _check(app, config):
        min_tls = getattr(config, "min_tls_version", "")
        if min_tls and min_tls < "1.2":
            return f"min TLS version is {min_tls}"
        return None

    return _check_web_app_property(session, "1.3.2",
        "Ensure Web App is using the latest version of TLS encryption", _check)


def check_ftp_disabled(session: AzureSession) -> RequirementResult:
    """ADA 1.3.3: Ensure FTP deployments are Disabled."""
    def _check(app, config):
        ftp_state = getattr(config, "ftp_state", "AllAllowed")
        if ftp_state not in ("Disabled", "FtpsOnly"):
            return f"FTP state is {ftp_state}"
        return None

    return _check_web_app_property(session, "1.3.3",
        "Ensure FTP deployments are Disabled", _check)


def check_app_service_auth(session: AzureSession) -> RequirementResult:
    """ADA 1.8.1: Ensure Register with Azure Active Directory is enabled on App Service."""
    try:
        from azure.mgmt.web import WebSiteManagementClient

        client = WebSiteManagementClient(session.credential, session.subscription_id)
        apps = list(client.web_apps.list())

        if not apps:
            return make_result("1.8.1",
                "Ensure that Register with Azure Active Directory is enabled on App Service",
                "Azure", Verdict.PASS, "No web apps found")

        non_compliant = []
        unread = []
        for app in apps:
            rg = app.id.split("/")[4]
            try:
                auth = client.web_apps.get_auth_settings_v2(rg, app.name)
                platform = getattr(auth, "platform", None)
                enabled = platform and getattr(platform, "enabled", False)
                if not enabled:
                    non_compliant.append(app.name)
            except Exception as e:
                unread.append(unread_label(e, app.name))

        return finding_result(
            "1.8.1",
            "Ensure that Register with Azure Active Directory is enabled on App Service",
            "Azure", non_compliant, unread,
            fail_evidence="Apps without authentication:" + "\n" + "\n".join(non_compliant),
            pass_evidence=f"All {len(apps)} web apps have authentication enabled",
            unread_what="the authentication settings of every web app")
    except Exception as e:
        return make_result("1.8.1",
            "Ensure that Register with Azure Active Directory is enabled on App Service",
            "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


# --- App Service additional checks ---

def _tls_version(value) -> tuple[int, ...] | None:
    """``(1, 2)`` from a minimum TLS version ("1.2" or the SDK's SupportedTlsVersions), else None."""
    text = str(getattr(value, "value", value))
    if not re.fullmatch(r"\d+(\.\d+)*", text):
        return None
    return tuple(int(part) for part in text.split("."))


def check_e2e_tls(session: AzureSession) -> RequirementResult:
    """ADA 1.3.5: Ensure end-to-end TLS is enabled for App Service apps.

    As the guide asks: the app's Minimum Inbound TLS Version
    (``config.min_tls_version``) is 1.2 or later, and end-to-end TLS
    encryption (``app.end_to_end_encryption_enabled``) is on. An app missing
    either value is unread, unless the other one fails.
    """
    def _check(app, config):
        problems = []
        missing = []
        min_tls = getattr(config, "min_tls_version", None)
        if min_tls is None:
            missing.append("minTlsVersion")
        else:
            parsed = _tls_version(min_tls)
            if parsed is None:
                raise _UnreadValue(f"minTlsVersion '{min_tls}' could not be interpreted")
            if parsed < (1, 2):
                problems.append(f"minimum inbound TLS version {'.'.join(map(str, parsed))} (should be 1.2 or later)")
        e2e = getattr(app, "end_to_end_encryption_enabled", None)
        if e2e is None:
            missing.append("endToEndEncryptionEnabled")
        elif e2e is not True:
            problems.append("end-to-end TLS encryption is disabled")
        if problems:
            note = f" ({', '.join(missing)} not returned)" if missing else ""
            return "; ".join(problems) + note
        if missing:
            raise _UnreadValue(f"{' and '.join(missing)} not returned")
        return None

    return _check_web_app_property(session, "1.3.5",
        "Ensure End-to-End TLS Is Enabled for App Service Apps", _check)


def check_remote_debugging(session: AzureSession) -> RequirementResult:
    """ADA 1.3.9: Ensure Remote Debugging is turned off."""
    def _check(app, config):
        if getattr(config, "remote_debugging_enabled", False):
            return "remote debugging is enabled"
        return None

    return _check_web_app_property(session, "1.3.9",
        "Ensure Remote Debugging Is Disabled for App Service Apps", _check)


def check_app_managed_identity(session: AzureSession) -> RequirementResult:
    """ADA 1.6.3: Ensure managed identities are configured for App Service."""
    def _check(app, config):
        identity = getattr(app, "identity", None)
        identity_type = getattr(identity, "type", None) if identity else None
        if not identity_type:
            return "no managed identity configured"
        return None

    return _check_web_app_property(session, "1.6.3",
        "Ensure Managed Identities Are Configured for App Service Apps", _check)


def check_app_public_network(session: AzureSession) -> RequirementResult:
    """ADA 1.5.2: Ensure Public Network Access is disabled for App Service."""
    def _check(app, config):
        public_access = getattr(app, "public_network_access", "Enabled")
        if public_access != "Disabled":
            return f"publicNetworkAccess is {public_access}"
        return None

    return _check_web_app_property(session, "1.5.2",
        "Ensure Public Network Access Is Disabled for App Service Apps", _check)


def check_vnet_integration(session: AzureSession) -> RequirementResult:
    """ADA 1.5.6: Ensure VNet integration is enabled for App Service."""
    def _check(app, config):
        vnet_subnet = getattr(app, "virtual_network_subnet_id", None)
        if not vnet_subnet:
            return "VNet integration not configured (no virtualNetworkSubnetId)"
        return None

    return _check_web_app_property(session, "1.5.6",
        "Ensure App Service Apps Are Integrated with a Virtual Network", _check)


def check_vnet_route_all(session: AzureSession) -> RequirementResult:
    """ADA 1.5.10: Ensure all traffic is routed through VNet."""
    def _check(app, config):
        route_all = getattr(config, "vnet_route_all_enabled", False)
        if not route_all:
            return "vnetRouteAllEnabled is not true"
        return None

    return _check_web_app_property(session, "1.5.10",
        "Ensure All Traffic Is Routed Through VNet for App Service Apps", _check)


def check_basic_auth_disabled(session: AzureSession) -> RequirementResult:
    """ADA 2.8.9: Ensure basic authentication is disabled for App Service."""
    spec_id = "2.8.9"
    title = "Ensure Basic Auth Publishing Credentials Are Disabled for App Service Apps"
    try:
        from azure.mgmt.web import WebSiteManagementClient

        client = WebSiteManagementClient(session.credential, session.subscription_id)
        apps = list(client.web_apps.list())

        if not apps:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No web apps found")

        non_compliant = []
        unread = []
        for app in apps:
            rg = app.id.split("/")[4]
            try:
                # Check FTP basic auth
                ftp_creds = client.web_apps.get_ftp_allowed(rg, app.name)
                if getattr(ftp_creds, "allow", True):
                    non_compliant.append(f"{app.name} (FTP basic auth enabled)")
                # Check SCM basic auth
                scm_creds = client.web_apps.get_scm_allowed(rg, app.name)
                if getattr(scm_creds, "allow", True):
                    non_compliant.append(f"{app.name} (SCM basic auth enabled)")
            except Exception as e:
                unread.append(unread_label(e, app.name))

        return finding_result(
            spec_id, title, "Azure", non_compliant, unread,
            fail_evidence="Apps with basic auth enabled:" + "\n" + "\n".join(non_compliant),
            pass_evidence=f"All {len(apps)} web apps have basic auth disabled",
            unread_what="the basic auth publishing settings of every web app")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


# --- App Service Environment checks ---

def check_ase_version(session: AzureSession) -> RequirementResult:
    """ADA 1.3.13: Ensure App Service Environment is v3+."""
    spec_id = "1.3.13"
    title = "Ensure App Service Environment Is Provisioned with v3 or Higher"
    try:
        from azure.mgmt.web import WebSiteManagementClient

        client = WebSiteManagementClient(session.credential, session.subscription_id)
        envs = list(client.app_service_environments.list())

        if not envs:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No App Service Environments found")

        non_compliant = []
        for env in envs:
            kind = getattr(env, "kind", "") or ""
            # ASEv3 uses kind "ASEV3"
            if "v3" not in kind.lower() and "asev3" not in kind.lower():
                non_compliant.append(f"{env.name} (kind={kind})")

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "ASEs not on v3:\n" + "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(envs)} App Service Environments are v3+")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


# --- Container Instances checks ---

def check_container_private_vnet(session: AzureSession) -> RequirementResult:
    """ADA 1.5.14: Ensure container groups are deployed in private VNets."""
    spec_id = "1.5.14"
    title = "Ensure Private VNets Are Used for Container Instances"
    try:
        from azure.mgmt.containerinstance import ContainerInstanceManagementClient

        client = ContainerInstanceManagementClient(
            session.credential, session.subscription_id)
        groups = list(client.container_groups.list())

        if not groups:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No container groups found")

        non_compliant = []
        for group in groups:
            subnet_ids = getattr(group, "subnet_ids", None)
            if not subnet_ids:
                non_compliant.append(f"{group.name} (no subnet_ids; not in VNet)")

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "Container groups not in private VNets:\n" +
                             "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(groups)} container groups are deployed in private VNets")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_container_managed_identity(session: AzureSession) -> RequirementResult:
    """ADA 1.5.15: Ensure container groups have managed identities."""
    spec_id = "1.5.15"
    title = "Ensure a Managed Identity Is Used for Container Instances"
    try:
        from azure.mgmt.containerinstance import ContainerInstanceManagementClient

        client = ContainerInstanceManagementClient(
            session.credential, session.subscription_id)
        groups = list(client.container_groups.list())

        if not groups:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No container groups found")

        non_compliant = []
        for group in groups:
            identity = getattr(group, "identity", None)
            identity_type = getattr(identity, "type", None) if identity else None
            if not identity_type:
                non_compliant.append(f"{group.name} (no managed identity)")

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "Container groups without managed identity:\n" +
                             "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(groups)} container groups have managed identities")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


# --- Batch checks ---

def check_batch_disk_encryption(session: AzureSession) -> RequirementResult:
    """ADA 1.4.2: Ensure Batch account disk encryption is configured."""
    spec_id = "1.4.2"
    title = "Ensure Batch Pool Disk Encryption Is Enabled"
    try:
        from azure.mgmt.batch import BatchManagementClient

        client = BatchManagementClient(session.credential, session.subscription_id)
        accounts = list(client.batch_account.list())

        if not accounts:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No Batch accounts found")

        non_compliant = []
        for acct in accounts:
            encryption = getattr(acct, "encryption", None)
            key_source = getattr(encryption, "key_source", "") if encryption else ""
            if not encryption or key_source == "":
                non_compliant.append(f"{acct.name} (no encryption configured)")

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "Batch accounts without disk encryption:\n" +
                             "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(accounts)} Batch accounts have disk encryption configured")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_batch_local_auth_disabled(session: AzureSession) -> RequirementResult:
    """ADA 1.4.3: Ensure Batch account local authentication is disabled."""
    spec_id = "1.4.3"
    title = "Ensure Local Authentication Methods for Batch Accounts Are Disabled"
    try:
        from azure.mgmt.batch import BatchManagementClient

        client = BatchManagementClient(session.credential, session.subscription_id)
        accounts = list(client.batch_account.list())

        if not accounts:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No Batch accounts found")

        non_compliant = []
        for acct in accounts:
            auth_modes = getattr(acct, "allowed_authentication_modes", None) or []
            auth_modes_str = [str(m) for m in auth_modes]
            if "SharedKey" in auth_modes_str or "TaskAuthenticationToken" in auth_modes_str:
                non_compliant.append(
                    f"{acct.name} (allowed modes: {', '.join(auth_modes_str)})")

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "Batch accounts with local auth enabled:\n" +
                             "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(accounts)} Batch accounts have local auth disabled")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_batch_public_access(session: AzureSession) -> RequirementResult:
    """ADA 1.5.17: Ensure Batch account public network access is disabled."""
    spec_id = "1.5.17"
    title = "Ensure Public Network Access Is Disabled for Batch Accounts"
    try:
        from azure.mgmt.batch import BatchManagementClient

        client = BatchManagementClient(session.credential, session.subscription_id)
        accounts = list(client.batch_account.list())

        if not accounts:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No Batch accounts found")

        non_compliant = []
        for acct in accounts:
            public_access = getattr(acct, "public_network_access", "Enabled")
            if str(public_access) != "Disabled":
                non_compliant.append(
                    f"{acct.name} (publicNetworkAccess={public_access})")

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "Batch accounts with public access:\n" +
                             "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(accounts)} Batch accounts have public access disabled")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_batch_diagnostics(session: AzureSession) -> RequirementResult:
    """ADA 1.6.6: Ensure Batch account diagnostics are enabled."""
    spec_id = "1.6.6"
    title = "Ensure Batch Account Diagnostic Settings are Enabled"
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
                any(getattr(log, "enabled", False) for log in getattr(s, "logs", []))
                for s in settings
            )
            if not has_logging:
                non_compliant.append(acct.name)

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "Batch accounts without diagnostic settings:\n" +
                             "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(accounts)} Batch accounts have diagnostics enabled")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


# --- Virtual Machine checks ---

def check_vm_managed_disks(session: AzureSession) -> RequirementResult:
    """ADA 1.1.2: Ensure VMs use managed disks."""
    spec_id = "1.1.2"
    title = "Ensure Virtual Machines Are Utilizing Managed Disks"
    try:
        from azure.mgmt.compute import ComputeManagementClient

        client = ComputeManagementClient(session.credential, session.subscription_id)
        vms = list(client.virtual_machines.list_all())

        if not vms:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No virtual machines found")

        non_compliant = []
        for vm in vms:
            storage_profile = getattr(vm, "storage_profile", None)
            if not storage_profile:
                non_compliant.append(f"{vm.name} (no storage profile)")
                continue
            # Check OS disk
            os_disk = getattr(storage_profile, "os_disk", None)
            if os_disk:
                managed = getattr(os_disk, "managed_disk", None)
                if not managed:
                    non_compliant.append(f"{vm.name} (OS disk not managed)")
            # Check data disks
            data_disks = getattr(storage_profile, "data_disks", []) or []
            for dd in data_disks:
                managed = getattr(dd, "managed_disk", None)
                if not managed:
                    non_compliant.append(
                        f"{vm.name} (data disk {getattr(dd, 'name', '?')} not managed)")

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "VMs with unmanaged disks:\n" + "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(vms)} VMs use managed disks")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_disk_network_access(session: AzureSession) -> RequirementResult:
    """ADA 1.5.18: Ensure disk network access is restricted."""
    spec_id = "1.5.18"
    title = "Ensure VM Disk Network Access Is Not Set to Enable Public Access"
    try:
        from azure.mgmt.compute import ComputeManagementClient

        client = ComputeManagementClient(session.credential, session.subscription_id)
        disks = list(client.disks.list())

        if not disks:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No managed disks found")

        non_compliant = []
        for disk in disks:
            policy = getattr(disk, "network_access_policy", "AllowAll")
            if policy == "AllowAll":
                non_compliant.append(
                    f"{disk.name} (networkAccessPolicy={policy})")

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "Disks with unrestricted network access:\n" +
                             "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(disks)} managed disks have restricted network access")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_disk_data_access_auth(session: AzureSession) -> RequirementResult:
    """ADA 1.5.19: Ensure disk data access auth mode is configured."""
    spec_id = "1.5.19"
    title = "Ensure VM Data Access Authentication Mode Is Enabled"
    try:
        from azure.mgmt.compute import ComputeManagementClient

        client = ComputeManagementClient(session.credential, session.subscription_id)
        disks = list(client.disks.list())

        if not disks:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No managed disks found")

        non_compliant = []
        for disk in disks:
            auth_mode = getattr(disk, "data_access_auth_mode", None)
            if auth_mode and str(auth_mode) not in (
                "AzureActiveDirectory", "None"
            ):
                non_compliant.append(
                    f"{disk.name} (dataAccessAuthMode={auth_mode})")
            elif not auth_mode:
                # No explicit mode set; flag for review
                pass

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "Disks with non-Entra auth mode:\n" +
                             "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(disks)} managed disks have appropriate data access auth mode")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_vm_approved_extensions(session: AzureSession) -> RequirementResult:
    """ADA 1.1.3: Ensure only approved VM extensions are installed."""
    spec_id = "1.1.3"
    title = "Ensure Only Approved Extensions Are Installed on Virtual Machines"
    try:
        from azure.mgmt.compute import ComputeManagementClient

        client = ComputeManagementClient(session.credential, session.subscription_id)
        vms = list(client.virtual_machines.list_all())

        if not vms:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No virtual machines found")

        vm_extensions = []
        for vm in vms:
            rg = vm.id.split("/")[4]
            try:
                exts = list(client.virtual_machine_extensions.list(rg, vm.name))
                for ext in exts:
                    ext_type = getattr(ext, "type_properties_type", "") or \
                               getattr(ext, "type_handler_version", "")
                    vm_extensions.append(f"{vm.name}: {ext.name} ({ext_type})")
            except Exception:
                vm_extensions.append(f"{vm.name}: unable to list extensions")

        if vm_extensions:
            return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE,
                             "VM extensions found (verify against approved list):\n" +
                             "\n".join(vm_extensions))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         "No VM extensions found on any virtual machine")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_trusted_launch(session: AzureSession) -> RequirementResult:
    """ADA 1.4.4: Ensure Trusted Launch is enabled for VMs."""
    spec_id = "1.4.4"
    title = "Ensure Trusted Launch Is Enabled on Virtual Machines"
    try:
        from azure.mgmt.compute import ComputeManagementClient

        client = ComputeManagementClient(session.credential, session.subscription_id)
        vms = list(client.virtual_machines.list_all())

        if not vms:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No virtual machines found")

        non_compliant = []
        for vm in vms:
            sec_profile = getattr(vm, "security_profile", None)
            sec_type = getattr(sec_profile, "security_type", None) if sec_profile else None
            if sec_type not in ("TrustedLaunch", "ConfidentialVM"):
                non_compliant.append(
                    f"{vm.name} (securityType={sec_type or 'not set'})")

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "VMs without Trusted Launch:\n" +
                             "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(vms)} VMs have Trusted Launch enabled")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_encryption_at_host(session: AzureSession) -> RequirementResult:
    """ADA 1.4.5: Ensure Encryption at Host is enabled for VMs."""
    spec_id = "1.4.5"
    title = "Ensure Encryption at Host Is Enabled for Virtual Machines"
    try:
        from azure.mgmt.compute import ComputeManagementClient

        client = ComputeManagementClient(session.credential, session.subscription_id)
        vms = list(client.virtual_machines.list_all())

        if not vms:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                             "No virtual machines found")

        non_compliant = []
        for vm in vms:
            sec_profile = getattr(vm, "security_profile", None)
            enc_at_host = getattr(sec_profile, "encryption_at_host", False) \
                if sec_profile else False
            if not enc_at_host:
                non_compliant.append(f"{vm.name} (encryptionAtHost not enabled)")

        if non_compliant:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                             "VMs without Encryption at Host:\n" +
                             "\n".join(non_compliant))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
                         f"All {len(vms)} VMs have Encryption at Host enabled")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")
