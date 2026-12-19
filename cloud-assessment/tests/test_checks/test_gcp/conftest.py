"""Shared fixtures for GCP check tests.

Since GCP doesn't have a moto-equivalent and google-cloud packages may not be installed
in the test environment, we use sys.modules mocking for inline imports and
unittest.mock.patch for module-level references.
"""

import sys
from unittest.mock import MagicMock

import googleapiclient as real_googleapiclient
import pytest
from googleapiclient import discovery as real_discovery

from ada_cloud_audit.checks.gcp.base import GCPSession


@pytest.fixture
def gcp_session():
    """Create a GCPSession with mock credentials and test project ID."""
    mock_credentials = MagicMock()
    return GCPSession(credentials=mock_credentials, project_id="test-project-123")


@pytest.fixture(autouse=True)
def mock_google_modules():
    """Pre-populate sys.modules with mock google-cloud modules.

    This allows inline 'from google.cloud import X' imports to work
    even when google-cloud packages aren't installed.
    """
    mocks = {}
    modules_to_mock = [
        "google",
        "google.auth",
        "google.auth.credentials",
        "google.api_core",
        "google.api_core.exceptions",
        "google.cloud",
        "google.cloud.compute_v1",
        "google.cloud.compute_v1.types",
        "google.cloud.functions_v2",
        "google.cloud.functions_v2.types",
        "google.cloud.resourcemanager_v3",
        "google.cloud.kms_v1",
        "google.cloud.essential_contacts_v1",
        "google.cloud.essential_contacts_v1.types",
        "google.cloud.asset_v1",
        "google.cloud.logging_v2",
        "google.cloud.logging_v2.services",
        "google.cloud.logging_v2.services.config_service_v2",
        "google.cloud.monitoring_v3",
        "google.cloud.storage",
        "google.cloud.sql_v1beta4",
        "google.iam",
        "google.iam.v1",
        "google.iam.v1.iam_policy_pb2",
        "googleapiclient",
        "googleapiclient.discovery",
    ]

    # Save originals and insert mocks
    saved = {}
    for mod_name in modules_to_mock:
        saved[mod_name] = sys.modules.get(mod_name)
        mocks[mod_name] = MagicMock()
        sys.modules[mod_name] = mocks[mod_name]

    # Wire up the hierarchy so 'from google.cloud import X' works
    sys.modules["google"].cloud = sys.modules["google.cloud"]
    sys.modules["google"].auth = sys.modules["google.auth"]
    sys.modules["google"].iam = sys.modules["google.iam"]

    gc = sys.modules["google.cloud"]
    gc.compute_v1 = sys.modules["google.cloud.compute_v1"]
    gc.functions_v2 = sys.modules["google.cloud.functions_v2"]
    gc.resourcemanager_v3 = sys.modules["google.cloud.resourcemanager_v3"]
    gc.kms_v1 = sys.modules["google.cloud.kms_v1"]
    gc.essential_contacts_v1 = sys.modules["google.cloud.essential_contacts_v1"]
    gc.asset_v1 = sys.modules["google.cloud.asset_v1"]
    gc.logging_v2 = sys.modules["google.cloud.logging_v2"]
    gc.monitoring_v3 = sys.modules["google.cloud.monitoring_v3"]
    gc.storage = sys.modules["google.cloud.storage"]

    yield mocks

    # Restore originals
    for mod_name in modules_to_mock:
        if saved[mod_name] is None:
            sys.modules.pop(mod_name, None)
        else:
            sys.modules[mod_name] = saved[mod_name]


@pytest.fixture
def mock_sql_instances():
    """Factory to create mock Cloud SQL instances."""
    def _create(instances_data):
        result = []
        for data in instances_data:
            instance = {
                "name": data.get("name", "test-instance"),
                "databaseVersion": data.get("databaseVersion", "MYSQL_8_0"),
                "settings": data.get("settings", {}),
                "ipAddresses": data.get("ipAddresses", []),
            }
            result.append(instance)
        return result
    return _create


@pytest.fixture
def mock_vm_instance():
    """Factory to create mock Compute Engine VM instances."""
    def _create(name="test-vm", metadata_items=None, can_ip_forward=False,
                service_accounts=None):
        inst = MagicMock()
        inst.name = name
        inst.can_ip_forward = can_ip_forward

        if metadata_items:
            items = []
            for key, value in metadata_items.items():
                item = MagicMock()
                item.key = key
                item.value = value
                items.append(item)
            inst.metadata.items = items
        else:
            inst.metadata.items = []

        if service_accounts:
            sa_mocks = []
            for sa in service_accounts:
                sa_mock = MagicMock()
                sa_mock.email = sa.get("email", "")
                sa_mock.scopes = sa.get("scopes", [])
                sa_mocks.append(sa_mock)
            inst.service_accounts = sa_mocks
        else:
            inst.service_accounts = []

        return inst
    return _create


class FakeIamHttp:
    """Answers IAM v1 service account and key list requests, page by page.

    ``account_pages`` is a list of pages, each a list of service account emails;
    page N is returned for ``pageToken=pN``, and every page but the last carries
    a ``nextPageToken``. ``keys`` maps an email to the user-managed keys
    ``keys().list`` returns for it.
    """

    def __init__(self, project, account_pages, keys):
        self.project = project
        self.account_pages = account_pages
        self.keys = keys
        self.requests = []

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        import json
        from urllib.parse import parse_qs, unquote, urlparse

        import httplib2

        parsed = urlparse(uri)
        path = unquote(parsed.path)
        query = parse_qs(parsed.query)
        self.requests.append(uri)
        accounts = f"/v1/projects/{self.project}/serviceAccounts"
        if path == accounts:
            token = query.get("pageToken", [None])[0]
            index = int(token[1:]) if token else 0
            page = {"accounts": [
                {"name": f"projects/{self.project}/serviceAccounts/{email}", "email": email,
                 "projectId": self.project, "uniqueId": str(1000 + n)}
                for n, email in enumerate(self.account_pages[index])]}
            if index + 1 < len(self.account_pages):
                page["nextPageToken"] = f"p{index + 1}"
            return httplib2.Response({"status": "200"}), json.dumps(page).encode()
        if path.startswith(accounts + "/") and path.endswith("/keys"):
            assert query.get("keyTypes") == ["USER_MANAGED"], uri
            email = path[len(accounts) + 1:-len("/keys")]
            return httplib2.Response({"status": "200"}), json.dumps({"keys": self.keys.get(email, [])}).encode()
        error = {"error": {"code": 404, "message": f"unexpected request {uri}"}}
        return httplib2.Response({"status": "404"}), json.dumps(error).encode()


def iam_key(email, valid_after, project="test-project-123"):
    """A user-managed service account key as IAM v1 returns it."""
    return {
        "name": f"projects/{project}/serviceAccounts/{email}/keys/{abs(hash((email, valid_after))):x}",
        "validAfterTime": valid_after,
        "validBeforeTime": "9999-12-31T23:59:59Z",
        "keyAlgorithm": "KEY_ALG_RSA_2048",
        "keyOrigin": "GOOGLE_PROVIDED",
        "keyType": "USER_MANAGED",
    }


@pytest.fixture
def iam_api(mock_google_modules):
    """Install a real IAM v1 service (static discovery document) backed by FakeIamHttp."""
    def install(account_pages, keys=None):
        http = FakeIamHttp("test-project-123", account_pages, keys or {})
        # The autouse fixture replaced googleapiclient in sys.modules with mocks;
        # build the real service with the real modules.
        saved = {name: sys.modules.get(name) for name in ("googleapiclient", "googleapiclient.discovery")}
        sys.modules["googleapiclient"] = real_googleapiclient
        sys.modules["googleapiclient.discovery"] = real_discovery
        try:
            service = real_discovery.build("iam", "v1", http=http, static_discovery=True)
        finally:
            sys.modules.update(saved)

        def build(api, version, **kwargs):
            assert (api, version) == ("iam", "v1")
            return service

        discovery = mock_google_modules["googleapiclient.discovery"]
        mock_google_modules["googleapiclient"].discovery = discovery
        discovery.build.side_effect = build
        return http
    return install
