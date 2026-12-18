"""GCP checks never pass, and never fail, on data they could not read (REQ-024)."""

from unittest.mock import MagicMock

import pytest
from google.api_core.exceptions import Forbidden, PermissionDenied
from googleapiclient.errors import HttpError

from ada_cloud_audit.checks import base
from ada_cloud_audit.checks.gcp.iam import check_kms_public_access, check_sa_key_rotation
from ada_cloud_audit.checks.gcp.logging import check_cloud_asset_inventory
from ada_cloud_audit.checks.gcp.storage import check_bucket_public_access
from ada_cloud_audit.models import Verdict


def _assert_named(result, *names):
    for name in names:
        assert name in result.evidence, result.evidence
    assert "Could not read" in result.evidence
    assert result.details["unread"]


# --- unread_label for Google errors ---

def test_unread_label_api_core_error():
    label = base.unread_label(PermissionDenied("Permission 'cloudkms.cryptoKeys.getIamPolicy' denied"), "key1")
    assert label.startswith("PermissionDenied: 403 ") and "cloudkms.cryptoKeys.getIamPolicy" in label
    assert label.endswith("(key1)")


def test_unread_label_googleapiclient_http_error():
    resp = MagicMock()
    resp.status = 403
    resp.reason = "Forbidden"
    err = HttpError(resp, b'{"error": {"code": 403, "message": "iam.serviceAccountKeys.list denied"}}')
    label = base.unread_label(err, "sa1")
    assert label.startswith("HttpError: 403 ") and "iam.serviceAccountKeys.list denied" in label


# --- 2.7.6 KMS keys publicly accessible ---

def _key(name):
    key = MagicMock()
    key.name = name
    return key


def _policy(*members):
    binding = MagicMock()
    binding.members = list(members)
    binding.role = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
    policy = MagicMock()
    policy.bindings = [binding]
    return policy


@pytest.fixture
def kms(mock_google_modules):
    client = MagicMock()
    mock_google_modules["google.cloud.kms_v1"].KeyManagementServiceClient.return_value = client
    ring = MagicMock()
    ring.name = "ring1"
    client.list_key_rings.return_value = [ring]

    def policies(by_name):
        def get(request):
            value = by_name[request["resource"]]
            if isinstance(value, Exception):
                raise value
            return value
        client.get_iam_policy.side_effect = get
    client.policies = policies
    return client


def test_kms_unreadable_key_policy_is_inconclusive(gcp_session, kms):
    kms.list_crypto_keys.return_value = [_key("keys/hidden")]
    kms.policies({"keys/hidden": PermissionDenied("denied")})
    result = check_kms_public_access(gcp_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "keys/hidden", "PermissionDenied")


def test_kms_failure_elsewhere_is_fail_with_unread_named(gcp_session, kms):
    kms.list_crypto_keys.return_value = [_key("keys/hidden"), _key("keys/open")]
    kms.policies({"keys/hidden": PermissionDenied("denied"), "keys/open": _policy("allUsers")})
    result = check_kms_public_access(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "keys/open" in result.evidence
    _assert_named(result, "keys/hidden")


def test_kms_readable_private_keys_still_pass(gcp_session, kms):
    kms.list_crypto_keys.return_value = [_key("keys/ok")]
    kms.policies({"keys/ok": _policy("user:a@example.com")})
    assert check_kms_public_access(gcp_session).verdict == Verdict.PASS


def test_kms_calls_get_iam_policy_with_request_dict(gcp_session, kms):
    kms.list_crypto_keys.return_value = [_key("keys/ok")]
    kms.policies({"keys/ok": _policy("user:a@example.com")})
    check_kms_public_access(gcp_session)
    kms.get_iam_policy.assert_called_once_with(request={"resource": "keys/ok"})


# --- 2.10.3 service account key rotation ---

@pytest.fixture
def iam_service(mock_google_modules):
    service = MagicMock()
    discovery = mock_google_modules["googleapiclient.discovery"]
    mock_google_modules["googleapiclient"].discovery = discovery
    discovery.build.return_value = service
    service.projects().serviceAccounts().list.return_value.execute.return_value = {
        "accounts": [{"email": "sa@p.iam.gserviceaccount.com"}]}

    def keys(*times):
        service.projects().serviceAccounts().keys().list.return_value.execute.return_value = {
            "keys": [{"validAfterTime": t} for t in times]}
    return keys


@pytest.mark.parametrize("stamp", ["not-a-date", "2020-01-01T00:00:00", ""])
def test_sa_key_unreadable_timestamp_is_inconclusive(gcp_session, iam_service, stamp):
    iam_service(stamp)
    result = check_sa_key_rotation(gcp_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "sa@p.iam.gserviceaccount.com")


def test_sa_key_unparsable_timestamp_names_it(gcp_session, iam_service):
    iam_service("not-a-date")
    _assert_named(check_sa_key_rotation(gcp_session), "not-a-date")


def test_sa_key_unreadable_timestamp_with_failure_elsewhere_is_fail(gcp_session, iam_service):
    iam_service("not-a-date", "2020-01-01T00:00:00Z")
    result = check_sa_key_rotation(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "2020-01-01T00:00:00Z" in result.evidence
    _assert_named(result, "not-a-date")


def test_sa_key_recent_key_still_passes(gcp_session, iam_service):
    from datetime import datetime, timezone
    iam_service(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    assert check_sa_key_rotation(gcp_session).verdict == Verdict.PASS


# --- 3.1.1 Cloud Asset Inventory ---

DISABLED = ("Cloud Asset API has not been used in project 123 before or it is disabled. "
            "Enable it by visiting https://console.cloud.google.com/apis/api/cloudasset.googleapis.com "
            "[reason: SERVICE_DISABLED]")


@pytest.fixture
def asset(mock_google_modules):
    client = MagicMock()
    mock_google_modules["google.cloud.asset_v1"].AssetServiceClient.return_value = client
    return client


def test_asset_inventory_api_disabled_is_fail(gcp_session, asset):
    asset.search_all_resources.side_effect = Forbidden(DISABLED)
    result = check_cloud_asset_inventory(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert result.details["api_enabled"] is False


@pytest.mark.parametrize("error", [
    PermissionDenied("Permission 'cloudasset.assets.searchAllResources' denied on resource"),
    Forbidden("The caller does not have permission"),
    Forbidden("Request is prohibited by organization's policy. vpcServiceControlsUniqueIdentifier: x"),
])
def test_asset_inventory_permission_error_is_inconclusive(gcp_session, asset, error):
    asset.search_all_resources.side_effect = error
    result = check_cloud_asset_inventory(gcp_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, type(error).__name__)


# --- 5.5.3 buckets publicly accessible ---

def _bucket(name, *members, error=None):
    bucket = MagicMock()
    bucket.name = name
    if error:
        bucket.get_iam_policy.side_effect = error
    else:
        bucket.get_iam_policy.return_value.bindings = [
            {"role": "roles/storage.objectViewer", "members": set(members)}]
    return bucket


@pytest.fixture
def storage(mock_google_modules):
    client = MagicMock()
    mock_google_modules["google.cloud.storage"].Client.return_value = client
    return client


def test_bucket_unreadable_policy_is_inconclusive(gcp_session, storage):
    storage.list_buckets.return_value = [_bucket("hidden", error=Forbidden("no storage.buckets.getIamPolicy"))]
    result = check_bucket_public_access(gcp_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    _assert_named(result, "hidden", "Forbidden")


def test_bucket_failure_elsewhere_is_fail_with_unread_named(gcp_session, storage):
    storage.list_buckets.return_value = [
        _bucket("hidden", error=Forbidden("no storage.buckets.getIamPolicy")),
        _bucket("open", "allUsers"),
    ]
    result = check_bucket_public_access(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "open" in result.evidence
    _assert_named(result, "hidden")
    assert not any("hidden" in b for b in result.details["public_buckets"])
