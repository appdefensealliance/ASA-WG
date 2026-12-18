"""Tests for GCP Logging checks."""

import sys
from unittest.mock import patch, MagicMock

import pytest
from google.auth.credentials import AnonymousCredentials
from google.cloud import asset_v1 as real_asset_v1
from google.iam.v1 import iam_policy_pb2 as real_iam_policy_pb2
from google.iam.v1 import options_pb2 as real_options_pb2

from ada_cloud_audit.checks.gcp.logging import (
    check_cloud_asset_inventory,
    check_audit_logging,
    check_log_sinks,
    check_ownership_changes,
    check_audit_config_changes,
    check_custom_role_changes,
    check_log_retention,
)
from ada_cloud_audit.models import Verdict


def test_check_cloud_asset_inventory_pass(gcp_session, mock_google_modules):
    mock_asset = mock_google_modules["google.cloud.asset_v1"]
    mock_client = MagicMock()
    mock_asset.AssetServiceClient.return_value = mock_client
    mock_client.search_all_resources.return_value = [MagicMock()]

    result = check_cloud_asset_inventory(gcp_session)
    assert result.spec_id == "3.1.1"
    assert result.verdict == Verdict.PASS


def test_cloud_asset_inventory_makes_one_page_request(gcp_session, mock_google_modules):
    """3.1.1 needs one successful SearchAllResources call, not every page of the project's resources."""
    from types import SimpleNamespace

    client = real_asset_v1.AssetServiceClient(credentials=AnonymousCredentials())
    mock_google_modules["google.cloud"].asset_v1 = SimpleNamespace(
        AssetServiceClient=lambda credentials: client,
        SearchAllResourcesRequest=real_asset_v1.SearchAllResourcesRequest,
    )
    pages = [
        real_asset_v1.SearchAllResourcesResponse(
            results=[real_asset_v1.ResourceSearchResult(name=f"//compute.googleapis.com/vm{n}")],
            next_page_token=f"p{n + 1}")
        for n in range(5)
    ]
    with patch.object(type(client.transport.search_all_resources), "__call__") as rpc:
        rpc.side_effect = pages
        result = check_cloud_asset_inventory(gcp_session)
    assert result.verdict == Verdict.PASS, result.evidence
    assert rpc.call_count == 1


def test_check_audit_logging_pass(gcp_session, mock_google_modules):
    mock_rm = mock_google_modules["google.cloud.resourcemanager_v3"]
    mock_client = MagicMock()
    mock_rm.ProjectsClient.return_value = mock_client

    mock_policy = MagicMock()
    mock_config = MagicMock()
    mock_config.service = "allServices"
    mock_log_config = MagicMock()
    mock_log_config.log_type = 1
    mock_config.audit_log_configs = [mock_log_config]
    mock_policy.audit_configs = [mock_config]
    mock_client.get_iam_policy.return_value = mock_policy

    result = check_audit_logging(gcp_session)
    assert result.spec_id == "3.9.10"
    assert result.verdict == Verdict.PASS


def test_check_audit_logging_requests_policy_version_3_with_the_real_messages(
        gcp_session, mock_google_modules, monkeypatch):
    """GetPolicyOptions lives in options_pb2; the mocked iam_policy_pb2 would accept any name."""
    iam = sys.modules["google.iam.v1"]
    monkeypatch.setattr(iam, "iam_policy_pb2", real_iam_policy_pb2)
    monkeypatch.setattr(iam, "options_pb2", real_options_pb2)
    monkeypatch.setitem(sys.modules, "google.iam.v1.iam_policy_pb2", real_iam_policy_pb2)
    monkeypatch.setitem(sys.modules, "google.iam.v1.options_pb2", real_options_pb2)
    client = mock_google_modules["google.cloud.resourcemanager_v3"].ProjectsClient.return_value
    client.get_iam_policy.return_value.audit_configs = []

    result = check_audit_logging(gcp_session)

    assert result.verdict == Verdict.FAIL, result.evidence  # no audit configs: read, not an error
    request = client.get_iam_policy.call_args.kwargs["request"]
    assert request.resource == "projects/test-project-123"
    assert request.options.requested_policy_version == 3


def test_check_audit_logging_fail_no_config(gcp_session, mock_google_modules):
    mock_rm = mock_google_modules["google.cloud.resourcemanager_v3"]
    mock_client = MagicMock()
    mock_rm.ProjectsClient.return_value = mock_client

    mock_policy = MagicMock()
    mock_policy.audit_configs = []
    mock_client.get_iam_policy.return_value = mock_policy

    result = check_audit_logging(gcp_session)
    assert result.verdict == Verdict.FAIL


def test_check_log_sinks_pass(gcp_session, mock_google_modules):
    mock_logging = mock_google_modules["google.cloud.logging_v2"]
    mock_client = MagicMock()
    mock_logging.Client.return_value = mock_client

    mock_sink = MagicMock()
    mock_sink.name = "catch-all-sink"
    mock_sink.filter_ = ""
    mock_client.list_sinks.return_value = [mock_sink]

    result = check_log_sinks(gcp_session)
    assert result.spec_id == "3.10.1"
    assert result.verdict == Verdict.PASS


def test_check_log_sinks_fail_no_sinks(gcp_session, mock_google_modules):
    mock_logging = mock_google_modules["google.cloud.logging_v2"]
    mock_client = MagicMock()
    mock_logging.Client.return_value = mock_client
    mock_client.list_sinks.return_value = []

    result = check_log_sinks(gcp_session)
    assert result.verdict == Verdict.FAIL


def test_check_log_sinks_fail_only_filtered(gcp_session, mock_google_modules):
    mock_logging = mock_google_modules["google.cloud.logging_v2"]
    mock_client = MagicMock()
    mock_logging.Client.return_value = mock_client

    mock_sink = MagicMock()
    mock_sink.name = "filtered-sink"
    mock_sink.filter_ = 'resource.type = "gce_instance"'
    mock_client.list_sinks.return_value = [mock_sink]

    result = check_log_sinks(gcp_session)
    assert result.verdict == Verdict.FAIL


def test_check_log_retention_pass(gcp_session, mock_google_modules):
    mock_config = mock_google_modules["google.cloud.logging_v2.services.config_service_v2"]
    mock_client = MagicMock()
    mock_config.ConfigServiceV2Client.return_value = mock_client

    mock_bucket = MagicMock()
    mock_bucket.name = "projects/test/locations/global/buckets/_Default"
    mock_bucket.retention_days = 365
    mock_client.list_buckets.return_value = [mock_bucket]

    result = check_log_retention(gcp_session)
    assert result.spec_id == "3.10.5"
    assert result.verdict == Verdict.PASS


def test_check_log_retention_fail(gcp_session, mock_google_modules):
    mock_config = mock_google_modules["google.cloud.logging_v2.services.config_service_v2"]
    mock_client = MagicMock()
    mock_config.ConfigServiceV2Client.return_value = mock_client

    mock_bucket = MagicMock()
    mock_bucket.name = "projects/test/locations/global/buckets/_Default"
    mock_bucket.retention_days = 30
    mock_client.list_buckets.return_value = [mock_bucket]

    result = check_log_retention(gcp_session)
    assert result.verdict == Verdict.FAIL


def test_check_ownership_changes_fail_no_metric(gcp_session, mock_google_modules):
    mock_logging = mock_google_modules["google.cloud.logging_v2"]
    mock_log_client = MagicMock()
    mock_logging.Client.return_value = mock_log_client
    mock_log_client.list_metrics.return_value = []

    result = check_ownership_changes(gcp_session)
    assert result.spec_id == "3.10.2"
    assert result.verdict == Verdict.FAIL


def test_check_audit_config_changes_fail_no_metric(gcp_session, mock_google_modules):
    mock_logging = mock_google_modules["google.cloud.logging_v2"]
    mock_log_client = MagicMock()
    mock_logging.Client.return_value = mock_log_client
    mock_log_client.list_metrics.return_value = []

    result = check_audit_config_changes(gcp_session)
    assert result.spec_id == "3.10.3"
    assert result.verdict == Verdict.FAIL


def test_check_custom_role_changes_fail_no_metric(gcp_session, mock_google_modules):
    mock_logging = mock_google_modules["google.cloud.logging_v2"]
    mock_log_client = MagicMock()
    mock_logging.Client.return_value = mock_log_client
    mock_log_client.list_metrics.return_value = []

    result = check_custom_role_changes(gcp_session)
    assert result.spec_id == "3.10.4"
    assert result.verdict == Verdict.FAIL
