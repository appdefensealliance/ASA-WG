"""Tests for GCP Networking checks."""

from unittest.mock import patch, MagicMock

import pytest

from ada_cloud_audit.checks.gcp.networking import (
    check_ssl_policies,
    check_legacy_networks,
    check_dnssec,
    check_dnssec_key_signing,
    check_dnssec_zone_signing,
)
from ada_cloud_audit.models import Verdict


def _scoped(scope, **lists):
    """One (scope, response) pair as aggregated_list yields it."""
    response = MagicMock()
    for attr in ("ssl_policies", "target_https_proxies"):
        setattr(response, attr, lists.get(attr, []))
    return scope, response


def _policy(name, scope, min_tls):
    policy = MagicMock()
    policy.name = name
    policy.min_tls_version = min_tls
    policy.self_link = f"https://compute/projects/p/{scope}/sslPolicies/{name}"
    return policy


def _proxy(name, policy=None):
    proxy = MagicMock()
    proxy.name = name
    proxy.ssl_policy = policy.self_link if policy else ""
    return proxy


def _wire(mock_google_modules, *, policies=(), https=(), ssl=()):
    mock_compute = mock_google_modules["google.cloud.compute_v1"]
    ssl_client, https_client, ssl_proxy_client = MagicMock(), MagicMock(), MagicMock()
    mock_compute.SslPoliciesClient.return_value = ssl_client
    mock_compute.TargetHttpsProxiesClient.return_value = https_client
    mock_compute.TargetSslProxiesClient.return_value = ssl_proxy_client
    ssl_client.aggregated_list.return_value = list(policies)
    https_client.aggregated_list.return_value = list(https)
    ssl_proxy_client.list.return_value = list(ssl)
    return ssl_client, https_client, ssl_proxy_client


def test_check_ssl_policies_pass_no_proxies(gcp_session, mock_google_modules):
    _wire(mock_google_modules)
    result = check_ssl_policies(gcp_session)
    assert result.spec_id == "4.1.1"
    assert result.verdict == Verdict.PASS


def test_gcp_411_regional_proxy(gcp_session, mock_google_modules):
    weak = _policy("weak-regional", "regions/europe-west1", "TLS_1_0")
    proxy = _proxy("regional-proxy", weak)
    _wire(
        mock_google_modules,
        policies=[_scoped("regions/europe-west1", ssl_policies=[weak])],
        https=[_scoped("regions/europe-west1", target_https_proxies=[proxy])],
    )
    result = check_ssl_policies(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "regional-proxy" in result.evidence and "weak-regional" in result.evidence
    assert "TLS_1_0" in result.evidence


def test_gcp_411_regional_proxy_with_good_policy_passes(gcp_session, mock_google_modules):
    good = _policy("good-regional", "regions/europe-west1", "TLS_1_2")
    proxy = _proxy("regional-proxy", good)
    _wire(
        mock_google_modules,
        policies=[_scoped("regions/europe-west1", ssl_policies=[good])],
        https=[_scoped("regions/europe-west1", target_https_proxies=[proxy])],
    )
    assert check_ssl_policies(gcp_session).verdict == Verdict.PASS


def test_gcp_411_global_and_regional_scopes_both_read(gcp_session, mock_google_modules):
    good = _policy("good-global", "global", "TLS_1_2")
    global_proxy = _proxy("global-proxy", good)
    bare = _proxy("regional-bare")  # no SSL policy: GCP default
    _wire(
        mock_google_modules,
        policies=[_scoped("global", ssl_policies=[good])],
        https=[_scoped("global", target_https_proxies=[global_proxy]),
               _scoped("regions/us-east1", target_https_proxies=[bare])],
    )
    result = check_ssl_policies(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "regional-bare" in result.evidence and "global-proxy" not in result.evidence
    assert result.details["total_proxies"] == 2


def test_gcp_411_aggregated_list_called_for_project(gcp_session, mock_google_modules):
    ssl_client, https_client, _ = _wire(mock_google_modules)
    check_ssl_policies(gcp_session)
    ssl_client.aggregated_list.assert_called_once_with(project="test-project-123")
    https_client.aggregated_list.assert_called_once_with(project="test-project-123")


def test_check_legacy_networks_pass_no_networks(gcp_session, mock_google_modules):
    mock_compute = mock_google_modules["google.cloud.compute_v1"]
    mock_client = MagicMock()
    mock_compute.NetworksClient.return_value = mock_client
    mock_client.list.return_value = []

    result = check_legacy_networks(gcp_session)
    assert result.spec_id == "4.2.1"
    assert result.verdict == Verdict.PASS


def test_check_legacy_networks_pass_vpc(gcp_session, mock_google_modules):
    mock_compute = mock_google_modules["google.cloud.compute_v1"]
    mock_client = MagicMock()
    mock_compute.NetworksClient.return_value = mock_client

    mock_network = MagicMock()
    mock_network.name = "default"
    mock_network.subnetworks = ["subnet-1"]
    mock_network.auto_create_subnetworks = True
    mock_network.I_pv4_range = None
    mock_client.list.return_value = [mock_network]

    result = check_legacy_networks(gcp_session)
    assert result.verdict == Verdict.PASS


@patch("ada_cloud_audit.checks.gcp.networking._check_dns_zones")
def test_check_dnssec_pass_no_zones(mock_zones, gcp_session):
    mock_zones.return_value = []
    result = check_dnssec(gcp_session)
    assert result.spec_id == "4.2.2"
    assert result.verdict == Verdict.PASS


@patch("ada_cloud_audit.checks.gcp.networking._check_dns_zones")
def test_check_dnssec_pass(mock_zones, gcp_session):
    mock_zone = MagicMock()
    mock_zone.name = "example-zone"
    mock_zone.dnssec_config = {"state": "on"}
    mock_zones.return_value = [mock_zone]

    result = check_dnssec(gcp_session)
    assert result.verdict == Verdict.PASS


@patch("ada_cloud_audit.checks.gcp.networking._check_dns_zones")
def test_check_dnssec_fail(mock_zones, gcp_session):
    mock_zone = MagicMock()
    mock_zone.name = "example-zone"
    mock_zone.dnssec_config = {"state": "off"}
    mock_zones.return_value = [mock_zone]

    result = check_dnssec(gcp_session)
    assert result.verdict == Verdict.FAIL


@patch("ada_cloud_audit.checks.gcp.networking._check_dns_zones")
def test_check_dnssec_key_signing_pass(mock_zones, gcp_session):
    mock_zone = MagicMock()
    mock_zone.name = "example-zone"
    mock_zone.dnssec_config = {
        "state": "on",
        "defaultKeySpecs": [
            {"keyType": "keySigning", "algorithm": "ECDSAP256SHA256"}
        ],
    }
    mock_zones.return_value = [mock_zone]

    result = check_dnssec_key_signing(gcp_session)
    assert result.spec_id == "4.2.3"
    assert result.verdict == Verdict.PASS


@patch("ada_cloud_audit.checks.gcp.networking._check_dns_zones")
def test_check_dnssec_key_signing_fail(mock_zones, gcp_session):
    mock_zone = MagicMock()
    mock_zone.name = "example-zone"
    mock_zone.dnssec_config = {
        "state": "on",
        "defaultKeySpecs": [
            {"keyType": "keySigning", "algorithm": "RSASHA1"}
        ],
    }
    mock_zones.return_value = [mock_zone]

    result = check_dnssec_key_signing(gcp_session)
    assert result.verdict == Verdict.FAIL


@patch("ada_cloud_audit.checks.gcp.networking._check_dns_zones")
def test_check_dnssec_zone_signing_pass(mock_zones, gcp_session):
    mock_zone = MagicMock()
    mock_zone.name = "example-zone"
    mock_zone.dnssec_config = {
        "state": "on",
        "defaultKeySpecs": [
            {"keyType": "zoneSigning", "algorithm": "ECDSAP256SHA256"}
        ],
    }
    mock_zones.return_value = [mock_zone]

    result = check_dnssec_zone_signing(gcp_session)
    assert result.spec_id == "4.2.4"
    assert result.verdict == Verdict.PASS


