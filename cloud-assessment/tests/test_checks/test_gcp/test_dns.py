"""Tests for the GCP checks that read Cloud DNS (4.2.2-4.2.4 and 3.9.11).

The checks read managed zones and policies through the Cloud DNS v1 API
(googleapiclient).  These tests build the real v1 service from the static
discovery document and answer its HTTP requests with fixtures shaped like real
Cloud DNS responses, so a wrong method, parameter or field name fails here.
"""

import json
import sys
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

import googleapiclient as real_googleapiclient
import httplib2
import pytest
from googleapiclient import discovery as real_discovery

from ada_cloud_audit.checks.gcp.logging import check_dns_logging
from ada_cloud_audit.checks.gcp.networking import (
    check_dnssec,
    check_dnssec_key_signing,
    check_dnssec_zone_signing,
)
from ada_cloud_audit.models import Verdict

PROJECT = "test-project-123"


def _zone(name, *, visibility="public", state=None, ksk="rsasha256", zsk="rsasha256"):
    """A managed zone as the Cloud DNS v1 API returns it."""
    zone = {
        "kind": "dns#managedZone",
        "id": "1234567890",
        "name": name,
        "dnsName": f"{name}.example.com.",
        "visibility": visibility,
        "nameServers": ["ns-cloud-a1.googledomains.com."],
    }
    if visibility == "private":
        zone["privateVisibilityConfig"] = {"networks": [{"networkUrl": "https://www.googleapis.com/compute/v1/projects/p/global/networks/default"}]}
    if state is not None:
        zone["dnssecConfig"] = {
            "kind": "dns#managedZoneDnsSecConfig",
            "state": state,
            "nonExistence": "nsec3",
            "defaultKeySpecs": [
                {"kind": "dns#dnsKeySpec", "keyType": "keySigning", "algorithm": ksk, "keyLength": 2048},
                {"kind": "dns#dnsKeySpec", "keyType": "zoneSigning", "algorithm": zsk, "keyLength": 1024},
            ],
        }
    return zone


def _policy(name, networks, logging=True):
    policy = {
        "kind": "dns#policy",
        "id": "42",
        "name": name,
        "networks": [{"kind": "dns#policyNetwork", "networkUrl": url} for url in networks],
    }
    if logging:
        policy["enableLogging"] = True
    return policy


def _network_url(name, project=PROJECT):
    return f"https://www.googleapis.com/compute/v1/projects/{project}/global/networks/{name}"


class _FakeDnsHttp:
    """Answers Cloud DNS v1 list requests page by page.

    ``pages`` maps a collection ("managedZones" or "policies") to its pages: a
    list of item lists, or an Exception-like status code (int) to answer with
    that HTTP error.  Page N is returned for ``pageToken=pN``.
    """

    def __init__(self, pages):
        self.pages = pages
        self.requests = []

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        parsed = urlparse(uri)
        self.requests.append(uri)
        collection = parsed.path.rsplit("/", 1)[-1]
        assert parsed.path.startswith(f"/dns/v1/projects/{PROJECT}/"), uri
        pages = self.pages.get(collection, [[]])
        if isinstance(pages, int):
            body = {"error": {"code": pages, "message": "The caller does not have permission",
                              "errors": [{"reason": "forbidden"}]}}
            return httplib2.Response({"status": str(pages)}), json.dumps(body).encode()
        token = parse_qs(parsed.query).get("pageToken", [None])[0]
        index = int(token[1:]) if token else 0
        if index >= len(pages):  # a page after the last one: fail loudly, not silently
            body = {"error": {"code": 500, "message": f"no page {index}"}}
            return httplib2.Response({"status": "500"}), json.dumps(body).encode()
        if isinstance(pages[index], int):
            status = pages[index]
            body = {"error": {"code": status, "message": "Backend Error"}}
            return httplib2.Response({"status": str(status)}), json.dumps(body).encode()
        response = {collection: pages[index]}
        if index + 1 < len(pages):
            response["nextPageToken"] = f"p{index + 1}"
        return httplib2.Response({"status": "200"}), json.dumps(response).encode()


@pytest.fixture
def dns_api(mock_google_modules):
    """Install a real Cloud DNS v1 service backed by canned responses."""
    def install(*, zones=None, policies=None):
        pages = {}
        if zones is not None:
            pages["managedZones"] = zones
        if policies is not None:
            pages["policies"] = policies
        http = _FakeDnsHttp(pages)
        discovery = mock_google_modules["googleapiclient.discovery"]
        mock_google_modules["googleapiclient"].discovery = discovery

        # The autouse fixture replaced googleapiclient in sys.modules with mocks;
        # build the real service from the static document with the real modules.
        with patch.dict(sys.modules, {"googleapiclient": real_googleapiclient,
                                      "googleapiclient.discovery": real_discovery}):
            service = real_discovery.build("dns", "v1", http=http, static_discovery=True)

        def build(api, version, **kwargs):
            assert (api, version) == ("dns", "v1")
            return service

        discovery.build.side_effect = build
        return http
    return install


# --- 4.2.2 DNSSEC enabled for public zones ---

def test_dnssec_on_for_public_zone_passes(gcp_session, dns_api):
    dns_api(zones=[[_zone("signed", state="on")]])
    result = check_dnssec(gcp_session)
    assert result.spec_id == "4.2.2"
    assert result.verdict == Verdict.PASS, result.evidence


@pytest.mark.parametrize("state", ["off", "transfer"])
def test_dnssec_not_on_fails_naming_the_zone(gcp_session, dns_api, state):
    dns_api(zones=[[_zone("signed", state="on"), _zone("plain", state=state)]])
    result = check_dnssec(gcp_session)
    assert result.verdict == Verdict.FAIL
    expected = "plain (DNSSEC off)" if state == "off" else f"plain (DNSSEC state {state}, not on)"
    assert result.details["non_compliant"] == [expected]


def test_dnssec_zone_without_dnssec_config_fails(gcp_session, dns_api):
    dns_api(zones=[[_zone("bare")]])
    result = check_dnssec(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "bare" in result.evidence


def test_dnssec_zone_without_visibility_is_public(gcp_session, dns_api):
    zone = _zone("old")
    del zone["visibility"]
    dns_api(zones=[[zone]])
    assert check_dnssec(gcp_session).verdict == Verdict.FAIL


def test_private_zone_is_excluded_from_dnssec(gcp_session, dns_api):
    dns_api(zones=[[_zone("internal", visibility="private"), _zone("signed", state="on")]])
    assert check_dnssec(gcp_session).verdict == Verdict.PASS


def test_no_zones_passes(gcp_session, dns_api):
    dns_api(zones=[[]])
    result = check_dnssec(gcp_session)
    assert result.verdict == Verdict.PASS
    assert "No public" in result.evidence


def test_only_private_zones_passes(gcp_session, dns_api):
    dns_api(zones=[[_zone("internal", visibility="private")]])
    assert check_dnssec(gcp_session).verdict == Verdict.PASS


def test_zones_are_listed_for_the_project_across_pages(gcp_session, dns_api):
    http = dns_api(zones=[[_zone("a", state="on")], [_zone("b", state="off")], [_zone("c", state="on")]])
    result = check_dnssec(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "b" in result.evidence
    assert len(http.requests) == 3
    assert all(f"/projects/{PROJECT}/managedZones" in uri for uri in http.requests)


def test_dnssec_unreadable_zones_is_inconclusive(gcp_session, dns_api):
    dns_api(zones=403)
    result = check_dnssec(gcp_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "Could not read" in result.evidence and "403" in result.evidence


def test_dnssec_failing_next_page_keeps_failure_and_names_unread(gcp_session, dns_api):
    dns_api(zones=[[_zone("plain", state="off")], 503])
    result = check_dnssec(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "plain" in result.evidence and "Could not read" in result.evidence


def test_dnssec_failing_next_page_without_failure_is_inconclusive(gcp_session, dns_api):
    dns_api(zones=[[_zone("signed", state="on")], 503])
    result = check_dnssec(gcp_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "Could not read" in result.evidence


# --- 4.2.3 / 4.2.4 RSASHA1 ---

CHECKS = [
    pytest.param(check_dnssec_key_signing, "4.2.3", "ksk", id="key-signing"),
    pytest.param(check_dnssec_zone_signing, "4.2.4", "zsk", id="zone-signing"),
]


@pytest.mark.parametrize("check, spec_id, key", CHECKS)
def test_rsasha256_passes(gcp_session, dns_api, check, spec_id, key):
    dns_api(zones=[[_zone("signed", state="on")]])
    result = check(gcp_session)
    assert result.spec_id == spec_id
    assert result.verdict == Verdict.PASS, result.evidence


@pytest.mark.parametrize("check, spec_id, key", CHECKS)
def test_rsasha1_fails_naming_the_zone(gcp_session, dns_api, check, spec_id, key):
    dns_api(zones=[[_zone("good", state="on"), _zone("legacy", state="on", **{key: "rsasha1"})]])
    result = check(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "legacy" in result.evidence and "good" not in result.evidence


def test_rsasha1_only_counts_for_its_own_key_type(gcp_session, dns_api):
    dns_api(zones=[[_zone("legacy", state="on", ksk="rsasha1")]])
    assert check_dnssec_key_signing(gcp_session).verdict == Verdict.FAIL
    assert check_dnssec_zone_signing(gcp_session).verdict == Verdict.PASS


@pytest.mark.parametrize("check, spec_id, key", CHECKS)
def test_algorithm_names_match_in_any_case(gcp_session, dns_api, check, spec_id, key):
    dns_api(zones=[[_zone("legacy", state="on", **{key: "RSASHA1"})]])
    assert check(gcp_session).verdict == Verdict.FAIL


@pytest.mark.parametrize("check, spec_id, key", CHECKS)
def test_private_zone_with_rsasha1_is_excluded(gcp_session, dns_api, check, spec_id, key):
    dns_api(zones=[[_zone("internal", visibility="private", state="on", **{key: "rsasha1"})]])
    assert check(gcp_session).verdict == Verdict.PASS


@pytest.mark.parametrize("check, spec_id, key", CHECKS)
def test_zone_with_dnssec_off_is_left_to_4_2_2(gcp_session, dns_api, check, spec_id, key):
    dns_api(zones=[[_zone("plain", state="off", **{key: "rsasha1"})]])
    result = check(gcp_session)
    assert result.verdict == Verdict.PASS
    assert "0 signed public zones" in result.evidence


@pytest.mark.parametrize("check, spec_id, key", CHECKS)
def test_transfer_state_zone_is_signed_and_assessed(gcp_session, dns_api, check, spec_id, key):
    dns_api(zones=[[_zone("moving", state="transfer", **{key: "rsasha1"})]])
    result = check(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "moving" in result.evidence


@pytest.mark.parametrize("check, spec_id, key", CHECKS)
def test_transfer_state_zone_with_rsasha256_passes(gcp_session, dns_api, check, spec_id, key):
    dns_api(zones=[[_zone("moving", state="transfer")]])
    assert check(gcp_session).verdict == Verdict.PASS


def test_algorithm_pass_evidence_counts_signed_public_zones(gcp_session, dns_api):
    dns_api(zones=[[_zone("a", state="on"), _zone("b", state="transfer"), _zone("c", state="on"),
                    _zone("d", state="off"), _zone("e", visibility="private", state="on")]])
    result = check_dnssec_key_signing(gcp_session)
    assert result.verdict == Verdict.PASS
    assert result.evidence == "No RSASHA1 keySigning keys in 3 signed public zones"


def test_dnssec_transfer_evidence_says_not_on(gcp_session, dns_api):
    dns_api(zones=[[_zone("moving", state="transfer")]])
    result = check_dnssec(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "DNSSEC state transfer, not on" in result.evidence


@pytest.mark.parametrize("check, spec_id, key", CHECKS)
def test_algorithm_check_unreadable_zones_is_inconclusive(gcp_session, dns_api, check, spec_id, key):
    dns_api(zones=403)
    result = check(gcp_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "Could not read" in result.evidence


# --- 3.9.11 DNS logging for all VPC networks ---

@pytest.fixture
def networks(mock_google_modules):
    """The project's VPC networks, as compute_v1 returns them."""
    def install(*names):
        listed = []
        for name in names:
            network = MagicMock()
            network.name = name
            network.self_link = _network_url(name)
            listed.append(network)
        mock_google_modules["google.cloud.compute_v1"].NetworksClient.return_value.list.return_value = listed
    return install


def test_dns_logging_policy_with_logging_covers_network(gcp_session, dns_api, networks):
    networks("default")
    dns_api(policies=[[_policy("log-all", [_network_url("default")])]])
    result = check_dns_logging(gcp_session)
    assert result.spec_id == "3.9.11"
    assert result.verdict == Verdict.PASS, result.evidence


def test_dns_logging_network_without_policy_fails(gcp_session, dns_api, networks):
    networks("default", "prod")
    dns_api(policies=[[_policy("log-default", [_network_url("default")])]])
    result = check_dns_logging(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert result.details["without_logging"] == ["prod"]


def test_dns_logging_policy_with_logging_off_does_not_count(gcp_session, dns_api, networks):
    networks("default")
    dns_api(policies=[[_policy("quiet", [_network_url("default")], logging=False)]])
    result = check_dns_logging(gcp_session)
    assert result.verdict == Verdict.FAIL
    assert "default" in result.evidence


def test_dns_logging_no_policies_fails_every_network(gcp_session, dns_api, networks):
    networks("default")
    dns_api(policies=[[]])
    assert check_dns_logging(gcp_session).verdict == Verdict.FAIL


def test_dns_logging_policies_are_read_across_pages(gcp_session, dns_api, networks):
    networks("a", "b")
    http = dns_api(policies=[[_policy("p1", [_network_url("a")])], [_policy("p2", [_network_url("b")])]])
    assert check_dns_logging(gcp_session).verdict == Verdict.PASS
    assert len(http.requests) == 2
    assert all(f"/projects/{PROJECT}/policies" in uri for uri in http.requests)


def test_dns_logging_matches_networks_by_name_in_the_same_project(gcp_session, dns_api, networks):
    """A policy bound to another project's network of the same name does not cover this one."""
    networks("default")
    dns_api(policies=[[_policy("other", [_network_url("default", project="other-project")])]])
    assert check_dns_logging(gcp_session).verdict == Verdict.FAIL


def test_dns_logging_hostless_network_url_covers_network(gcp_session, dns_api, networks):
    networks("default")
    dns_api(policies=[[_policy("log-all", [f"projects/{PROJECT}/global/networks/default"])]])
    assert check_dns_logging(gcp_session).verdict == Verdict.PASS


def test_dns_logging_no_networks_passes(gcp_session, dns_api, networks):
    networks()
    dns_api(policies=[[]])
    assert check_dns_logging(gcp_session).verdict == Verdict.PASS


def test_dns_logging_unreadable_policies_is_inconclusive_not_fail(gcp_session, dns_api, networks):
    networks("default")
    dns_api(policies=403)
    result = check_dns_logging(gcp_session)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "Could not read" in result.evidence and "403" in result.evidence


def test_dns_logging_failing_next_page_is_inconclusive_not_fail(gcp_session, dns_api, networks):
    networks("a", "b")
    dns_api(policies=[[_policy("p1", [_network_url("a")])], 503])
    assert check_dns_logging(gcp_session).verdict == Verdict.INCONCLUSIVE
