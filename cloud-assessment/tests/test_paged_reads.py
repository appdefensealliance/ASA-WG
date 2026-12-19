"""Guard: no check judges a paginated listing on its first page alone.

A paginated list read once returns its first page only, so a failing resource
on a later page goes unseen and the check can pass (GCP 2.8.6 and 2.10.3 read
the first 20 service accounts; AWS 2.8.5 the first 100 certificates).

* AWS (``paging_scanner``): every client call of an operation botocore can
  paginate (``client.can_paginate``) must go through ``get_paginator``.
* GCP discovery (``sdk_call_scanner``): every method whose response in the
  static discovery document has a ``nextPageToken`` field must be followed by
  ``<method>_next`` in the same function.
* Client-library pagers (GAPIC, Azure ``ItemPaged``) read every page when
  iterated; one passed to ``next()`` reads only the first.

A read that needs only the first page is listed in ``SINGLE_PAGE_READS`` with
the reason.
"""

from __future__ import annotations

import pytest

from tests.paging_scanner import AwsScan, scan_aws_checks, scan_source

# Reads that are allowed to stop at the first page, each with the reason.
SINGLE_PAGE_READS: dict[str, str] = {
    "gcp/logging.py::check_cloud_asset_inventory::next(SearchAllResourcesPager)": (
        "3.1.1 only needs a SearchAllResources call to succeed (the API is enabled); "
        "reading every page of the project's resources would add one request per "
        "resource and could run into the quota"
    ),
}

AWS = scan_aws_checks()


@pytest.fixture(scope="module")
def gcp_azure_scan():
    pytest.importorskip("azure.mgmt.core")
    pytest.importorskip("googleapiclient.discovery")
    from tests.sdk_call_scanner import scan_checks
    from tests.test_sdk_contracts import _DummyCredential

    return scan_checks(_DummyCredential)


def _first_page_reads(gcp_azure_scan) -> dict[str, str]:
    found = {c.key: f"{c.path}:{c.line}: {c.service}.{c.operation} without a paginator"
             for c in AWS.unpaged()}
    found.update({r.key: f"{r.path}:{r.line}: reads the first page only"
                  for r in gcp_azure_scan.paged_reads if not r.every_page})
    return found


def test_aws_scanner_resolves_every_client_call():
    assert not AWS.problems


def test_paginated_reads_read_every_page(gcp_azure_scan):
    found = _first_page_reads(gcp_azure_scan)
    new = sorted(set(found) - set(SINGLE_PAGE_READS))
    assert not new, "paginated reads that stop at the first page:\n" + "\n".join(found[k] for k in new)


def test_single_page_reads_name_current_reads(gcp_azure_scan):
    stale = sorted(set(SINGLE_PAGE_READS) - set(_first_page_reads(gcp_azure_scan)))
    assert not stale, f"SINGLE_PAGE_READS entries with no matching read: {stale}"


@pytest.mark.parametrize("key", [
    "aws/iam.py::check_expired_ssl_certs::iam.list_server_certificates",  # 2.8.5
    "aws/storage.py::check_s3_block_public_access::s3.list_buckets",  # 5.5.1
    "aws/compute.py::check_lambda_runtimes._check_region::lambda.list_functions",
])
def test_aws_inventory_sees_the_checks_listing_calls(key):
    """The scanner follows clients into nested functions, so the guard can't pass vacuously."""
    assert key in {c.key for c in AWS.calls}


@pytest.mark.parametrize("key", [
    "gcp/iam.py::_service_accounts::service.projects().serviceAccounts().list(...)",  # 2.8.6, 2.10.3
    "gcp/base.py::list_sql_instances::service.instances().list(...)",
])
def test_gcp_inventory_sees_the_checks_discovery_lists(gcp_azure_scan, key):
    assert key in {r.key for r in gcp_azure_scan.paged_reads}


# --- the scanners flag the mistake they exist to catch ---------------------------------

_AWS = """
def check(session):
    iam = session.client("iam")
    {body}
"""


@pytest.mark.parametrize("body, unpaged", [
    ('iam.list_server_certificates()["ServerCertificateMetadataList"]', True),
    ('[c for p in iam.get_paginator("list_server_certificates").paginate() '
     'for c in p["ServerCertificateMetadataList"]]', False),
    ("iam.get_account_summary()", False),  # not a paginated operation
    ('def inner():\n        session.client("s3").list_buckets()', True),
])
def test_aws_scanner_flags_unpaged_reads(body, unpaged):
    scan = scan_source(_AWS.format(body=body), "aws/snippet.py", AwsScan())
    assert not scan.problems
    assert bool(scan.unpaged()) is unpaged


def test_aws_scanner_follows_a_client_passed_to_a_helper():
    source = """
def helper(ec2):
    return ec2.describe_security_groups()
def check(session):
    ec2 = session.client("ec2", region_name="eu-west-1")
    return helper(ec2)
"""
    scan = scan_source(source, "aws/snippet.py", AwsScan())
    assert [c.key for c in scan.unpaged()] == ["aws/snippet.py::helper::ec2.describe_security_groups"]


_IAM = """
from googleapiclient import discovery
def check(session):
    service = discovery.build("iam", "v1", credentials=session.credentials)
    {body}
"""
_ASSET = """
from google.cloud import asset_v1
def check(session):
    client = asset_v1.AssetServiceClient(credentials=session.credentials)
    request = asset_v1.SearchAllResourcesRequest(scope="projects/p")
    {body}
"""


@pytest.mark.parametrize("template, body, every_page", [
    (_IAM, 'service.projects().serviceAccounts().list(name="projects/p").execute()', False),
    (_IAM, 'request = service.projects().serviceAccounts().list(name="projects/p")\n'
           '    while request is not None:\n'
           '        response = request.execute()\n'
           '        request = service.projects().serviceAccounts().list_next(request, response)', True),
    (_ASSET, "list(client.search_all_resources(request=request))", None),  # iterated: not recorded
    (_ASSET, "next(iter(client.search_all_resources(request=request)), None)", False),
    (_ASSET, "next(iter(client.search_all_resources(request=request).pages))", False),
])
def test_gcp_scanner_flags_first_page_reads(template, body, every_page):
    pytest.importorskip("googleapiclient.discovery")
    pytest.importorskip("google.cloud.asset_v1")
    from tests.sdk_call_scanner import Scanner
    from tests.test_sdk_contracts import _DummyCredential

    scanner = Scanner(_DummyCredential)
    scanner.scan_source(template.format(body=body), "gcp/snippet.py")
    reads = scanner.result.paged_reads
    if every_page is None:
        assert reads == []
    else:
        assert [r.every_page for r in reads] == [every_page]
