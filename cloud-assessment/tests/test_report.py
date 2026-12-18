"""Tests for report generation."""

import hashlib
import json
import os
import tempfile

import pytest

import ada_cloud_audit
from ada_cloud_audit.models import (
    AssessmentReport,
    Provider,
    RequirementResult,
    Status,
    Verdict,
)
from ada_cloud_audit.report.json_report import (
    FORMAT_VERSION,
    report_to_dict,
    write_json_report,
)
from ada_cloud_audit.requirements_list import DEFAULT_LIST_PATH, load_requirement_list


def _make_sample_report():
    req_list = load_requirement_list()
    return AssessmentReport(
        provider=Provider.AWS,
        provider_key="aws",
        tool_version=ada_cloud_audit.__version__,
        list_schema_version=req_list.schema_version,
        profile_version=req_list.profile_version,
        list_sha256=req_list.sha256,
        lab_name="Test Lab",
        app_name="TestApp",
        app_version="1.0",
        company="Test Corp",
        results=[
            RequirementResult(
                spec_id="2.8.2",
                title="Ensure IAM password policy requires minimum length of 14 or greater",
                platform="AWS",
                section_id="2.8",
                section_name="Establish and Maintain a Secure Configuration Process",
                domain="Identity and Access Management",
                verdict=Verdict.PASS,
                evidence="Password policy MinimumPasswordLength is 14 (>= 14)",
                details={"MinimumPasswordLength": 14},
            ),
            RequirementResult(
                spec_id="2.7.1",
                title="Ensure no 'root' user account access key exists",
                platform="AWS",
                section_id="2.7",
                section_name="Configure Data Access Control Lists",
                domain="Identity and Access Management",
                verdict=Verdict.FAIL,
                evidence="Root user access keys exist",
                details={"AccountAccessKeysPresent": 1},
            ),
            RequirementResult(
                spec_id="4.3.5",
                title="Retired requirement",
                platform="AWS",
                section_id="4.3",
                section_name="Implement and Manage a Firewall on Servers",
                domain="Networking",
                verdict=None,
                evidence="Retired",
                status=Status.RETIRED,
            ),
        ],
    )


def test_report_to_dict():
    report = _make_sample_report()
    data = report_to_dict(report)

    assert data["metadata"]["provider"] == "AWS"
    assert data["metadata"]["lab_name"] == "Test Lab"
    assert data["metadata"]["total_requirements"] == 3
    assert data["summary"]["pass"] == 1
    assert data["summary"]["fail"] == 1
    assert data["summary"]["retired"] == 1
    assert len(data["results"]) == 3


def test_write_json_report():
    report = _make_sample_report()
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        output_path = f.name

    try:
        write_json_report(report, output_path)
        with open(output_path) as f:
            data = json.load(f)

        assert data["metadata"]["provider"] == "AWS"
        assert len(data["results"]) == 3
    finally:
        os.unlink(output_path)


def test_section_verdict():
    report = _make_sample_report()
    # Section 2.8 has only a PASS -> should be PASS
    assert report.section_verdict("2.8") == Verdict.PASS
    # Section 2.7 has only a FAIL -> should be FAIL
    assert report.section_verdict("2.7") == Verdict.FAIL
    # Section 4.3 has only a retired result: no aggregate verdict (NA is a lab judgment)
    assert report.section_verdict("4.3") is None
    # Non-existent section -> NA
    assert report.section_verdict("99.99") == Verdict.NOT_APPLICABLE


def test_domain_verdict():
    report = _make_sample_report()
    # IAM has a FAIL -> should be FAIL
    assert report.domain_verdict("Identity and Access Management") == Verdict.FAIL
    # Networking has only a retired result -> no aggregate verdict
    assert report.domain_verdict("Networking") is None


def _result(spec_id, verdict, status=Status.AUTOMATED):
    return RequirementResult(
        spec_id=spec_id, title="t", platform="AWS", section_id="2.8",
        section_name="s", domain="d", verdict=verdict, evidence="e", status=status,
    )


def _report_with(results):
    report = _make_sample_report()
    report.results = results
    return report


def test_format_version_and_metadata():
    data = report_to_dict(_make_sample_report())
    assert FORMAT_VERSION == 2
    assert data["format_version"] == 2
    meta = data["metadata"]
    assert meta["provider"] == "AWS"
    assert meta["provider_key"] == "aws"
    assert meta["tool_version"] == ada_cloud_audit.__version__
    assert meta["list_schema_version"] == 1
    assert meta["profile_version"] == "2.1.1"
    assert meta["list_sha256"] == hashlib.sha256(DEFAULT_LIST_PATH.read_bytes()).hexdigest()
    assert meta["generated_at"].endswith("+00:00")
    assert list(data) == ["format_version", "metadata", "summary", "results"]


def test_null_verdict_serialized():
    data = report_to_dict(_report_with([
        _result("2.1.1", None, Status.MANUAL),
        _result("2.1.2", None, Status.RETIRED),
        _result("2.1.3", Verdict.PASS),
    ]))
    verdicts = [r["verdict"] for r in data["results"]]
    assert verdicts == [None, None, "P"]
    assert [r["status"] for r in data["results"]] == ["manual", "retired", "automated"]
    assert all("check_title" in r for r in data["results"])
    json.dumps(data)


def test_summary_counts_manual_and_retired():
    data = report_to_dict(_report_with([
        _result("2.1.1", Verdict.PASS),
        _result("2.1.2", Verdict.FAIL),
        _result("2.1.3", Verdict.NOT_APPLICABLE),
        _result("2.1.4", Verdict.INCONCLUSIVE),
        _result("2.1.5", None, Status.MANUAL),
        _result("2.1.6", None, Status.MANUAL),
        _result("2.1.7", None, Status.RETIRED),
    ]))
    assert data["summary"] == {
        "pass": 1, "fail": 1, "not_applicable": 1, "inconclusive": 1,
        "manual": 2, "retired": 1, "overall": "remediation_required",
    }
    assert data["metadata"]["total_requirements"] == 7


def test_overall_remediation_required():
    data = report_to_dict(_report_with([
        _result("2.1.1", Verdict.FAIL), _result("2.1.2", Verdict.INCONCLUSIVE),
    ]))
    assert data["summary"]["overall"] == "remediation_required"


def test_overall_incomplete():
    # A manual requirement alone keeps the run incomplete.
    data = report_to_dict(_report_with([
        _result("2.1.1", Verdict.PASS), _result("2.1.2", None, Status.MANUAL),
    ]))
    assert data["summary"]["overall"] == "incomplete"


def test_overall_no_failures_found():
    data = report_to_dict(_report_with([
        _result("2.1.1", Verdict.PASS),
        _result("2.1.2", Verdict.NOT_APPLICABLE),
        _result("2.1.3", None, Status.RETIRED),
    ]))
    assert data["summary"]["overall"] == "no_failures_found"


def test_json_region_metadata():
    report = _make_sample_report()
    report.start_region = "eu-west-1"
    report.regions = {
        "eu-west-1": "checked",
        "ap-east-1": "not_enabled",
        "sa-east-1": "blocked_by_org_policy",
    }
    data = report_to_dict(report)
    assert data["metadata"]["start_region"] == "eu-west-1"
    assert data["metadata"]["regions"] == report.regions
    assert data["format_version"] == 2
    json.dumps(data)

    azure = _make_sample_report()
    azure.provider = Provider.AZURE
    azure.provider_key = "azure"
    meta = report_to_dict(azure)["metadata"]
    assert "start_region" not in meta
    assert "regions" not in meta


def test_json_result_region_keys_only_when_set():
    regional = _result("6.4.1", Verdict.FAIL)
    regional.by_region = {
        "eu-west-1": {"verdict": "P", "resources_checked": 4},
        "us-east-1": {"verdict": "F", "resources_checked": 2,
                      "failing": ["arn:aws:rds:us-east-1:111122223333:db:orders"]},
        "sa-east-1": {"skipped": "blocked_by_org_policy"},
    }
    account_wide = _result("2.8.2", Verdict.PASS)
    account_wide.data_region = "eu-west-1"
    manual = _result("2.1.1", None, Status.MANUAL)
    data = report_to_dict(_report_with([regional, account_wide, manual]))
    r_regional, r_account, r_manual = data["results"]
    assert r_regional["by_region"] == regional.by_region
    assert "data_region" not in r_regional
    assert r_account["data_region"] == "eu-west-1"
    assert "by_region" not in r_account
    assert "by_region" not in r_manual and "data_region" not in r_manual
    json.dumps(data)
