"""Tests for the list-driven runner."""

import json
from types import SimpleNamespace

import pytest

from ada_cloud_audit import __version__
from ada_cloud_audit.checks.base import make_result
from ada_cloud_audit.models import Provider, Status, Verdict
from ada_cloud_audit.runner import RunnerError, build_report, prepare_run, run_checks


def _req(rid, provider="aws", status="active", reason=None):
    return {
        "id": rid,
        "provider": provider,
        "section_id": ".".join(rid.split(".")[:2]),
        "title": f"List title {rid}",
        "status": status,
        "retired_reason": reason,
    }


def _doc(requirements, schema_version=1):
    return {
        "schema_version": schema_version,
        "profile_version": "2.1.1",
        "providers": {
            "aws": {"display_name": "AWS"},
            "azure": {"display_name": "Azure"},
            "gcp": {"display_name": "Google"},
        },
        "sections": {"1.2": "Section 1.2", "2.8": "Section 2.8", "10.1": "Section 10.1"},
        "requirements": requirements,
    }


def _write(tmp_path, requirements, **kw):
    p = tmp_path / "list.json"
    p.write_text(json.dumps(_doc(requirements, **kw)))
    return p


def _ok(spec_id, provider="AWS"):
    def check(session):
        return make_result(spec_id, "Check own title", provider, Verdict.PASS, "fine", {"k": 1})
    return check


@pytest.fixture
def patch_registry(monkeypatch):
    def apply(checks, available=True):
        monkeypatch.setattr("ada_cloud_audit.runner.get_checks_for_provider", lambda p: checks)
        monkeypatch.setattr("ada_cloud_audit.runner.registry_available", lambda p: available)
    return apply


def test_results_cover_every_listed_requirement_in_id_order(tmp_path, patch_registry):
    path = _write(tmp_path, [_req("2.8.2"), _req("1.2.1"), _req("10.1.1"), _req("1.2.10")])
    patch_registry({"1.2.1": _ok("1.2.1"), "2.8.2": _ok("2.8.2"), "9.9.9": _ok("9.9.9")})
    plan = prepare_run(Provider.AWS, path)
    results = run_checks(plan, session=None)
    assert [r.spec_id for r in results] == ["1.2.1", "1.2.10", "2.8.2", "10.1.1"]
    assert "9.9.9" not in [r.spec_id for r in results]


def test_retired_check_never_called(tmp_path, patch_registry):
    def boom(session):
        raise AssertionError("retired check was called")
    path = _write(tmp_path, [_req("1.2.1"), _req("2.8.2", status="retired", reason="Removed in v7")])
    patch_registry({"1.2.1": _ok("1.2.1"), "2.8.2": boom})
    results = run_checks(prepare_run(Provider.AWS, path), None)
    retired = results[1]
    assert retired.status == Status.RETIRED
    assert retired.verdict is None
    assert retired.evidence == "Retired: Removed in v7"


def test_unchecked_active_is_manual(tmp_path, patch_registry):
    path = _write(tmp_path, [_req("1.2.1"), _req("2.8.2")])
    patch_registry({"1.2.1": _ok("1.2.1")})
    results = run_checks(prepare_run(Provider.AWS, path), None)
    assert results[1].status == Status.MANUAL
    assert results[1].verdict is None
    assert results[1].evidence == "Not automated: manual test required"
    assert results[0].status == Status.AUTOMATED


def test_titles_from_list_and_check_title_kept(tmp_path, patch_registry):
    path = _write(tmp_path, [_req("1.2.1")])
    patch_registry({"1.2.1": _ok("1.2.1")})
    r = run_checks(prepare_run(Provider.AWS, path), None)[0]
    assert r.title == "List title 1.2.1"
    assert r.check_title == "Check own title"
    assert r.section_name == "Section 1.2"
    assert r.section_id == "1.2"
    assert r.domain == "Compute"
    assert r.verdict == Verdict.PASS
    assert r.details == {"k": 1}


def test_platform_is_display_name(tmp_path, patch_registry):
    path = _write(tmp_path, [_req("1.2.1", "gcp"), _req("2.8.2", "gcp")])
    patch_registry({"1.2.1": _ok("1.2.1", "GCP")})
    results = run_checks(prepare_run(Provider.GCP, path), None)
    assert [r.platform for r in results] == ["Google", "Google"]


def test_check_exception_gives_inc(tmp_path, patch_registry):
    def bad(session):
        raise RuntimeError("kaboom")
    path = _write(tmp_path, [_req("1.2.1")])
    patch_registry({"1.2.1": bad})
    r = run_checks(prepare_run(Provider.AWS, path), None)[0]
    assert r.verdict == Verdict.INCONCLUSIVE
    assert r.status == Status.AUTOMATED
    assert r.evidence == "Unexpected error running check: RuntimeError: kaboom"
    assert r.spec_id == "1.2.1"


def test_mismatched_spec_id_uses_listed_id(tmp_path, patch_registry):
    path = _write(tmp_path, [_req("1.2.1")])
    patch_registry({"1.2.1": _ok("7.7.7")})
    results = run_checks(prepare_run(Provider.AWS, path), None)
    assert [r.spec_id for r in results] == ["1.2.1"]
    r = results[0]
    assert r.verdict == Verdict.INCONCLUSIVE
    assert r.status == Status.AUTOMATED
    assert "1.2.1" in r.evidence and "7.7.7" in r.evidence
    assert r.evidence.endswith("fine")
    assert r.details["reported_spec_id"] == "7.7.7"
    assert r.details["reported_verdict"] == Verdict.PASS.value


def test_check_returning_non_result_gives_inc(tmp_path, patch_registry):
    path = _write(tmp_path, [_req("1.2.1")])
    patch_registry({"1.2.1": lambda session: None})
    r = run_checks(prepare_run(Provider.AWS, path), None)[0]
    assert r.verdict == Verdict.INCONCLUSIVE
    assert r.spec_id == "1.2.1"
    assert "NoneType" in r.evidence


def test_check_returning_non_verdict_gives_inc(tmp_path, patch_registry):
    from ada_cloud_audit.models import RequirementResult

    def bad(session):
        return RequirementResult(
            spec_id="1.2.1", title="t", platform="AWS", section_id="1.2",
            section_name="s", domain="Compute", verdict=None, evidence="x",
        )
    path = _write(tmp_path, [_req("1.2.1")])
    patch_registry({"1.2.1": bad})
    results = run_checks(prepare_run(Provider.AWS, path), None)
    assert results[0].verdict == Verdict.INCONCLUSIVE
    assert "verdict" in results[0].evidence
    from ada_cloud_audit.models import overall_value
    assert overall_value(results) == "incomplete"


def test_check_exception_without_message_names_type(tmp_path, patch_registry):
    def bad(session):
        raise ValueError()
    path = _write(tmp_path, [_req("1.2.1")])
    patch_registry({"1.2.1": bad})
    r = run_checks(prepare_run(Provider.AWS, path), None)[0]
    assert "ValueError" in r.evidence


def test_failing_progress_callback_changes_nothing(tmp_path, patch_registry):
    def boom(msg):
        raise UnicodeEncodeError("cp1252", "\u2032", 0, 1, "cannot encode")
    path = _write(tmp_path, [_req("1.2.1"), _req("2.8.2"), _req("1.2.10", status="retired", reason="r")])
    patch_registry({"1.2.1": _ok("1.2.1"), "2.8.2": lambda s: 1 / 0})
    results = run_checks(prepare_run(Provider.AWS, path), None, progress=boom)
    assert [r.spec_id for r in results] == ["1.2.1", "1.2.10", "2.8.2"]
    assert results[0].verdict == Verdict.PASS
    assert results[1].status == Status.RETIRED
    assert results[2].verdict == Verdict.INCONCLUSIVE


def test_progress_callback(tmp_path, patch_registry):
    path = _write(tmp_path, [_req("1.2.1")])
    patch_registry({"1.2.1": _ok("1.2.1")})
    seen = []
    run_checks(prepare_run(Provider.AWS, path), None, progress=seen.append)
    assert seen


def test_build_report_fills_metadata(tmp_path, patch_registry):
    path = _write(tmp_path, [_req("1.2.1")])
    patch_registry({"1.2.1": _ok("1.2.1")})
    plan = prepare_run(Provider.AWS, path)
    args = SimpleNamespace(lab_name="L", app_name="A", app_version="1", company="C")
    report = build_report(plan, run_checks(plan, None), args)
    assert report.provider == Provider.AWS
    assert report.provider_key == "aws"
    assert report.tool_version == __version__
    assert report.list_schema_version == 1
    assert report.profile_version == "2.1.1"
    assert report.list_sha256 == plan.req_list.sha256
    assert (report.lab_name, report.app_name, report.app_version, report.company) == ("L", "A", "1", "C")


def test_fail_closed_missing_list(tmp_path, patch_registry):
    patch_registry({"1.2.1": _ok("1.2.1")})
    missing = tmp_path / "nope.json"
    with pytest.raises(RunnerError) as e:
        prepare_run(Provider.AWS, missing)
    assert "nope.json" in str(e.value) and "aws" in str(e.value)


def test_fail_closed_unsupported_schema(tmp_path, patch_registry):
    patch_registry({"1.2.1": _ok("1.2.1")})
    path = _write(tmp_path, [_req("1.2.1")], schema_version=99)
    with pytest.raises(RunnerError, match="aws"):
        prepare_run(Provider.AWS, path)


def test_fail_closed_no_requirements_for_provider(tmp_path, patch_registry):
    patch_registry({"1.2.1": _ok("1.2.1")})
    path = _write(tmp_path, [_req("1.2.1", "azure")])
    with pytest.raises(RunnerError, match="aws"):
        prepare_run(Provider.AWS, path)


def test_fail_closed_no_active_requirements(tmp_path, patch_registry):
    patch_registry({"1.2.1": _ok("1.2.1")})
    path = _write(tmp_path, [_req("1.2.1", status="retired", reason="gone")])
    with pytest.raises(RunnerError, match="aws"):
        prepare_run(Provider.AWS, path)


def test_fail_closed_registry_unavailable(tmp_path, patch_registry, monkeypatch):
    from ada_cloud_audit.checks import registry as reg

    monkeypatch.setitem(reg.REGISTRY_IMPORT_ERRORS, Provider.AZURE,
                        "No module named 'azure_missing_sdk'")
    patch_registry({}, available=False)
    path = _write(tmp_path, [_req("1.1.1", "azure")])
    with pytest.raises(RunnerError) as e:
        prepare_run(Provider.AZURE, path)
    assert "azure" in str(e.value)
    assert "ada-cloud-audit[azure]" in str(e.value)
    assert "No module named 'azure_missing_sdk'" in str(e.value)


def test_fail_closed_empty_registry(tmp_path, patch_registry):
    patch_registry({}, available=True)
    path = _write(tmp_path, [_req("1.2.1")])
    with pytest.raises(RunnerError, match="aws"):
        prepare_run(Provider.AWS, path)
