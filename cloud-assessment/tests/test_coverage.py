"""Tests for --coverage and registry consistency."""

import dataclasses

import pytest

from ada_cloud_audit import cli
from ada_cloud_audit.coverage import (
    build_coverage,
    current_registries,
    format_coverage,
    registry_errors,
)
from ada_cloud_audit.requirements_list import (
    ListedRequirement,
    RequirementList,
    load_requirement_list,
)


def _f(_session):
    return None


def _row(report, key):
    return next(p for p in report.providers if p.key == key)


def _tuple(p):
    return (p.active, p.automated, p.manual, p.retired, p.parked)


def _fixture_list():
    reqs = (
        ListedRequirement("1.1.1", "aws", "1.1", "A", "active", None),
        ListedRequirement("1.1.2", "aws", "1.1", "B", "retired", "gone"),
        ListedRequirement("1.1.3", "aws", "1.1", "C", "active", None),
        ListedRequirement("2.1.1", "azure", "2.1", "D", "active", None),
        ListedRequirement("3.1.1", "oci", "3.1", "E", "active", None),
    )
    providers = {
        "aws": {"display_name": "AWS"},
        "azure": {"display_name": "Azure"},
        "oci": {"display_name": "Oracle Cloud"},
    }
    return RequirementList(1, "x", "0", providers, {}, reqs)


def test_counts_after_cleanup():
    req_list = load_requirement_list()
    regs, parked, available = current_registries()
    report = build_coverage(req_list, regs, parked, available)
    assert _tuple(_row(report, "aws")) == (45, 45, 0, 5, 0)
    assert _tuple(_row(report, "gcp")) == (59, 54, 5, 3, 1)
    assert _tuple(_row(report, "azure")) == (171, 103, 68, 10, 0)
    assert report.warnings == []


def test_key_vault_property_and_data_plane_checks_are_manual():
    """R34: the Key Vault checks that read vault properties or keys and secrets are unregistered."""
    regs, _, _ = current_registries()
    assert not {"2.1.1", "2.1.2", "2.5.1", "2.5.2", "2.5.3", "2.5.4"} & set(regs["azure"])
    assert "3.11.4" in regs["azure"]  # Key Vault logging reads diagnostic settings, and stays


def test_unavailable_registry_label():
    req_list = load_requirement_list()
    regs, parked, _ = current_registries()
    report = build_coverage(req_list, regs, parked, {"aws", "gcp"})
    azure = _row(report, "azure")
    assert azure.registry == "registry unavailable"
    assert azure.automated == 0
    assert azure.manual == azure.active
    assert _row(report, "aws").registry == "available"
    assert "registry unavailable" in format_coverage(report)


def test_unavailable_registry_renders_dashes_not_zero():
    req_list = load_requirement_list()
    regs, parked, _ = current_registries()
    report = build_coverage(req_list, regs, parked, {"aws", "gcp"})
    azure = _row(report, "azure")
    lines = format_coverage(report).splitlines()
    azure_line = next(ln for ln in lines if ln.startswith("| Azure "))
    cells = [c.strip() for c in azure_line.strip("|").split("|")]
    assert cells[2] == "—" and cells[3] == "—"
    assert cells[1] == str(azure.active)
    aws_line = next(ln for ln in lines if ln.startswith("| AWS "))
    assert "—" not in aws_line


def test_unsupported_provider_label():
    req_list = _fixture_list()
    report = build_coverage(req_list, {"aws": {}}, {}, {"aws", "azure"})
    assert _row(report, "oci").registry == "not supported by this tool"


def test_warning_retired_registered():
    report = build_coverage(_fixture_list(), {"aws": {"1.1.2": _f}}, {}, {"aws"})
    assert report.warnings == ["aws 1.1.2: check registered on a retired requirement"]
    assert _row(report, "aws").automated == 0


def test_warning_parked_active():
    report = build_coverage(_fixture_list(), {"aws": {}}, {"aws": {"1.1.1": _f}}, {"aws"})
    assert report.warnings == ["aws 1.1.1: parked check's requirement is active again"]
    assert _row(report, "aws").parked == 1
    assert "- aws 1.1.1" in format_coverage(report)


def test_registry_errors_unknown_id():
    errors = registry_errors(_fixture_list(), {"aws": {"9.9.9": _f}}, {})
    assert len(errors) == 1 and "9.9.9" in errors[0]


def test_registry_errors_wrong_provider():
    errors = registry_errors(_fixture_list(), {"aws": {"2.1.1": _f}}, {})
    assert len(errors) == 1
    assert "2.1.1" in errors[0] and "azure" in errors[0]


def test_real_registry_has_no_errors():
    regs, parked, available = current_registries()
    assert available == {"aws", "azure", "gcp"}
    assert registry_errors(load_requirement_list(), regs, parked) == []


def test_cli_coverage_needs_no_credentials(monkeypatch, capsys, tmp_path):
    import boto3

    def no_session(*a, **k):
        raise AssertionError("a cloud session was created")

    monkeypatch.setattr(boto3, "Session", no_session)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as e:
        cli.main(["--coverage"])
    assert e.value.code == 0
    assert "| Provider |" in capsys.readouterr().out
    assert not (tmp_path / "output").exists()
