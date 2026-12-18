"""Tests for the CLI entry point."""

import pytest

from ada_cloud_audit import cli


def test_cli_fail_closed_writes_nothing(tmp_path, monkeypatch):
    import boto3

    def no_session(*a, **k):
        raise AssertionError("a cloud session was created")

    monkeypatch.setattr(boto3, "Session", no_session)
    monkeypatch.setattr(
        "ada_cloud_audit.requirements_list.DEFAULT_LIST_PATH", tmp_path / "missing.json"
    )
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as e:
        cli.main(["--provider", "aws", "--output-dir", str(out)])
    assert e.value.code == 2
    assert not out.exists()
