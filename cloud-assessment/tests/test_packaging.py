"""Packaging metadata matches what the checks import."""

import tomllib
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def _extra(name):
    data = tomllib.loads(PYPROJECT.read_text())
    return [d.split(">")[0].split("=")[0].strip() for d in data["project"]["optional-dependencies"][name]]


def test_gcp_extra_includes_bigquery_client():
    # checks/gcp/bigquery.py imports google.cloud.bigquery
    assert "google-cloud-bigquery" in _extra("gcp")
