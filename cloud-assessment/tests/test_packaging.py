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


def test_azure_extra_has_no_key_vault_data_plane_clients():
    # No check reads Key Vault keys or secrets (R34), so their client libraries aren't installed.
    assert not {"azure-keyvault-keys", "azure-keyvault-secrets"} & set(_extra("azure"))
