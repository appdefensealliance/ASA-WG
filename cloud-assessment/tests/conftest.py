"""Shared fixtures for ADA Cloud Audit tests."""

import boto3
import pytest
from moto import mock_aws

from ada_cloud_audit.checks.aws.regions import clear_ledger


@pytest.fixture(autouse=True)
def _fresh_region_ledger():
    """No test sees another test's AWS region ledger."""
    clear_ledger()
    yield
    clear_ledger()


@pytest.fixture(autouse=True)
def _no_signing_key_from_env(monkeypatch):
    """A developer's exported signing key never reaches a test run."""
    monkeypatch.delenv("ADA_EVIDENCE_SIGNING_KEY", raising=False)


@pytest.fixture
def aws_session():
    """Create a mocked AWS session using moto."""
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        # Create default EC2 regions
        yield session
