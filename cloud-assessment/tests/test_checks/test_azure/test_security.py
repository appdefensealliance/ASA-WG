"""Tests for Azure Security checks (Defender)."""

from unittest.mock import MagicMock

from ada_cloud_audit.checks.azure.security import (
    check_notify_severity_high,
    check_owner_role_notifications,
    check_additional_email,
)
from ada_cloud_audit.models import Verdict


def test_additional_email_pass(azure_session, mock_azure_modules):
    mock_sec = mock_azure_modules["azure.mgmt.security"]
    mock_client = MagicMock()
    mock_sec.SecurityCenter.return_value = mock_client

    contact = MagicMock()
    contact.emails = "security@example.com"
    mock_client.security_contacts.list.return_value = [contact]

    result = check_additional_email(azure_session)
    assert result.spec_id == "3.3.2"
    assert result.verdict == Verdict.PASS


def test_additional_email_fail(azure_session, mock_azure_modules):
    mock_sec = mock_azure_modules["azure.mgmt.security"]
    mock_client = MagicMock()
    mock_sec.SecurityCenter.return_value = mock_client

    contact = MagicMock()
    contact.emails = ""
    mock_client.security_contacts.list.return_value = [contact]

    result = check_additional_email(azure_session)
    assert result.verdict == Verdict.FAIL
