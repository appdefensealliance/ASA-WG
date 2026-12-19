"""Tests for the run identity: scope unit and principal per provider."""

import base64
import json
from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws

from ada_cloud_audit.identity import IdentityError, RunIdentity, identify
from ada_cloud_audit.models import Provider
from tests.azure_fakes import SUBSCRIPTION, FakeCredential, FakeTransport


# --- AWS --------------------------------------------------------------------------------


def test_identity_aws(aws_session):
    result = identify(Provider.AWS, aws_session)
    assert isinstance(result, RunIdentity)
    assert result.scope == {"scope_id": "123456789012", "account_id": "123456789012"}
    assert result.principal["arn"].startswith("arn:aws:")


def test_identity_aws_failure():
    from botocore.exceptions import ClientError

    class Sts:
        def get_caller_identity(self):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "GetCallerIdentity")

    session = SimpleNamespace(client=lambda name: Sts())
    with pytest.raises(IdentityError, match="AWS.*AccessDenied"):
        identify(Provider.AWS, session)


# --- Azure ------------------------------------------------------------------------------

TENANT = "11111111-1111-1111-1111-111111111111"
OID = "22222222-2222-2222-2222-222222222222"


def _jwt(claims: dict) -> str:
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{part({'alg': 'none'})}.{part(claims)}.sig"


class _TokenCredential(FakeCredential):
    def __init__(self, token: str):
        self._token = token

    def get_token(self, *scopes, **kwargs):
        from azure.core.credentials import AccessToken

        assert scopes == ("https://management.azure.com/.default",)
        return AccessToken(self._token, 9_999_999_999)

    def get_token_info(self, *scopes, options=None):
        from azure.core.credentials import AccessTokenInfo

        return AccessTokenInfo(self._token, 9_999_999_999)


def _azure(monkeypatch, routes, credential):
    """An AzureSession whose subscription reads go to a fake transport."""
    from azure.mgmt.resource.subscriptions import SubscriptionClient

    from ada_cloud_audit.checks.azure.base import AzureSession

    transport = FakeTransport(routes)
    real_init = SubscriptionClient.__init__

    def init(self, cred, *a, **k):
        real_init(self, cred, *a, transport=transport, **k)

    monkeypatch.setattr(SubscriptionClient, "__init__", init)
    return AzureSession(credential=credential, subscription_id=SUBSCRIPTION)


_SUBSCRIPTION_BODY = {
    "id": f"/subscriptions/{SUBSCRIPTION}",
    "subscriptionId": SUBSCRIPTION,
    "tenantId": TENANT,
    "displayName": "s",
    "state": "Enabled",
}


def test_identity_azure(monkeypatch):
    session = _azure(
        monkeypatch, [(SUBSCRIPTION, _SUBSCRIPTION_BODY)], _TokenCredential(_jwt({"oid": OID}))
    )
    result = identify(Provider.AZURE, session)
    assert result.scope == {
        "scope_id": SUBSCRIPTION, "tenant_id": TENANT, "subscription_id": SUBSCRIPTION,
    }
    assert result.principal == {"object_id": OID}


@pytest.mark.parametrize("token", ["token", _jwt({"sub": "x"}), "a.!!!.c"])
def test_identity_azure_no_object_id_is_none(monkeypatch, token):
    session = _azure(monkeypatch, [(SUBSCRIPTION, _SUBSCRIPTION_BODY)], _TokenCredential(token))
    assert identify(Provider.AZURE, session).principal == {"object_id": None}


def test_identity_azure_token_failure_is_none(monkeypatch):
    class Broken(FakeCredential):
        def get_token(self, *scopes, **kwargs):
            raise RuntimeError("no token")

    session = _azure(monkeypatch, [(SUBSCRIPTION, _SUBSCRIPTION_BODY)], Broken())
    # the subscription read uses get_token_info, which still works
    assert identify(Provider.AZURE, session).principal == {"object_id": None}


def test_identity_azure_failure(monkeypatch):
    session = _azure(monkeypatch, [(SUBSCRIPTION, 403)], FakeCredential())
    with pytest.raises(IdentityError, match="Azure.*" + SUBSCRIPTION):
        identify(Provider.AZURE, session)


# --- GCP --------------------------------------------------------------------------------


GCP_PROJECT_ID = "proj"
GCP_PROJECT_NUMBER = "123456789012"


def _gcp(monkeypatch, projects, folders, credentials=None, project=GCP_PROJECT_ID):
    """A GCPSession for ``project`` whose resource-manager reads come from the given dicts.

    ``projects`` maps the requested project name -> parent; ``folders`` maps folder
    name -> parent or an exception to raise. Answers are real SDK models; like the
    API, a project answer is named by number and carries the project ID.
    """
    from google.cloud import resourcemanager_v3

    from ada_cloud_audit.checks.gcp.base import GCPSession

    class Projects:
        def __init__(self, **kwargs):
            pass

        def get_project(self, name):
            answer = projects[name]
            if isinstance(answer, Exception):
                raise answer
            return resourcemanager_v3.Project(
                name=f"projects/{GCP_PROJECT_NUMBER}", project_id=GCP_PROJECT_ID, parent=answer
            )

    class Folders:
        calls: list[str] = []

        def __init__(self, **kwargs):
            pass

        def get_folder(self, name):
            Folders.calls.append(name)
            answer = folders[name]
            if isinstance(answer, Exception):
                raise answer
            return resourcemanager_v3.Folder(name=name, parent=answer)

    monkeypatch.setattr(resourcemanager_v3, "ProjectsClient", Projects)
    monkeypatch.setattr(resourcemanager_v3, "FoldersClient", Folders)
    creds = credentials or SimpleNamespace(service_account_email="sa@p.iam.gserviceaccount.com")
    return GCPSession(credentials=creds, project_id=project), Folders


def test_identity_gcp_org_via_folder(monkeypatch):
    session, _ = _gcp(
        monkeypatch,
        {"projects/proj": "folders/1"},
        {"folders/1": "folders/2", "folders/2": "organizations/9"},
    )
    result = identify(Provider.GCP, session)
    assert result.scope == {
        "scope_id": "proj",
        "project_id": "proj",
        "project_number": GCP_PROJECT_NUMBER,
        "organization_id": "9",
    }
    assert result.principal == {"account_email": "sa@p.iam.gserviceaccount.com"}


def test_identity_gcp_project_given_by_number_records_the_project_id(monkeypatch):
    # Runs given the number and the ID are one scope unit, named by the ID.
    session, _ = _gcp(
        monkeypatch, {f"projects/{GCP_PROJECT_NUMBER}": "organizations/9"}, {},
        project=GCP_PROJECT_NUMBER,
    )
    scope = identify(Provider.GCP, session).scope
    assert scope["scope_id"] == scope["project_id"] == GCP_PROJECT_ID
    assert scope["project_number"] == GCP_PROJECT_NUMBER


def test_identity_gcp_project_under_organization_reads_no_folder(monkeypatch):
    session, folders = _gcp(monkeypatch, {"projects/proj": "organizations/9"}, {})
    assert identify(Provider.GCP, session).scope["organization_id"] == "9"
    assert folders.calls == []


def test_identity_gcp_org_unreadable(monkeypatch):
    from google.api_core.exceptions import PermissionDenied

    session, _ = _gcp(
        monkeypatch, {"projects/proj": "folders/1"}, {"folders/1": PermissionDenied("no")}
    )
    result = identify(Provider.GCP, session)
    assert result.scope["organization_id"] is None
    assert result.scope["scope_id"] == "proj"


def test_identity_gcp_folder_loop_gives_none(monkeypatch):
    session, _ = _gcp(
        monkeypatch, {"projects/proj": "folders/1"}, {"folders/1": "folders/2", "folders/2": "folders/1"}
    )
    assert identify(Provider.GCP, session).scope["organization_id"] is None


def test_identity_gcp_project_without_parent(monkeypatch):
    session, _ = _gcp(monkeypatch, {"projects/proj": ""}, {})
    assert identify(Provider.GCP, session).scope["organization_id"] is None


def test_identity_gcp_project_unreadable(monkeypatch):
    from google.api_core.exceptions import PermissionDenied

    session, _ = _gcp(monkeypatch, {"projects/proj": PermissionDenied("no")}, {})
    with pytest.raises(IdentityError, match="GCP.*proj"):
        identify(Provider.GCP, session)


@pytest.mark.parametrize(
    "credentials, email",
    [
        (SimpleNamespace(service_account_email="a@x", signer_email="b@x", account="c@x"), "a@x"),
        (SimpleNamespace(service_account_email="default", signer_email="b@x"), "b@x"),
        (SimpleNamespace(service_account_email="default", account="c@x"), "c@x"),
        (SimpleNamespace(service_account_email="default"), None),
        (SimpleNamespace(), None),
    ],
)
def test_identity_gcp_principal_email(monkeypatch, credentials, email):
    session, _ = _gcp(monkeypatch, {"projects/proj": "organizations/9"}, {}, credentials)
    assert identify(Provider.GCP, session).principal == {"account_email": email}
