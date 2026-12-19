"""Who and what a run assessed: the scope unit and the principal."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any

from ada_cloud_audit.models import Provider

MAX_FOLDER_DEPTH = 20


class IdentityError(Exception):
    """The scope of the run could not be established."""


@dataclass(frozen=True)
class RunIdentity:
    scope: dict
    principal: dict


def identify(provider: Provider, session: Any) -> RunIdentity:
    """Establish the scope unit and principal, or raise IdentityError."""
    if provider == Provider.AZURE:
        return _identify_azure(session)
    if provider == Provider.GCP:
        return _identify_gcp(session)
    return _identify_aws(session)


def _identify_aws(session: Any) -> RunIdentity:
    try:
        caller = session.client("sts").get_caller_identity()
        account_id = caller["Account"]
        arn = caller["Arn"]
    except Exception as exc:
        raise IdentityError(f"AWS: could not identify the account ({exc})") from exc
    return RunIdentity(
        scope={"scope_id": account_id, "account_id": account_id},
        principal={"arn": arn},
    )


def _token_object_id(credential: Any) -> str | None:
    """The ``oid`` claim of the tool's own management token, or None.

    The token is only read for this label; its signature is not checked and
    it is never logged or stored.
    """
    try:
        token = credential.get_token("https://management.azure.com/.default").token
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        oid = json.loads(base64.urlsafe_b64decode(payload)).get("oid")
        return oid if isinstance(oid, str) and oid else None
    except Exception:
        return None


def _identify_azure(session: Any) -> RunIdentity:
    from azure.mgmt.resource.subscriptions import SubscriptionClient

    try:
        client = SubscriptionClient(session.credential)
        subscription = client.subscriptions.get(session.subscription_id)
        tenant_id = subscription.tenant_id
        subscription_id = subscription.subscription_id or session.subscription_id
    except Exception as exc:
        raise IdentityError(
            f"Azure: could not read subscription {session.subscription_id} ({exc})"
        ) from exc
    return RunIdentity(
        scope={
            "scope_id": subscription_id,
            "tenant_id": tenant_id,
            "subscription_id": subscription_id,
        },
        principal={"object_id": _token_object_id(session.credential)},
    )


def _account_email(credentials: Any) -> str | None:
    for attr in ("service_account_email", "signer_email", "account"):
        value = getattr(credentials, attr, None)
        if isinstance(value, str) and "@" in value:
            return value
    return None


def _organization_id(credentials: Any, parent: str) -> str | None:
    """Follow folder parents up to ``organizations/N``; None if unreadable."""
    from google.cloud import resourcemanager_v3

    folders = None
    for _ in range(MAX_FOLDER_DEPTH):
        if parent.startswith("organizations/"):
            return parent.split("/", 1)[1]
        if not parent.startswith("folders/"):
            return None
        try:
            if folders is None:
                folders = resourcemanager_v3.FoldersClient(credentials=credentials)
            parent = folders.get_folder(name=parent).parent
        except Exception:
            return None
    return None


def _identify_gcp(session: Any) -> RunIdentity:
    from google.cloud import resourcemanager_v3

    project_id = session.project_id
    try:
        client = resourcemanager_v3.ProjectsClient(credentials=session.credentials)
        project = client.get_project(name=f"projects/{project_id}")
    except Exception as exc:
        raise IdentityError(
            f"GCP: could not read project {project_id} ({exc})"
        ) from exc
    return RunIdentity(
        scope={
            "scope_id": project_id,
            "project_id": project_id,
            "organization_id": _organization_id(session.credentials, project.parent),
        },
        principal={"account_email": _account_email(session.credentials)},
    )
