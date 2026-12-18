"""Fake AWS errors and a session that denies chosen regions, for tests.

The message builders follow the formats in the IAM User Guide page
"Troubleshoot access denied error messages":
``User: {principal} is not authorized to perform: {action} {context}``.
"""

from __future__ import annotations

import contextlib
import copy
from typing import Any

from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError

PRINCIPAL = "arn:aws:iam::123456789012:user/John"
SCP_ARN = (
    "arn:aws:organizations::777788889999:policy/o-exampleorgid/"
    "service_control_policy/p-examplepolicyid123"
)


def client_error(code: str, message: str = "", operation: str = "Op") -> ClientError:
    """A ClientError as botocore raises it for a 4xx response."""
    return ClientError(
        {
            "Error": {"Code": code, "Message": message},
            "ResponseMetadata": {"HTTPStatusCode": 403},
        },
        operation,
    )


def policy_denied(
    action: str, policy_type: str, *, explicit: bool = True, policy_arn: str | None = None
) -> str:
    """Access-denied message naming the policy type that denied the call.

    policy_type is the wording AWS uses, for example "service control policy",
    "permissions boundary" or "identity-based policy".
    """
    head = f"User: {PRINCIPAL} is not authorized to perform: {action}"
    if not explicit:
        return f"{head} because no {policy_type} allows the {action} action"
    article = "an" if policy_type[0].lower() in "aeiou" else "a"
    suffix = f": {policy_arn}" if policy_arn else ""
    return f"{head} with an explicit deny in {article} {policy_type}{suffix}"


def scp_denied(action: str, *, explicit: bool = True, policy_arn: str | None = None) -> str:
    """Denied by a service control policy (an organization policy)."""
    return policy_denied(action, "service control policy", explicit=explicit, policy_arn=policy_arn)


def identity_denied(action: str, *, explicit: bool = False) -> str:
    """Denied by the caller's own identity-based policy."""
    return policy_denied(action, "identity-based policy", explicit=explicit)


def ec2_encoded_denied() -> str:
    """EC2's denial: no policy type, only an encoded authorization message."""
    return (
        "You are not authorized to perform this operation. Encoded authorization "
        "failure message: AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_exampleEncodedBlob"
    )


class DenyingSession:
    """Wraps a real boto3 session; every API call in a denied region fails.

    ``client(service, region_name=None)`` returns a real client. If the
    client's region is a key of ``denied``, every API call it makes (including
    the calls a paginator makes while it is iterated) returns that region's
    error through botocore's normal response handling, so the raised
    exception and botocore's events are the ones a real denial produces.
    Everything else (``region_name``, ``events`` ...) comes from the wrapped
    session.
    """

    def __init__(self, real_session: Any, denied: dict[str, ClientError]):
        self._real = real_session
        self._denied = dict(denied)

    def client(self, service: str, region_name: str | None = None, **kwargs: Any) -> Any:
        client = self._real.client(service, region_name=region_name, **kwargs)
        error = self._denied.get(region_name or self._real.region_name)
        if error is not None:
            response = dict(error.response)
            response.setdefault("ResponseMetadata", {"HTTPStatusCode": 403})

            def deny(**_: Any) -> tuple[AWSResponse, dict]:
                return AWSResponse(None, 403, {}, None), copy.deepcopy(response)

            client.meta.events.register("before-call", deny)
        return client

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class AnalyzerSession:
    """Wraps a session; IAM Access Analyzer answers from a fixed list per region.

    moto does not implement Access Analyzer, so ``analyzers`` maps a region to
    the analyzer dicts ListAnalyzers returns there (a region not in the map has
    none). If the wrapped session denies the region, its error comes first.
    """

    def __init__(self, inner: Any, analyzers: dict[str, list[dict]]):
        self._inner = inner
        self._analyzers = analyzers

    def client(self, service: str, region_name: str | None = None, **kwargs: Any) -> Any:
        client = self._inner.client(service, region_name=region_name, **kwargs)
        if service == "accessanalyzer":
            region = region_name or self._inner.region_name
            found = copy.deepcopy(self._analyzers.get(region, []))

            def answer(model: Any = None, **_: Any) -> tuple[AWSResponse, dict]:
                assert model.name == "ListAnalyzers", model.name
                return AWSResponse(None, 200, {}, None), {"analyzers": found}

            client.meta.events.register("before-call", answer)
        return client

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def active_analyzer(name: str = "acct") -> dict:
    return {"name": name, "type": "ACCOUNT", "status": "ACTIVE"}


@contextlib.contextmanager
def failing_calls(rules: dict[str, Any]):
    """Make chosen botocore operations fail; every other call is real (moto).

    ``rules`` maps an operation name (``GetPolicyVersion``) to a ClientError
    (every call fails) or to a function of the call's parameters that returns a
    ClientError to raise or None to let the call through.
    """
    from unittest import mock

    from botocore.client import BaseClient

    real = BaseClient._make_api_call

    def fake(self, operation_name, api_params):
        rule = rules.get(operation_name)
        if rule is not None:
            error = rule(api_params) if callable(rule) else rule
            if error is not None:
                raise error
        return real(self, operation_name, api_params)

    with mock.patch.object(BaseClient, "_make_api_call", fake):
        yield
