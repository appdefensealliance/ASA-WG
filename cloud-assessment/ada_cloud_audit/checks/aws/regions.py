"""AWS regions for one run: which regions the account offers, and what happened in each.

Every region the account has enabled is assessed. A region is skipped only if
it is not enabled or an organization policy (a service control policy) blocks
it; any other denial or error makes that region inconclusive. Whether a
region is blocked is settled after every check has run, from what all of
them recorded (see ``RegionLedger.states`` and ``reconcile_region_skips``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from typing import Any

from botocore.exceptions import ClientError


class RegionState(str, Enum):
    CHECKED = "checked"  # some regional read succeeded
    NOT_ENABLED = "not_enabled"  # not enabled for the account (or every call said OptInRequired)
    BLOCKED_BY_ORG_POLICY = "blocked_by_org_policy"  # every call was denied by a service control policy
    NOT_READ = "not_read"  # attempted, nothing read, and not wholly blocked or not enabled


ACCESS_DENIED_CODES = frozenset({
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "AuthorizationError",
    "AuthorizationErrorException",
})

# The context phrases AWS puts in an access-denied message when a service
# control policy caused it (IAM User Guide, "Troubleshoot access denied error
# messages"). Other policy types (resource control policies, VPC endpoint
# policies, permissions boundaries, session, resource-based and identity-based
# policies) and messages without a policy type (EC2's encoded message) do not
# match, so those denials are errors, not skips.
_ORG_POLICY_PHRASES = (
    "with an explicit deny in a service control policy",
    "because no service control policy allows",
)

_ENABLED_OPT_IN = frozenset({"opt-in-not-required", "opted-in"})

# What one regional requirement recorded for a region: its region check returned
# having read something ("read"), was denied by a service control policy
# ("org_denied"), got OptInRequired ("not_enabled"), or read nothing for any
# other reason ("error").
OUTCOMES = frozenset({"read", "org_denied", "not_enabled", "error"})


def error_code(err: BaseException) -> str:
    """The AWS error code of a ClientError, else the exception's type name."""
    if isinstance(err, ClientError):
        return err.response.get("Error", {}).get("Code") or "Unknown"
    return type(err).__name__


def denied_by_org_policy(err: ClientError) -> bool:
    """True only for an access denial the message attributes to a service control policy."""
    if error_code(err) not in ACCESS_DENIED_CODES:
        return False
    message = (err.response.get("Error", {}).get("Message") or "").lower()
    return any(phrase in message for phrase in _ORG_POLICY_PHRASES)


@dataclass
class RegionLedger:
    """The regions one run found, and what each regional read recorded."""

    start_region: str | None  # the session's region; None only without one
    offered: dict[str, bool]  # region -> enabled
    outcomes: dict[str, set[str]] = field(default_factory=dict)
    enumeration_error: str | None = None

    def enabled_regions(self) -> list[str]:
        return sorted(region for region, enabled in self.offered.items() if enabled)

    def record(self, region: str, outcome: str) -> None:
        if outcome not in OUTCOMES:
            raise ValueError(f"unknown region outcome {outcome!r}; expected one of {sorted(OUTCOMES)}")
        self.outcomes.setdefault(region, set()).add(outcome)

    def states(self) -> dict[str, str]:
        """Each offered region's state, from what every requirement recorded there.

        A region any requirement read is checked. A region where nothing was
        read is blocked_by_org_policy only if every outcome was a service
        control policy denial, and not_enabled if every outcome was
        OptInRequired; otherwise (errors, mixed outcomes, or no regional
        requirement ran) it is not_read.
        """
        states = {}
        for region in sorted(self.offered):
            recorded = self.outcomes.get(region, set())
            if not self.offered[region]:
                state = RegionState.NOT_ENABLED
            elif "read" in recorded:
                state = RegionState.CHECKED
            elif recorded and recorded <= {"org_denied"}:
                state = RegionState.BLOCKED_BY_ORG_POLICY
            elif recorded and recorded <= {"not_enabled"}:
                state = RegionState.NOT_ENABLED
            else:
                state = RegionState.NOT_READ
            states[region] = state.value
        return states


# The ledger of the current run, with the session it belongs to.
_current: tuple[Any, RegionLedger] | None = None


def start_ledger(session: Any, offered: dict[str, bool] | None = None) -> RegionLedger:
    """Start the run's ledger: list the account's regions unless offered is given.

    If the regions cannot be listed, offered is empty and enumeration_error
    names the call, so every regional requirement is inconclusive.
    """
    global _current
    error = None
    if offered is None:
        try:
            response = session.client("ec2").describe_regions(AllRegions=True)
            offered = {
                r["RegionName"]: r.get("OptInStatus") in _ENABLED_OPT_IN
                for r in response["Regions"]
            }
        except Exception as exc:  # the run must go on; regional results become INC
            error = f"ec2:DescribeRegions: {error_code(exc)}"
            offered = {}
    ledger = RegionLedger(
        start_region=getattr(session, "region_name", None),
        offered=dict(offered),
        enumeration_error=error,
    )
    _current = (session, ledger)
    return ledger


def current_ledger(session: Any) -> RegionLedger:
    """The ledger started for this session; starts one if there is none."""
    if _current is not None and _current[0] is session:
        return _current[1]
    return start_ledger(session)


def clear_ledger() -> None:
    global _current
    _current = None


class FailedCalls:
    """Names the AWS service and operation behind each ClientError.

    A ClientError carries the operation but not the service. While this
    recorder is active, clients the session creates report every call that
    returned an error status, so label() can name both.
    """

    def __init__(self, session: Any):
        self._events = getattr(session, "events", None)
        self._failed: list[tuple[str, str]] = []
        self._id = f"ada-cloud-audit-failed-calls-{id(self)}"

    def _on_after_call(self, http_response: Any = None, model: Any = None, **_: Any) -> None:
        if model is not None and getattr(http_response, "status_code", 0) >= 300:
            self._failed.append((model.service_model.service_name, model.name))

    def __enter__(self) -> "FailedCalls":
        if self._events is not None:
            self._events.register("after-call", self._on_after_call, unique_id=self._id)
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._events is not None:
            self._events.unregister("after-call", unique_id=self._id)

    def label(self, err: ClientError) -> str:
        """``iam-action: Code`` (``Operation: Code`` if the service is unknown); see ``iam_action``."""
        operation = err.operation_name
        for service, name in reversed(self._failed):
            if name == operation:
                return f"{iam_action(service, operation)}: {error_code(err)}"
        return f"{operation}: {error_code(err)}"


# IAM names some services differently from botocore (for the services the checks call).
_IAM_PREFIX = {
    "accessanalyzer": "access-analyzer",
    "apigatewayv2": "apigateway",
    "efs": "elasticfilesystem",
    "elbv2": "elasticloadbalancing",
}
# API Gateway authorizes by HTTP verb (apigateway:GET), not by operation name.
_HTTP_VERB_SERVICES = frozenset({"apigateway", "apigatewayv2"})
# Operations whose IAM action has another name.
_IAM_ACTION = {
    ("s3", "ListBuckets"): "ListAllMyBuckets",
    ("s3", "GetPublicAccessBlock"): "GetBucketPublicAccessBlock",
}


@lru_cache(maxsize=None)
def _http_method(service: str, operation: str) -> str | None:
    import botocore.session

    try:
        model = botocore.session.get_session().get_service_model(service)
        return model.operation_model(operation).http["method"]
    except Exception:  # an unknown service or operation: fall back to the operation name
        return None


def iam_action(service: str, operation: str) -> str:
    """The IAM action a botocore call needs: ``elasticloadbalancing:DescribeLoadBalancers``.

    API Gateway calls give the HTTP verb with the operation:
    ``apigateway:GET (GetRestApis)``; a renamed action gives the operation the
    same way: ``s3:ListAllMyBuckets (ListBuckets)``.
    """
    prefix = _IAM_PREFIX.get(service, service)
    if service in _HTTP_VERB_SERVICES:
        verb = _http_method(service, operation)
        if verb:
            return f"{prefix}:{verb} ({operation})"
    action = _IAM_ACTION.get((service, operation), operation)
    return f"{prefix}:{action}" + (f" ({operation})" if action != operation else "")
