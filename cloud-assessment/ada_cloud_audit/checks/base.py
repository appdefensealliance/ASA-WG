"""Base utilities for checks: provider-agnostic helpers and AWS-specific session management."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable

from ada_cloud_audit.models import (
    RequirementResult,
    Verdict,
    get_domain,
    get_section_id,
    get_section_name,
)

logger = logging.getLogger(__name__)


def make_result(
    spec_id: str,
    title: str,
    platform: str,
    verdict: Verdict,
    evidence: str,
    details: dict | None = None,
    by_region: dict | None = None,
    data_region: str | None = None,
) -> RequirementResult:
    """Convenience factory for RequirementResult with auto-populated section/domain."""
    return RequirementResult(
        spec_id=spec_id,
        title=title,
        platform=platform,
        section_id=get_section_id(spec_id),
        section_name=get_section_name(spec_id),
        domain=get_domain(spec_id),
        verdict=verdict,
        evidence=evidence,
        details=details or {},
        by_region=by_region,
        data_region=data_region,
    )


def verdict_for(failing: list, unread: list) -> Verdict:
    """F if anything failed in the data that was read, else INC if any data was unread, else P."""
    if failing:
        return Verdict.FAIL
    if unread:
        return Verdict.INCONCLUSIVE
    return Verdict.PASS


_MAX_LABEL_MESSAGE = 200  # unread labels keep the start of an error message


def unread_label(err: BaseException, resource: str | None = None, service: str | None = None) -> str:
    """Name what could not be read: ``iam-action: Code (resource)``.

    A botocore ClientError gives ``Operation: Code``, or, when the botocore
    service is given, the IAM action the call needs
    (``elasticloadbalancing:DescribeLoadBalancers: AccessDenied``; see
    ``checks.aws.regions.iam_action``); an Azure HttpResponseError gives
    ``HttpResponseError: status code`` (status and a shortened message when
    the error has no code); any other exception gives ``ExceptionType: message``.
    """
    response = getattr(err, "response", None)
    if isinstance(response, dict) and hasattr(err, "operation_name"):
        code = response.get("Error", {}).get("Code") or "Unknown"
        if service:
            from ada_cloud_audit.checks.aws.regions import iam_action

            label = f"{iam_action(service, err.operation_name)}: {code}"
        else:
            label = f"{err.operation_name}: {code}"
    else:
        status = getattr(err, "status_code", None)
        code = getattr(getattr(err, "error", None), "code", None)
        message = " ".join(str(err).split())[:_MAX_LABEL_MESSAGE]
        if isinstance(status, int) and isinstance(code, str) and code:
            detail = f"{status} {code}"
        elif isinstance(status, int):
            detail = f"{status} {message}".strip()
        else:
            detail = message
        label = f"{type(err).__name__}: {detail}".rstrip(": ")
    return f"{label} ({resource})" if resource else label


def finding_result(spec_id: str, title: str, platform: str, failing: list[str], unread: list[str], *,
                   fail_evidence: str, pass_evidence: str, unread_what: str,
                   details: dict | None = None, failing_key: str = "failing") -> RequirementResult:
    """Result for a per-resource check: F on any failure, INC when only unread data remains, else P.

    ``fail_evidence`` is the F text (without the unread note, which is added);
    the INC text is "Could not read <unread_what>" plus the note. Unread
    resources are named in the evidence and in ``details["unread"]`` whether the
    verdict is F or INC (REQ-024). ``details`` goes on every verdict; the F
    result also lists ``failing`` under ``failing_key``.
    """
    verdict = verdict_for(failing, unread)
    details = dict(details or {})
    if verdict == Verdict.PASS:
        return make_result(spec_id, title, platform, verdict, pass_evidence, details)
    if verdict == Verdict.FAIL:
        return make_result(spec_id, title, platform, verdict, fail_evidence + unread_note(unread),
                           {**details, failing_key: failing, "unread": unread})
    return make_result(spec_id, title, platform, verdict,
                       f"Could not read {unread_what}" + unread_note(unread),
                       {**details, "unread": unread})


def unread_note(unread: list[str]) -> str:
    """Evidence suffix naming what could not be read ("" when everything was read)."""
    return ("\nCould not read:\n" + "\n".join(unread)) if unread else ""


GLOBAL = "global"  # by_region key for a requirement's global-service part

_REGION_VERDICTS = (Verdict.PASS, Verdict.FAIL, Verdict.INCONCLUSIVE)
_MAX_MESSAGE = 300  # evidence keeps the start of an error message (EC2's can be long)


@dataclass
class RegionResult:
    """What a region check found in one region (or in the global part)."""

    verdict: Verdict
    evidence: str
    resources_checked: int = 0
    failing: list[str] = field(default_factory=list)  # IDs (ARNs) of failing resources
    unread: list[str] = field(default_factory=list)  # what could not be read
    details: dict = field(default_factory=dict)


def region_result(
    evidence: str,
    resources_checked: int,
    failing: list[str],
    unread: list[str],
    details: dict | None = None,
) -> RegionResult:
    """RegionResult with the verdict derived: F if failing, else INC if unread, else P."""
    if failing:
        verdict = Verdict.FAIL
    elif unread:
        verdict = Verdict.INCONCLUSIVE
    else:
        verdict = Verdict.PASS
    return RegionResult(verdict, evidence, resources_checked, list(failing), list(unread), dict(details or {}))


class NothingRead(Exception):
    """Every service part of a region check failed: the region was attempted and nothing was read."""

    def __init__(self, unread: list[str]):
        super().__init__("; ".join(unread))
        self.unread = list(unread)


def assess_services(parts: list[tuple[str, Callable[[], None]]], unread: list[str]) -> None:
    """Run each service's part of one region check; a failing part makes only that service unread.

    ``parts`` pairs a service name (``sqs``) with a function that lists that
    service's resources in the region and records what it finds in the
    caller's state. A botocore error from a part is added to ``unread``
    (``sqs:ListQueues: AccessDenied``) and the next part still runs, so data
    read from the other services keeps its verdict. When every part was
    denied by an organization policy or got OptInRequired, the first error is
    re-raised, so that ``run_multi_region`` skips the region; when every part
    failed otherwise, ``NothingRead`` is raised, so the region is INC naming
    them and is not counted as read.
    """
    from botocore.exceptions import BotoCoreError, ClientError

    from ada_cloud_audit.checks.aws.regions import denied_by_org_policy, error_code

    errors: list[tuple[str, Exception]] = []
    for service, part in parts:
        try:
            part()
        except (ClientError, BotoCoreError) as err:
            errors.append((service, err))
    skippable = [
        err for _, err in errors
        if isinstance(err, ClientError) and (denied_by_org_policy(err) or error_code(err) == "OptInRequired")
    ]
    if parts and len(skippable) == len(parts):
        raise skippable[0]
    labels = [unread_label(err, service=service) for service, err in errors]
    if parts and len(errors) == len(parts):
        raise NothingRead(unread + labels)
    unread.extend(labels)


def _shorten(text: str) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= _MAX_MESSAGE else text[: _MAX_MESSAGE - 3] + "..."


def _unread_entry(*what: str) -> dict:
    return {"verdict": Verdict.INCONCLUSIVE.value, "resources_checked": 0, "unread": list(what)}


# Travels with every region entry skipped as blocked_by_org_policy (F7).
SCP_SKIP_NOTE = (
    "Skipped because AWS's denial message says a service control policy denied this call; the "
    "tool cannot see the policy (one that denies only read actions, or targets the lab's role, "
    "gives the same message), so get the policy text from the developer and confirm this region "
    "holds no in-scope workloads"
)


def _assess(call: Callable[[], Any], calls: Any, may_skip: bool) -> tuple[dict, str | None, str]:
    """Run one region's (or the global) check: (by_region entry, ledger outcome, evidence).

    Only a region may be skipped (may_skip); for the global part a service
    control policy denial or OptInRequired is an error like any other. A skip
    entry names the refused call; whether the skip stands is settled after
    every check has run (``reconcile_region_skips``).
    """
    from botocore.exceptions import ClientError

    from ada_cloud_audit.checks.aws.regions import denied_by_org_policy, error_code

    try:
        result = call()
    except ClientError as err:
        what = calls.label(err)
        message = _shorten(err.response.get("Error", {}).get("Message") or "")
        if may_skip and denied_by_org_policy(err):
            return (
                {"skipped": "blocked_by_org_policy", "call": what, "note": SCP_SKIP_NOTE},
                "org_denied",
                f"Skipped: blocked by an organization policy ({what})",
            )
        if may_skip and error_code(err) == "OptInRequired":
            return ({"skipped": "not_enabled", "call": what}, "not_enabled",
                    f"Skipped: region not enabled ({what})")
        detail = f": {message}" if message else ""
        return _unread_entry(what), "error", f"Could not read {what}{detail}"
    except NothingRead as err:
        return _unread_entry(*err.unread), "error", "Could not read: " + "; ".join(err.unread)
    except Exception as exc:  # any other error makes the region inconclusive, never a pass
        what = _shorten(f"{type(exc).__name__}: {exc}")
        return _unread_entry(what), "error", f"Could not read: {what}"

    if not isinstance(result, RegionResult) or result.verdict not in _REGION_VERDICTS:
        got = type(result).__name__ if not isinstance(result, RegionResult) else repr(result.verdict)
        what = f"region check returned {got}, not a RegionResult with verdict P, F or INC"
        return _unread_entry(what), "error", f"Could not read: {what}"
    if result.verdict == Verdict.PASS and (result.failing or result.unread):
        problem = " and ".join(
            label for label, present in (
                ("failing resources", result.failing), ("unread data", result.unread)
            ) if present
        )
        what = f"region check returned P with {problem}"
        return _unread_entry(what), "error", f"Could not read: {what}"

    entry: dict = {"verdict": result.verdict.value, "resources_checked": result.resources_checked}
    if result.failing:
        entry["failing"] = list(result.failing)
    if result.unread:
        entry["unread"] = list(result.unread)
    if result.details:
        entry["details"] = result.details
    return entry, "read", result.evidence


_NO_REGION_ASSESSED = "Inconclusive: no region could be assessed"


def _combine_regions(by_region: dict[str, dict], unread: list[str]) -> tuple[Verdict, bool]:
    """(requirement verdict, whether any region has a verdict) from the per-region entries.

    F if any entry is F; else P only if some region was assessed, every entry
    with a verdict is P and nothing else was unread; else INC.
    """
    verdicts = {entry["verdict"] for entry in by_region.values() if "verdict" in entry}
    region_assessed = any("verdict" in entry for key, entry in by_region.items() if key != GLOBAL)
    if Verdict.FAIL.value in verdicts:
        return Verdict.FAIL, region_assessed
    if region_assessed and verdicts == {Verdict.PASS.value} and not unread:
        return Verdict.PASS, region_assessed
    return Verdict.INCONCLUSIVE, region_assessed


def reconcile_region_skips(result: RequirementResult, states: dict[str, str]) -> bool:
    """After every check has run: keep a region skip only if the whole region is in that state.

    A requirement's ``blocked_by_org_policy`` (or ``not_enabled``) entry for a
    region where the run read something, or where other outcomes were not the
    same kind of skip, becomes INC naming the refused call; the requirement's
    verdict is derived again by the ``run_multi_region`` rules and the
    region's evidence line is rewritten. Returns True if anything changed.
    """
    import re

    changed = False
    lines = result.evidence.split("\n")
    for region, entry in (result.by_region or {}).items():
        reason = entry.get("skipped")
        if reason is None or states.get(region) == reason:
            continue
        call = entry.get("call", "the call")
        if reason == "blocked_by_org_policy":
            why = (f"{call} (denied by a service control policy, but {region} is not blocked as "
                   f"a whole: region state {states.get(region, 'unknown')})")
        else:
            why = (f"{call} (OptInRequired, but {region} is not disabled as a whole: "
                   f"region state {states.get(region, 'unknown')})")
        result.by_region[region] = _unread_entry(why)
        prefix = re.compile(rf"^\[{re.escape(region)}\] Skipped: ")
        lines = [f"[{region}] Could not read {why}" if prefix.match(line) else line for line in lines]
        changed = True
    if not changed:
        return False
    verdict, region_assessed = _combine_regions(result.by_region, list(result.details.get("unread", [])))
    if region_assessed:
        lines = [line for line in lines if line != _NO_REGION_ASSESSED]
    result.verdict = verdict
    result.evidence = "\n".join(lines)
    return True


def run_multi_region(
    session: Any,
    spec_id: str,
    title: str,
    platform: str,
    region_check: Callable[[Any, str], RegionResult],
    global_check: Callable[[Any], RegionResult] | None = None,
) -> RequirementResult:
    """Run region_check in every enabled region (and global_check once) and combine them.

    Regions come from the run's region ledger; regions that are not enabled are
    never called. A region whose call is denied by a service control policy is
    skipped (blocked_by_org_policy); OptInRequired skips it as not_enabled; any
    other error makes that region INC. A skip stands only if the run finds the
    whole region in that state, which the runner settles after every check
    (``reconcile_region_skips``). The global part is never skipped. A
    returned INC or F is used as given; a returned P with failing or unread
    data is INC. The requirement is F if any entry is F; else INC when no
    region entry has a verdict (no region could be assessed); else INC if any
    entry is INC or the regions could not be listed; else P.
    """
    from ada_cloud_audit.checks.aws.regions import FailedCalls, current_ledger

    ledger = current_ledger(session)
    by_region: dict[str, dict] = {}
    lines: list[str] = []
    unread: list[str] = []
    if ledger.enumeration_error:
        unread.append(ledger.enumeration_error)
        lines.append(
            f"Regions could not be listed ({ledger.enumeration_error}); "
            "no regional data was read"
        )

    with FailedCalls(session) as calls:
        for region in ledger.enabled_regions():
            entry, outcome, evidence = _assess(lambda: region_check(session, region), calls, True)
            by_region[region] = entry
            if outcome is not None:
                ledger.record(region, outcome)
            lines.append(f"[{region}] {evidence}")
        if global_check is not None:
            entry, _, evidence = _assess(lambda: global_check(session), calls, False)
            by_region[GLOBAL] = entry
            lines.append(f"[{GLOBAL}] {evidence}")

    verdict, region_assessed = _combine_regions(by_region, unread)
    if not region_assessed:
        lines.append(_NO_REGION_ASSESSED)

    return make_result(
        spec_id=spec_id,
        title=title,
        platform=platform,
        verdict=verdict,
        evidence="\n".join(lines),
        details={"unread": unread} if unread else {},
        by_region=by_region,
    )


def get_credential_report(session: Any) -> list[dict]:
    """Generate and retrieve the IAM credential report as a list of dicts."""
    import csv
    import io
    import base64
    import time

    iam = session.client("iam")

    # Generate report (may need to wait)
    for _ in range(10):
        resp = iam.generate_credential_report()
        if resp["State"] == "COMPLETE":
            break
        time.sleep(1)

    report = iam.get_credential_report()
    content = report["Content"]
    if isinstance(content, bytes):
        decoded = content.decode("utf-8")
    else:
        decoded = base64.b64decode(content).decode("utf-8")

    reader = csv.DictReader(io.StringIO(decoded))
    return list(reader)
