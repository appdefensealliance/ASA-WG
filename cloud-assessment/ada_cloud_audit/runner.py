"""Run the requirement list for one provider: one result per listed requirement."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from ada_cloud_audit import __version__
from ada_cloud_audit.checks.registry import (
    get_checks_for_provider,
    registry_available,
    registry_import_error,
)
from ada_cloud_audit.models import (
    AssessmentReport,
    Provider,
    RequirementResult,
    Status,
    Verdict,
    get_domain,
    get_section_id,
)
from ada_cloud_audit.requirements_list import (
    PROVIDER_KEYS,
    ListedRequirement,
    ListError,
    RequirementList,
    load_requirement_list,
)

if TYPE_CHECKING:
    from ada_cloud_audit.checks.aws.regions import RegionLedger

logger = logging.getLogger("ada_cloud_audit")

_EXTRAS = {Provider.AZURE: "ada-cloud-audit[azure]", Provider.GCP: "ada-cloud-audit[gcp]"}


class RunnerError(Exception):
    """The run cannot start; the message names the cause and the provider key."""


@dataclass
class RunPlan:
    provider: Provider
    provider_key: str
    req_list: RequirementList
    requirements: list[ListedRequirement]
    checks: dict[str, Callable]
    ledger: RegionLedger | None = None  # AWS: set by run_checks


def prepare_run(provider: Provider, list_path: Path | None = None) -> RunPlan:
    """Validate everything needed to run, without touching any cloud."""
    key = PROVIDER_KEYS[provider]
    try:
        req_list = load_requirement_list(list_path)
    except ListError as exc:
        raise RunnerError(f"[{key}] {exc}") from exc

    requirements = req_list.for_provider(key)
    if not requirements:
        raise RunnerError(f"[{key}] the requirement list has no requirements for provider {key}")
    if not any(r.status == "active" for r in requirements):
        raise RunnerError(f"[{key}] the requirement list has no active requirements for provider {key}")

    if not registry_available(provider):
        cause = registry_import_error(provider) or "import error not recorded"
        extra = _EXTRAS.get(provider)
        hint = f" (if the SDK is missing, install {extra})" if extra else ""
        raise RunnerError(
            f"[{key}] no checks are registered for provider {key}: "
            f"the check modules failed to import: {cause}{hint}"
        )
    checks = get_checks_for_provider(provider)
    if not checks:
        raise RunnerError(f"[{key}] the check registry for provider {key} is empty")
    return RunPlan(provider, key, req_list, requirements, dict(checks))


_SYMBOLS = {
    Verdict.PASS: "PASS",
    Verdict.FAIL: "FAIL",
    Verdict.NOT_APPLICABLE: "N/A",
    Verdict.INCONCLUSIVE: "INC",
}


def run_checks(
    plan: RunPlan,
    session: Any,
    progress: Callable[[str], None] | None = None,
) -> list[RequirementResult]:
    """One result per listed requirement, in ID order, under the listed ID."""
    display = plan.req_list.display_name(plan.provider_key)
    total = len(plan.requirements)
    results: list[RequirementResult] = []
    is_aws = plan.provider == Provider.AWS
    start_region = None

    def emit(msg: str) -> None:
        # Progress output must never change a result or abort the run.
        try:
            logger.info(msg)
            if progress:
                progress(msg)
        except Exception as exc:
            logger.warning("Progress output failed (ignored): %s: %s", type(exc).__name__, exc)

    if is_aws:
        from ada_cloud_audit.checks.aws.regions import start_ledger

        plan.ledger = start_ledger(session)
        start_region = plan.ledger.start_region
        if plan.ledger.enumeration_error:
            emit(
                f"WARNING: AWS regions could not be listed ({plan.ledger.enumeration_error}); "
                "regional requirements will be INC"
            )

    for i, req in enumerate(plan.requirements, 1):
        section_name = plan.req_list.sections.get(req.section_id, "Unknown")

        def make(verdict, evidence, status, details=None, check_title=None,
                 by_region=None, data_region=None):
            return RequirementResult(
                spec_id=req.id,
                title=req.title,
                platform=display,
                section_id=get_section_id(req.id),
                section_name=section_name,
                domain=get_domain(req.id),
                verdict=verdict,
                evidence=evidence,
                details=details if details is not None else {},
                status=status,
                check_title=check_title,
                by_region=by_region,
                data_region=data_region,
            )

        if req.status == "retired":
            result = make(None, f"Retired: {req.retired_reason}", Status.RETIRED)
            emit(f"[{i}/{total}] {req.id} RETIRED")
        elif req.id not in plan.checks:
            result = make(None, "Not automated: manual test required", Status.MANUAL)
            emit(f"[{i}/{total}] {req.id} MANUAL")
        else:
            emit(f"[{i}/{total}] Running check {req.id} ...")
            result = _run_one(req, plan.checks[req.id], session, make)
            if is_aws and result.by_region is None and result.data_region is None:
                result.data_region = start_region  # account-wide: data came from here
            if result.evidence.startswith("Unexpected error running check"):
                emit(f"  ERROR {req.id}: {result.evidence}")
            else:
                emit(f"  {_SYMBOLS.get(result.verdict, 'INC')} {req.id}: {req.title}")
        results.append(result)

    if is_aws and plan.ledger is not None:
        _reconcile_region_skips(plan.ledger, results, emit)
    return results


def _reconcile_region_skips(ledger: RegionLedger, results: list[RequirementResult], emit) -> None:
    """A requirement's region skip stands only if the run found the whole region skipped."""
    from ada_cloud_audit.checks.base import reconcile_region_skips

    states = ledger.states()
    for result in results:
        if not result.by_region or result.status != Status.AUTOMATED:
            continue
        before = result.verdict
        if reconcile_region_skips(result, states):
            emit(f"  {result.spec_id}: a region skip was not confirmed by the other requirements' reads; "
                 f"verdict {_SYMBOLS.get(before, 'INC')} -> {_SYMBOLS.get(result.verdict, 'INC')}")


def _run_one(req, check, session, make) -> RequirementResult:
    """Run one check; always return exactly one result under the listed ID."""
    try:
        raw = check(session)
    except Exception as e:  # a failing check must not stop the run
        logger.error("  ERROR running check %s: %s: %s", req.id, type(e).__name__, e)
        return make(
            Verdict.INCONCLUSIVE,
            f"Unexpected error running check: {type(e).__name__}: {e}",
            Status.AUTOMATED,
        )
    if not isinstance(raw, RequirementResult):
        return make(
            Verdict.INCONCLUSIVE,
            f"Check registered for {req.id} returned {type(raw).__name__}, "
            "not a RequirementResult; no verdict recorded",
            Status.AUTOMATED,
        )
    if not isinstance(raw.verdict, Verdict):
        return make(
            Verdict.INCONCLUSIVE,
            f"Check registered for {req.id} returned an invalid verdict "
            f"({raw.verdict!r}); no verdict recorded: {raw.evidence}",
            Status.AUTOMATED,
            details=raw.details,
            check_title=raw.title,
        )
    if raw.spec_id != req.id:
        details = dict(raw.details)
        details["reported_spec_id"] = raw.spec_id
        details["reported_verdict"] = raw.verdict.value  # JSON-safe
        return make(
            Verdict.INCONCLUSIVE,
            f"Check registered for {req.id} reported {raw.spec_id}; "
            f"verdict not attributable: {raw.evidence}",
            Status.AUTOMATED,
            details=details,
            check_title=raw.title,
        )
    return make(
        raw.verdict, raw.evidence, Status.AUTOMATED,
        details=raw.details, check_title=raw.title,
        by_region=raw.by_region, data_region=raw.data_region,
    )


def build_report(
    plan: RunPlan,
    results: list[RequirementResult],
    args,
    *,
    scope: dict | None = None,
    principal: dict | None = None,
    started_at: str | None = None,
    finished_at: str | None = None,
) -> AssessmentReport:
    ledger = plan.ledger if plan.provider == Provider.AWS else None
    return AssessmentReport(
        provider=plan.provider,
        results=list(results),
        lab_name=args.lab_name,
        app_name=args.app_name,
        app_version=args.app_version,
        company=args.company,
        provider_key=plan.provider_key,
        tool_version=__version__,
        list_schema_version=plan.req_list.schema_version,
        profile_version=plan.req_list.profile_version,
        list_sha256=plan.req_list.sha256,
        start_region=ledger.start_region if ledger else None,
        regions=ledger.states() if ledger else None,
        scope=scope,
        principal=principal,
        started_at=started_at,
        finished_at=finished_at,
    )
