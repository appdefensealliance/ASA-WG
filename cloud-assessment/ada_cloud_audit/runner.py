"""Run the requirement list for one provider: one result per listed requirement."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ada_cloud_audit import __version__
from ada_cloud_audit.checks.registry import get_checks_for_provider, registry_available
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

logger = logging.getLogger("ada_cloud_audit")

_EXTRAS = {Provider.AWS: "boto3", Provider.AZURE: "ada-cloud-audit[azure]", Provider.GCP: "ada-cloud-audit[gcp]"}


class RunnerError(Exception):
    """The run cannot start; the message names the cause and the provider key."""


@dataclass
class RunPlan:
    provider: Provider
    provider_key: str
    req_list: RequirementList
    requirements: list[ListedRequirement]
    checks: dict[str, Callable]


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
        raise RunnerError(
            f"[{key}] no checks are registered for provider {key}: the {key} SDK is not "
            f"installed (install {_EXTRAS[provider]})"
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

    def emit(msg: str) -> None:
        logger.info(msg)
        if progress:
            progress(msg)

    for i, req in enumerate(plan.requirements, 1):
        section_name = plan.req_list.sections.get(req.section_id, "Unknown")

        def make(verdict, evidence, status, details=None, check_title=None):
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
            )

        if req.status == "retired":
            result = make(None, f"Retired: {req.retired_reason}", Status.RETIRED)
            emit(f"[{i}/{total}] {req.id} RETIRED")
        elif req.id not in plan.checks:
            result = make(None, "Not automated: manual test required", Status.MANUAL)
            emit(f"[{i}/{total}] {req.id} MANUAL")
        else:
            emit(f"[{i}/{total}] Running check {req.id} ...")
            try:
                raw = plan.checks[req.id](session)
                evidence = raw.evidence
                if raw.spec_id != req.id:
                    evidence = f"{evidence} (check reported {raw.spec_id})"
                result = make(
                    raw.verdict, evidence, Status.AUTOMATED,
                    details=raw.details, check_title=raw.title,
                )
                emit(f"  {_SYMBOLS.get(raw.verdict, '???')} {req.id}: {req.title}")
            except Exception as e:  # a failing check must not stop the run
                logger.error("  ERROR running check %s: %s", req.id, e)
                result = make(
                    Verdict.INCONCLUSIVE,
                    f"Unexpected error running check: {e}",
                    Status.AUTOMATED,
                )
                emit(f"  ERROR {req.id}: {e}")
        results.append(result)
    return results


def build_report(plan: RunPlan, results: list[RequirementResult], args) -> AssessmentReport:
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
    )
