"""JSON report output for ADA Cloud assessment results."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_cloud_audit.evidence.signing import sign_document
from ada_cloud_audit.models import (
    AssessmentReport,
    Provider,
    RequirementResult,
    Status,
    Verdict,
    overall_value,
)

FORMAT_VERSION = 2


def _summary(report: AssessmentReport) -> dict:
    automated = [r for r in report.results if r.status == Status.AUTOMATED]

    def count(verdict: Verdict) -> int:
        return sum(1 for r in automated if r.verdict == verdict)

    return {
        "pass": count(Verdict.PASS),
        "fail": count(Verdict.FAIL),
        "not_applicable": count(Verdict.NOT_APPLICABLE),
        "inconclusive": count(Verdict.INCONCLUSIVE),
        "manual": sum(1 for r in report.results if r.status == Status.MANUAL),
        "retired": sum(1 for r in report.results if r.status == Status.RETIRED),
        "overall": overall_value(report.results),
    }


def _result_to_dict(r: RequirementResult) -> dict:
    data = {
        "spec_id": r.spec_id,
        "title": r.title,
        "check_title": r.check_title,
        "platform": r.platform,
        "domain": r.domain,
        "section_id": r.section_id,
        "section_name": r.section_name,
        "status": r.status.value,
        "verdict": r.verdict.value if r.verdict is not None else None,
        "evidence": r.evidence,
        "details": r.details,
    }
    if r.by_region is not None:
        data["by_region"] = r.by_region
    if r.data_region is not None:
        data["data_region"] = r.data_region
    return data


def report_to_dict(report: AssessmentReport) -> dict:
    """Convert an AssessmentReport to a JSON-serializable dictionary."""
    metadata = {
        "provider": report.provider.value,
        "provider_key": report.provider_key,
        "lab_name": report.lab_name,
        "app_name": report.app_name,
        "app_version": report.app_version,
        "company": report.company,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_requirements": len(report.results),
        "tool_version": report.tool_version,
        "list_schema_version": report.list_schema_version,
        "profile_version": report.profile_version,
        "list_sha256": report.list_sha256,
        "scope": report.scope,
        "principal": report.principal,
        "started_at": report.started_at,
        "finished_at": report.finished_at,
    }
    if report.provider == Provider.AWS:
        metadata["start_region"] = report.start_region
        metadata["regions"] = report.regions
    return {
        "format_version": FORMAT_VERSION,
        "metadata": metadata,
        "summary": _summary(report),
        "results": [_result_to_dict(r) for r in report.results],
    }


def write_json_report(
    report: AssessmentReport,
    output_path: str,
    signing_key: Ed25519PrivateKey | None = None,
) -> None:
    """Write the assessment report as a JSON file, signed if a key is given.

    The document is round-tripped through JSON first, so values JSON can't
    encode natively (datetimes) are signed in the form they are written, and
    text with no UTF-8 form (a lone surrogate) is written and signed as "?"
    instead of failing the run at the end. Without a key, ``signature`` is
    ``null``.
    """
    text = json.dumps(report_to_dict(report), default=str, ensure_ascii=False)
    doc = json.loads(text.encode("utf-8", "replace"))
    if signing_key is None:
        doc["signature"] = None
    else:
        doc = sign_document(doc, signing_key)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
