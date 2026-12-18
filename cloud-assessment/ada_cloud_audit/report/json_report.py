"""JSON report output for ADA Cloud assessment results."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from ada_cloud_audit.models import (
    AssessmentReport,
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


def report_to_dict(report: AssessmentReport) -> dict:
    """Convert an AssessmentReport to a JSON-serializable dictionary."""
    return {
        "format_version": FORMAT_VERSION,
        "metadata": {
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
        },
        "summary": _summary(report),
        "results": [
            {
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
            for r in report.results
        ],
    }


def write_json_report(report: AssessmentReport, output_path: str) -> None:
    """Write the assessment report as a JSON file."""
    data = report_to_dict(report)
    with open(output_path, "w") as f:
        json.dump(data, f, indent=2, default=str)
