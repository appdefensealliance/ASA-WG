"""Helpers shared by the DOCX reports."""

from __future__ import annotations

from ada_cloud_audit.models import AssessmentReport, Verdict, overall_value

# DOCX wording. The JSON report uses the overall value itself and never says
# "in compliance"; "IN COMPLIANCE" is the template's existing wording.
SUMMARY_TEXT = {
    "remediation_required": "REMEDIATION REQUIRED",
    "incomplete": "ASSESSMENT INCOMPLETE",
    "no_failures_found": "IN COMPLIANCE",
}


def docx_summary_text(report: AssessmentReport) -> str:
    """Header summary text for the run."""
    return SUMMARY_TEXT[overall_value(report.results)]


def section_verdicts(report: AssessmentReport) -> dict[str, Verdict]:
    """Aggregate verdict per section id (manual counts as INC, retired is ignored).

    A section whose results are all retired has no verdict and is left out.
    """
    verdicts = {
        sid: report.section_verdict(sid)
        for sid in dict.fromkeys(r.section_id for r in report.results)
    }
    return {sid: v for sid, v in verdicts.items() if v is not None}
