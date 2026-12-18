"""Tests for result statuses and aggregation."""

from ada_cloud_audit.models import (
    AssessmentReport,
    Provider,
    RequirementResult,
    Status,
    Verdict,
    overall_value,
)


def _r(spec_id, verdict, status=Status.AUTOMATED):
    return RequirementResult(
        spec_id=spec_id, title="t", platform="AWS", section_id="2.8",
        section_name="s", domain="Identity and Access Management",
        verdict=verdict, evidence="", status=status,
    )


def test_overall_remediation_required():
    rs = [_r("2.8.1", Verdict.PASS), _r("2.8.2", Verdict.FAIL), _r("2.8.3", Verdict.INCONCLUSIVE)]
    assert overall_value(rs) == "remediation_required"


def test_overall_incomplete():
    assert overall_value([_r("2.8.1", Verdict.PASS), _r("2.8.2", Verdict.INCONCLUSIVE)]) == "incomplete"
    assert overall_value([_r("2.8.1", Verdict.PASS), _r("2.8.2", None, Status.MANUAL)]) == "incomplete"


def test_overall_no_failures_found():
    rs = [_r("2.8.1", Verdict.PASS), _r("2.8.2", Verdict.NOT_APPLICABLE),
          _r("2.8.3", None, Status.RETIRED)]
    assert overall_value(rs) == "no_failures_found"


def test_section_verdict_manual_counts_as_inc_and_retired_ignored():
    rep = AssessmentReport(provider=Provider.AWS, results=[
        _r("2.8.1", Verdict.PASS), _r("2.8.2", None, Status.MANUAL)])
    assert rep.section_verdict("2.8") == Verdict.INCONCLUSIVE
    rep = AssessmentReport(provider=Provider.AWS, results=[
        _r("2.8.1", Verdict.PASS), _r("2.8.2", None, Status.RETIRED)])
    assert rep.section_verdict("2.8") == Verdict.PASS
    assert rep.domain_verdict("Identity and Access Management") == Verdict.PASS


def test_all_retired_section_and_domain_have_no_verdict():
    rep = AssessmentReport(provider=Provider.AWS, results=[
        _r("2.8.1", None, Status.RETIRED), _r("2.8.2", None, Status.RETIRED)])
    assert rep.section_verdict("2.8") is None
    assert rep.domain_verdict("Identity and Access Management") is None
    from ada_cloud_audit.report.common import section_verdicts
    assert "2.8" not in section_verdicts(rep)
