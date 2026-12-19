"""Tests for the AWS region ledger, denial classification and per-region helper."""

import json
from types import SimpleNamespace

import pytest

from ada_cloud_audit.checks.aws.regions import (
    ACCESS_DENIED_CODES,
    RegionLedger,
    RegionState,
    clear_ledger,
    current_ledger,
    denied_by_org_policy,
    start_ledger,
)
from ada_cloud_audit.checks.base import (
    GLOBAL,
    SCP_SKIP_NOTE,
    RegionResult,
    make_result,
    region_result,
    run_multi_region,
)
from ada_cloud_audit.models import Provider, Status, Verdict
from ada_cloud_audit.report.json_report import report_to_dict
from ada_cloud_audit.runner import build_report, prepare_run, run_checks
from tests.aws_fakes import (
    PRINCIPAL,
    SCP_ARN,
    DenyingSession,
    client_error,
    ec2_encoded_denied,
    identity_denied,
    policy_denied,
    scp_denied,
)

ACTION = "rds:DescribeDBInstances"
OFFERED = {"us-east-1": True, "sa-east-1": True, "ap-east-1": False}
TWO_ENABLED = {"us-east-1": True, "eu-west-1": True}
DB_ARN = "arn:aws:rds:eu-west-1:111122223333:db:orders"


# --- denial classification -------------------------------------------------


@pytest.mark.parametrize(
    "message",
    [
        scp_denied(ACTION),
        scp_denied(ACTION, policy_arn=SCP_ARN),
        scp_denied(ACTION, explicit=False),
    ],
    ids=["explicit", "explicit-with-arn", "implicit"],
)
def test_denied_by_org_policy_scp_message(message):
    assert denied_by_org_policy(client_error("AccessDenied", message)) is True


@pytest.mark.parametrize("code", sorted(ACCESS_DENIED_CODES))
def test_denied_by_org_policy_every_access_denied_code(code):
    assert denied_by_org_policy(client_error(code, scp_denied(ACTION))) is True


def test_denied_by_org_policy_ignores_case():
    message = scp_denied(ACTION, explicit=False).upper()
    assert denied_by_org_policy(client_error("AccessDeniedException", message)) is True


@pytest.mark.parametrize("explicit", [False, True], ids=["implicit", "explicit"])
def test_denied_by_org_policy_identity_message(explicit):
    err = client_error("AccessDenied", identity_denied(ACTION, explicit=explicit))
    assert denied_by_org_policy(err) is False


@pytest.mark.parametrize(
    "policy_type",
    [
        "resource control policy",
        "VPC endpoint policy",
        "permissions boundary",
        "session policy",
        "resource-based policy",
    ],
)
@pytest.mark.parametrize("explicit", [False, True], ids=["implicit", "explicit"])
def test_denied_by_org_policy_other_policy_types(policy_type, explicit):
    message = policy_denied(ACTION, policy_type, explicit=explicit, policy_arn=SCP_ARN)
    assert denied_by_org_policy(client_error("AccessDenied", message)) is False


def test_denied_by_org_policy_ec2_encoded_message():
    err = client_error("UnauthorizedOperation", ec2_encoded_denied())
    assert denied_by_org_policy(err) is False


def test_denied_by_org_policy_needs_access_denied_code():
    assert denied_by_org_policy(client_error("Throttling", scp_denied(ACTION))) is False


def test_denied_by_org_policy_bare_phrase_is_not_enough():
    message = (
        f"User: {PRINCIPAL} is not authorized to perform: {ACTION}. "
        "Ask your administrator about the service control policy."
    )
    assert denied_by_org_policy(client_error("AccessDenied", message)) is False


# --- ledger ----------------------------------------------------------------


class _RegionsStub:
    """A session whose only API is ec2:DescribeRegions; counts the calls."""

    region_name = "eu-west-1"

    def __init__(self, regions=()):
        self.regions = list(regions)
        self.calls = []

    def client(self, service, region_name=None):
        assert service == "ec2"
        stub = self

        class _EC2:
            def describe_regions(self, **kwargs):
                stub.calls.append(kwargs)
                return {"Regions": stub.regions}

        return _EC2()


def test_region_state_values():
    assert [s.value for s in RegionState] == ["checked", "not_enabled", "blocked_by_org_policy", "not_read"]


def test_ledger_states():
    ledger = RegionLedger("us-east-1", dict(OFFERED))
    ledger.record("sa-east-1", "org_denied")
    ledger.record("us-east-1", "read")
    assert ledger.enabled_regions() == ["sa-east-1", "us-east-1"]
    assert ledger.states() == {
        "us-east-1": "checked",
        "ap-east-1": "not_enabled",
        "sa-east-1": "blocked_by_org_policy",
    }


def test_ledger_region_nothing_recorded_is_not_read():
    ledger = RegionLedger("us-east-1", dict(OFFERED))
    assert ledger.states()["us-east-1"] == "not_read"


def test_ledger_region_read_by_any_requirement_is_checked():
    ledger = RegionLedger("us-east-1", dict(OFFERED))
    ledger.record("sa-east-1", "org_denied")
    ledger.record("sa-east-1", "read")
    ledger.record("us-east-1", "error")
    assert ledger.states()["sa-east-1"] == "checked"
    assert ledger.states()["us-east-1"] == "not_read"  # only errors: nothing was read


def test_ledger_record_rejects_unknown_outcome():
    ledger = RegionLedger("us-east-1", dict(OFFERED))
    with pytest.raises(ValueError):
        ledger.record("us-east-1", "skipped")


def test_ledger_states_from_stub_session(aws_session):
    # REQ-029: one enabled region, one opt-in region not enabled, one region
    # denied by a service control policy.
    session = DenyingSession(
        aws_session, {"sa-east-1": client_error("AccessDenied", scp_denied(ACTION))}
    )
    ledger = start_ledger(session, offered=dict(OFFERED))
    run_multi_region(session, "6.4.1", "Title", "AWS", _rds_region_check)
    assert ledger.states() == {
        "us-east-1": "checked",
        "ap-east-1": "not_enabled",
        "sa-east-1": "blocked_by_org_policy",
    }


def test_start_ledger_reads_describe_regions(aws_session):
    ledger = start_ledger(aws_session)
    assert ledger.start_region == "us-east-1"
    assert ledger.enumeration_error is None
    assert ledger.offered["us-east-1"] is True
    assert ledger.offered["ap-east-1"] is False  # moto: not-opted-in
    assert current_ledger(aws_session) is ledger


def test_start_ledger_opt_in_statuses():
    stub = _RegionsStub([
        {"RegionName": "eu-west-1", "OptInStatus": "opt-in-not-required"},
        {"RegionName": "af-south-1", "OptInStatus": "opted-in"},
        {"RegionName": "ap-east-1", "OptInStatus": "not-opted-in"},
    ])
    ledger = start_ledger(stub)
    assert stub.calls == [{"AllRegions": True}]
    assert ledger.offered == {"eu-west-1": True, "af-south-1": True, "ap-east-1": False}
    assert ledger.start_region == "eu-west-1"


def test_start_ledger_with_offered_does_not_call_describe_regions():
    stub = _RegionsStub()
    ledger = start_ledger(stub, offered={"eu-west-1": True})
    assert stub.calls == []
    assert current_ledger(stub) is ledger
    assert stub.calls == []


def test_current_ledger_starts_once_until_cleared():
    stub = _RegionsStub([{"RegionName": "eu-west-1", "OptInStatus": "opt-in-not-required"}])
    first = current_ledger(stub)
    assert current_ledger(stub) is first
    assert len(stub.calls) == 1
    clear_ledger()
    assert current_ledger(stub) is not first
    assert len(stub.calls) == 2


def test_current_ledger_is_per_session():
    one, two = _RegionsStub(), _RegionsStub()
    ledger = start_ledger(one, offered={"eu-west-1": True})
    assert current_ledger(two) is not ledger


# --- region_result / RegionResult -------------------------------------------


def test_region_result_verdicts():
    assert region_result("e", 2, [], []).verdict == Verdict.PASS
    assert region_result("e", 2, ["a"], []).verdict == Verdict.FAIL
    assert region_result("e", 0, [], ["x"]).verdict == Verdict.INCONCLUSIVE
    assert region_result("e", 1, ["a"], ["x"]).verdict == Verdict.FAIL
    assert region_result("e", 1, [], []).details == {}


def test_region_result_defaults_are_not_shared():
    a, b = RegionResult(Verdict.PASS, "e"), RegionResult(Verdict.PASS, "e")
    a.failing.append("x")
    a.unread.append("y")
    a.details["k"] = 1
    assert (b.failing, b.unread, b.details) == ([], [], {})
    assert b.resources_checked == 0


# --- run_multi_region --------------------------------------------------------

PLAIN = SimpleNamespace(region_name="us-east-1")  # no API calls in these checks


def _fixed(by_region):
    """Region check returning (or raising) a fixed value per region; records calls."""
    calls = []

    def check(session, region):
        calls.append(region)
        value = by_region[region]
        if isinstance(value, BaseException):
            raise value
        return value

    check.calls = calls
    return check


def _run(session, region_check, offered, global_check=None):
    start_ledger(session, offered=offered)
    return run_multi_region(
        session, "6.4.1", "Title", "AWS", region_check, global_check=global_check
    )


def _rds_region_check(session, region):
    rds = session.client("rds", region_name=region)
    arns = [
        db["DBInstanceArn"]
        for page in rds.get_paginator("describe_db_instances").paginate()
        for db in page["DBInstances"]
    ]
    return region_result(f"{len(arns)} RDS instances", len(arns), [], [])


def _ec2_region_check(session, region):
    reservations = session.client("ec2", region_name=region).describe_instances()["Reservations"]
    return region_result(f"{len(reservations)} reservations", len(reservations), [], [])


def test_multi_region_all_pass():
    check = _fixed({
        "us-east-1": region_result("2 instances encrypted", 2, [], []),
        "eu-west-1": region_result("1 instance encrypted", 1, [], []),
    })
    result = _run(PLAIN, check, TWO_ENABLED)
    assert result.verdict == Verdict.PASS
    assert result.spec_id == "6.4.1"
    assert result.by_region == {
        "eu-west-1": {"verdict": "P", "resources_checked": 1},
        "us-east-1": {"verdict": "P", "resources_checked": 2},
    }
    assert result.details == {}
    assert result.data_region is None


def test_multi_region_one_fail():
    check = _fixed({
        "us-east-1": region_result("2 instances encrypted", 2, [], []),
        "eu-west-1": region_result("1 of 3 unencrypted", 3, [DB_ARN], []),
    })
    result = _run(PLAIN, check, TWO_ENABLED)
    assert result.verdict == Verdict.FAIL
    assert result.by_region["eu-west-1"] == {
        "verdict": "F", "resources_checked": 3, "failing": [DB_ARN],
    }
    assert result.by_region["us-east-1"] == {"verdict": "P", "resources_checked": 2}


def test_multi_region_unread_gives_inc():
    check = _fixed({
        "us-east-1": region_result("2 instances encrypted", 2, [], []),
        "eu-west-1": region_result("could not read tags", 1, [], ["rds:ListTagsForResource: Throttling"]),
    })
    result = _run(PLAIN, check, TWO_ENABLED)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region["eu-west-1"] == {
        "verdict": "INC", "resources_checked": 1,
        "unread": ["rds:ListTagsForResource: Throttling"],
    }


def test_multi_region_error_gives_inc(aws_session):
    session = DenyingSession(aws_session, {"sa-east-1": client_error("Throttling", "Rate exceeded")})
    result = _run(session, _rds_region_check, {"us-east-1": True, "sa-east-1": True})
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region["sa-east-1"] == {
        "verdict": "INC", "resources_checked": 0,
        "unread": ["rds:DescribeDBInstances: Throttling"],
    }
    assert current_ledger(session).outcomes["sa-east-1"] == {"error"}


def test_multi_region_unread_plus_fail_gives_f():
    check = _fixed({
        "us-east-1": client_error("Throttling", "Rate exceeded", "DescribeDBInstances"),
        "eu-west-1": region_result("1 of 3 unencrypted", 3, [DB_ARN], []),
    })
    result = _run(PLAIN, check, TWO_ENABLED)
    assert result.verdict == Verdict.FAIL
    assert result.by_region["us-east-1"]["verdict"] == "INC"
    assert result.by_region["us-east-1"]["unread"] == ["DescribeDBInstances: Throttling"]
    assert result.by_region["eu-west-1"]["failing"] == [DB_ARN]


def test_multi_region_scp_region_skipped(aws_session):
    session = DenyingSession(
        aws_session,
        {"sa-east-1": client_error("AccessDenied", scp_denied(ACTION, policy_arn=SCP_ARN))},
    )
    result = _run(session, _rds_region_check, {"us-east-1": True, "sa-east-1": True})
    assert result.verdict == Verdict.PASS
    assert result.by_region == {
        "sa-east-1": {"skipped": "blocked_by_org_policy", "call": "rds:DescribeDBInstances: AccessDenied",
                      "note": SCP_SKIP_NOTE},
        "us-east-1": {"verdict": "P", "resources_checked": 0},
    }
    assert current_ledger(session).states()["sa-east-1"] == "blocked_by_org_policy"


def test_multi_region_identity_denied_gives_inc(aws_session):
    session = DenyingSession(
        aws_session, {"sa-east-1": client_error("AccessDenied", identity_denied(ACTION))}
    )
    result = _run(session, _rds_region_check, {"us-east-1": True, "sa-east-1": True})
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region["sa-east-1"] == {
        "verdict": "INC", "resources_checked": 0,
        "unread": ["rds:DescribeDBInstances: AccessDenied"],
    }
    assert current_ledger(session).states()["sa-east-1"] == "not_read"


def test_multi_region_unknown_origin_gives_inc(aws_session):
    session = DenyingSession(
        aws_session, {"sa-east-1": client_error("UnauthorizedOperation", ec2_encoded_denied())}
    )
    result = _run(session, _ec2_region_check, {"us-east-1": True, "sa-east-1": True})
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region["sa-east-1"] == {
        "verdict": "INC", "resources_checked": 0,
        "unread": ["ec2:DescribeInstances: UnauthorizedOperation"],
    }


def test_multi_region_exception_gives_inc():
    check = _fixed({
        "us-east-1": region_result("ok", 1, [], []),
        "eu-west-1": RuntimeError("boom"),
    })
    result = _run(PLAIN, check, TWO_ENABLED)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region["eu-west-1"] == {
        "verdict": "INC", "resources_checked": 0, "unread": ["RuntimeError: boom"],
    }


def test_multi_region_not_enabled_never_called():
    check = _fixed({"us-east-1": region_result("ok", 1, [], [])})
    result = _run(PLAIN, check, {"us-east-1": True, "ap-east-1": False})
    assert check.calls == ["us-east-1"]
    assert "ap-east-1" not in result.by_region
    assert result.verdict == Verdict.PASS


def test_multi_region_opt_in_required_skipped(aws_session):
    session = DenyingSession(
        aws_session, {"sa-east-1": client_error("OptInRequired", "The AWS Access Key Id needs a subscription")}
    )
    result = _run(session, _rds_region_check, {"us-east-1": True, "sa-east-1": True})
    assert result.verdict == Verdict.PASS
    assert result.by_region["sa-east-1"] == {"skipped": "not_enabled",
                                             "call": "rds:DescribeDBInstances: OptInRequired"}


def test_multi_region_no_region_assessed_gives_inc(aws_session):
    denied = client_error("AccessDenied", scp_denied(ACTION))
    session = DenyingSession(aws_session, {"us-east-1": denied, "sa-east-1": denied})
    result = _run(session, _rds_region_check, {"us-east-1": True, "sa-east-1": True})
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "no region could be assessed" in result.evidence
    assert {region: entry["skipped"] for region, entry in result.by_region.items()} == {
        "sa-east-1": "blocked_by_org_policy",
        "us-east-1": "blocked_by_org_policy",
    }


def test_multi_region_no_enabled_region_gives_inc():
    check = _fixed({})
    result = _run(PLAIN, check, {"ap-east-1": False})
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "no region could be assessed" in result.evidence
    assert result.by_region == {}


def test_describe_regions_denied_gives_inc(aws_session):
    session = DenyingSession(
        aws_session, {"us-east-1": client_error("UnauthorizedOperation", ec2_encoded_denied())}
    )
    check = _fixed({})
    result = run_multi_region(session, "6.4.1", "Title", "AWS", check)
    ledger = current_ledger(session)
    assert ledger.enumeration_error == "ec2:DescribeRegions: UnauthorizedOperation"
    assert ledger.offered == {}
    assert ledger.states() == {}
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.details["unread"] == ["ec2:DescribeRegions: UnauthorizedOperation"]
    assert "ec2:DescribeRegions" in result.evidence
    assert result.by_region == {}
    assert check.calls == []


def test_describe_regions_denied_with_global_failure_gives_f():
    # REQ-024: a failure found in data that could be read is F, with the
    # unread part (the region list) still named.
    session = SimpleNamespace(region_name="us-east-1")
    ledger = start_ledger(session, offered={})
    ledger.enumeration_error = "ec2:DescribeRegions: AccessDenied"
    failing = ["arn:aws:cloudfront::111122223333:distribution/E1"]
    result = run_multi_region(
        session, "3.11.18", "Title", "AWS", _fixed({}),
        global_check=lambda s: region_result("1 distribution without logging", 1, failing, []),
    )
    assert result.verdict == Verdict.FAIL
    assert result.details["unread"] == ["ec2:DescribeRegions: AccessDenied"]
    assert result.by_region == {
        "global": {"verdict": "F", "resources_checked": 1, "failing": failing},
    }


def test_global_check_entry():
    assert GLOBAL == "global"
    failing = ["arn:aws:cloudfront::111122223333:distribution/E1"]
    check = _fixed({
        "us-east-1": region_result("ok", 1, [], []),
        "eu-west-1": region_result("ok", 2, [], []),
    })
    result = _run(
        PLAIN, check, TWO_ENABLED,
        global_check=lambda s: region_result("1 distribution without logging", 1, failing, []),
    )
    assert result.verdict == Verdict.FAIL
    assert result.by_region[GLOBAL] == {"verdict": "F", "resources_checked": 1, "failing": failing}
    assert "[global] 1 distribution without logging" in result.evidence.splitlines()
    assert GLOBAL not in current_ledger(PLAIN).outcomes


DISTRIBUTION = "arn:aws:cloudfront::111122223333:distribution/E1"


def _cloudfront_global_check(session):
    items = session.client("cloudfront").list_distributions()["DistributionList"].get("Items", [])
    return region_result(f"{len(items)} distributions", len(items), [], [])


@pytest.mark.parametrize(
    "error",
    [
        client_error("AccessDenied", scp_denied("cloudfront:ListDistributions")),
        client_error("OptInRequired", "The AWS Access Key Id needs a subscription"),
    ],
    ids=["scp-denied", "opt-in-required"],
)
def test_global_check_denied_gives_inc(aws_session, error):
    # Only regions may be skipped: a global part that cannot be read is INC.
    # The global client uses the session's region (us-east-1), which is denied;
    # the enabled regions are not.
    session = DenyingSession(aws_session, {"us-east-1": error})
    result = _run(
        session, _rds_region_check, {"eu-west-1": True, "sa-east-1": True},
        global_check=_cloudfront_global_check,
    )
    code = error.response["Error"]["Code"]
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region[GLOBAL] == {
        "verdict": "INC", "resources_checked": 0,
        "unread": [f"cloudfront:ListDistributions: {code}"],
    }
    assert result.by_region["eu-west-1"] == {"verdict": "P", "resources_checked": 0}
    assert set(current_ledger(session).outcomes) == {"eu-west-1", "sa-east-1"}


def test_global_pass_with_every_region_skipped_gives_inc(aws_session):
    denied = client_error("AccessDenied", scp_denied(ACTION))
    session = DenyingSession(aws_session, {"us-east-1": denied, "sa-east-1": denied})
    result = _run(
        session, _rds_region_check, {"us-east-1": True, "sa-east-1": True},
        global_check=lambda s: region_result("0 distributions", 0, [], []),
    )
    assert result.verdict == Verdict.INCONCLUSIVE
    assert "no region could be assessed" in result.evidence
    assert result.by_region[GLOBAL] == {"verdict": "P", "resources_checked": 0}


def test_global_fail_with_every_region_skipped_gives_f(aws_session):
    denied = client_error("AccessDenied", scp_denied(ACTION))
    session = DenyingSession(aws_session, {"us-east-1": denied, "sa-east-1": denied})
    result = _run(
        session, _rds_region_check, {"us-east-1": True, "sa-east-1": True},
        global_check=lambda s: region_result("1 distribution without logging", 1, [DISTRIBUTION], []),
    )
    assert result.verdict == Verdict.FAIL
    assert result.by_region[GLOBAL]["failing"] == [DISTRIBUTION]


def test_multi_region_returned_verdict_used_as_given():
    # A region check may return INC directly (for example a wildcard limited
    # only by conditions); the helper does not recompute it.
    check = _fixed({
        "us-east-1": RegionResult(Verdict.INCONCLUSIVE, "wildcard limited only by conditions", 3),
        "eu-west-1": region_result("ok", 1, [], []),
    })
    result = _run(PLAIN, check, TWO_ENABLED)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region["us-east-1"] == {"verdict": "INC", "resources_checked": 3}


def test_multi_region_returned_fail_used_as_given():
    # A per-region setting that is off is F with no resource to list.
    check = _fixed({
        "us-east-1": RegionResult(Verdict.FAIL, "EBS default encryption is off", 0),
        "eu-west-1": region_result("ok", 1, [], []),
    })
    result = _run(PLAIN, check, TWO_ENABLED)
    assert result.verdict == Verdict.FAIL
    assert result.by_region["us-east-1"] == {"verdict": "F", "resources_checked": 0}


@pytest.mark.parametrize(
    "returned, problem",
    [
        (RegionResult(Verdict.PASS, "ok", 2, unread=["rds:ListTagsForResource: Throttling"]),
         "region check returned P with unread data"),
        (RegionResult(Verdict.PASS, "ok", 2, failing=[DB_ARN]),
         "region check returned P with failing resources"),
    ],
    ids=["unread", "failing"],
)
def test_multi_region_returned_pass_with_unread_or_failing_rejected(returned, problem):
    check = _fixed({"us-east-1": returned, "eu-west-1": region_result("ok", 1, [], [])})
    result = _run(PLAIN, check, TWO_ENABLED)
    assert result.verdict == Verdict.INCONCLUSIVE
    assert result.by_region["us-east-1"] == {
        "verdict": "INC", "resources_checked": 0, "unread": [problem],
    }


def test_multi_region_entry_details_only_when_present():
    check = _fixed({
        "us-east-1": region_result("ok", 1, [], [], {"setting": "enabled"}),
        "eu-west-1": region_result("ok", 1, [], []),
    })
    result = _run(PLAIN, check, TWO_ENABLED)
    assert result.by_region["us-east-1"]["details"] == {"setting": "enabled"}
    assert "details" not in result.by_region["eu-west-1"]


def test_multi_region_rejects_old_tuple_contract():
    check = _fixed({
        "us-east-1": (True, "ok", {}),
        "eu-west-1": region_result("ok", 1, [], []),
    })
    result = _run(PLAIN, check, TWO_ENABLED)
    assert result.verdict == Verdict.INCONCLUSIVE
    entry = result.by_region["us-east-1"]
    assert entry["verdict"] == "INC"
    assert "tuple" in entry["unread"][0]


def test_multi_region_evidence_one_line_per_region(aws_session):
    session = DenyingSession(
        aws_session, {"sa-east-1": client_error("AccessDenied", scp_denied(ACTION))}
    )
    result = _run(session, _rds_region_check, {"us-east-1": True, "sa-east-1": True, "ap-east-1": False})
    lines = result.evidence.splitlines()
    assert [line.split("]")[0] + "]" for line in lines] == ["[sa-east-1]", "[us-east-1]"]
    assert lines[1] == "[us-east-1] 0 RDS instances"
    json.dumps(result.by_region)


# --- runner integration ------------------------------------------------------

ARGS = SimpleNamespace(lab_name="", app_name="", app_version="", company="")


def _list_file(tmp_path, requirements, provider="aws"):
    doc = {
        "schema_version": 1,
        "profile_version": "2.1.1",
        "providers": {
            "aws": {"display_name": "AWS"},
            "azure": {"display_name": "Azure"},
            "gcp": {"display_name": "Google"},
        },
        "sections": {"1.2": "Section 1.2", "2.8": "Section 2.8"},
        "requirements": [
            {
                "id": rid,
                "provider": provider,
                "section_id": ".".join(rid.split(".")[:2]),
                "title": f"List title {rid}",
                "status": status,
                "retired_reason": "Removed" if status == "retired" else None,
            }
            for rid, status in requirements
        ],
    }
    path = tmp_path / "list.json"
    path.write_text(json.dumps(doc))
    return path


@pytest.fixture
def patch_registry(monkeypatch):
    def apply(checks):
        monkeypatch.setattr("ada_cloud_audit.runner.get_checks_for_provider", lambda p: checks)
        monkeypatch.setattr("ada_cloud_audit.runner.registry_available", lambda p: True)
    return apply


def _account_wide(spec_id, data_region=None, platform="AWS"):
    def check(session):
        return make_result(spec_id, "t", platform, Verdict.PASS, "ok", data_region=data_region)
    return check


def _regional(spec_id):
    def check(session):
        return run_multi_region(
            session, spec_id, "t", "AWS", lambda s, r: region_result("ok", 0, [], [])
        )
    return check


def test_account_wide_data_region(tmp_path, aws_session, patch_registry):
    path = _list_file(tmp_path, [
        ("1.2.1", "active"), ("1.2.2", "active"), ("2.8.2", "active"),
        ("2.8.3", "active"), ("2.8.4", "retired"),
    ])
    patch_registry({
        "1.2.1": _account_wide("1.2.1"),
        "1.2.2": _account_wide("1.2.2", data_region="eu-west-1"),
        "2.8.2": _regional("2.8.2"),
    })
    plan = prepare_run(Provider.AWS, path)
    results = run_checks(plan, aws_session)
    account, own_region, regional, manual, retired = results

    assert account.data_region == "us-east-1" and account.by_region is None
    assert own_region.data_region == "eu-west-1"
    assert regional.data_region is None
    assert regional.verdict == Verdict.PASS
    assert "us-east-1" in regional.by_region and "ap-east-1" not in regional.by_region
    assert manual.status == Status.MANUAL and manual.data_region is None
    assert retired.status == Status.RETIRED and retired.data_region is None

    report = build_report(plan, results, ARGS)
    assert report.start_region == "us-east-1"
    assert report.regions["us-east-1"] == "checked"
    assert report.regions["ap-east-1"] == "not_enabled"
    assert set(report.regions) == set(current_ledger(aws_session).offered)


def test_runner_describe_regions_denied(tmp_path, aws_session, patch_registry):
    # Review Focus 2: the run completes; the regional requirement is INC
    # naming ec2:DescribeRegions; regions is {}.
    session = DenyingSession(
        aws_session, {"us-east-1": client_error("UnauthorizedOperation", ec2_encoded_denied())}
    )
    path = _list_file(tmp_path, [("1.2.1", "active"), ("2.8.2", "active")])
    patch_registry({"1.2.1": _account_wide("1.2.1"), "2.8.2": _regional("2.8.2")})
    plan = prepare_run(Provider.AWS, path)
    account, regional = run_checks(plan, session)
    assert regional.verdict == Verdict.INCONCLUSIVE
    assert "ec2:DescribeRegions" in regional.evidence
    assert account.verdict == Verdict.PASS and account.data_region == "us-east-1"
    report = build_report(plan, [account, regional], ARGS)
    assert report.regions == {}
    assert report.start_region == "us-east-1"


def test_runner_azure_has_no_region_fields(tmp_path, patch_registry):
    path = _list_file(tmp_path, [("1.2.1", "active")], provider="azure")
    patch_registry({"1.2.1": _account_wide("1.2.1", platform="Azure")})
    plan = prepare_run(Provider.AZURE, path)
    results = run_checks(plan, None)
    assert results[0].data_region is None and results[0].by_region is None
    report = build_report(plan, results, ARGS)
    assert report.start_region is None and report.regions is None
    meta = report_to_dict(report)["metadata"]
    assert "start_region" not in meta and "regions" not in meta


# --- a requirement's region skip stands only if the region as a whole is skipped -------

import ada_cloud_audit.checks.aws.regions as regions_mod  # noqa: E402

RDS_SCP = client_error("AccessDenied", scp_denied(ACTION))
EC2_SCP = client_error("UnauthorizedOperation", scp_denied("ec2:DescribeInstances"))
EC2_IDENTITY = client_error("UnauthorizedOperation", identity_denied("ec2:DescribeInstances"))


def _run_two(tmp_path, patch_registry, monkeypatch, session, offered):
    """6.4.1 reads RDS and 5.4.1 reads EC2 in every region; returns (results, report)."""
    path = _list_file(tmp_path, [("5.4.1", "active"), ("6.4.1", "active")])

    def regional(spec_id, region_check):
        return lambda s: run_multi_region(s, spec_id, "t", "AWS", region_check)

    patch_registry({"5.4.1": regional("5.4.1", _ec2_region_check),
                    "6.4.1": regional("6.4.1", _rds_region_check)})
    real_start = regions_mod.start_ledger
    monkeypatch.setattr(regions_mod, "start_ledger", lambda s: real_start(s, offered=dict(offered)))
    plan = prepare_run(Provider.AWS, path)
    results = run_checks(plan, session)
    return {r.spec_id: r for r in results}, build_report(plan, results, ARGS)


def test_service_scp_denial_in_a_region_read_elsewhere_is_inc(tmp_path, aws_session, patch_registry,
                                                                monkeypatch):
    session = DenyingSession(aws_session, {("sa-east-1", "rds"): RDS_SCP})
    results, report = _run_two(tmp_path, patch_registry, monkeypatch, session,
                               {"us-east-1": True, "sa-east-1": True})
    rds = results["6.4.1"]
    assert rds.verdict == Verdict.INCONCLUSIVE, rds.evidence
    entry = rds.by_region["sa-east-1"]
    assert entry["verdict"] == "INC" and entry["resources_checked"] == 0
    assert entry["unread"] and "rds:DescribeDBInstances: AccessDenied" in entry["unread"][0]
    assert "[sa-east-1] Skipped" not in rds.evidence
    assert "rds:DescribeDBInstances: AccessDenied" in rds.evidence
    assert results["5.4.1"].verdict == Verdict.PASS
    assert report.regions == {"sa-east-1": "checked", "us-east-1": "checked"}
    as_json = {r["spec_id"]: r for r in report_to_dict(report)["results"]}
    assert as_json["6.4.1"]["verdict"] == "INC"
    assert as_json["6.4.1"]["by_region"]["sa-east-1"]["verdict"] == "INC"
    assert report_to_dict(report)["metadata"]["regions"]["sa-east-1"] == "checked"


def test_region_denied_for_every_requirement_stays_skipped(tmp_path, aws_session, patch_registry,
                                                           monkeypatch):
    session = DenyingSession(aws_session, {("sa-east-1", "rds"): RDS_SCP, ("sa-east-1", "ec2"): EC2_SCP})
    results, report = _run_two(tmp_path, patch_registry, monkeypatch, session,
                               {"us-east-1": True, "sa-east-1": True})
    for spec_id in ("5.4.1", "6.4.1"):
        assert results[spec_id].verdict == Verdict.PASS, results[spec_id].evidence
        assert results[spec_id].by_region["sa-east-1"]["skipped"] == "blocked_by_org_policy"
    assert report.regions["sa-east-1"] == "blocked_by_org_policy"
    as_json = {r["spec_id"]: r for r in report_to_dict(report)["results"]}
    assert as_json["6.4.1"]["by_region"]["sa-east-1"]["skipped"] == "blocked_by_org_policy"


def test_scp_skip_beside_an_identity_denial_is_inc(tmp_path, aws_session, patch_registry, monkeypatch):
    """Nothing was read in the region, but not every outcome was an organization-policy denial."""
    session = DenyingSession(aws_session, {("sa-east-1", "rds"): RDS_SCP, ("sa-east-1", "ec2"): EC2_IDENTITY})
    results, report = _run_two(tmp_path, patch_registry, monkeypatch, session,
                               {"us-east-1": True, "sa-east-1": True})
    assert results["6.4.1"].verdict == Verdict.INCONCLUSIVE
    assert results["6.4.1"].by_region["sa-east-1"]["verdict"] == "INC"
    assert report.regions["sa-east-1"] == "not_read"


def test_scp_skip_note_travels_with_the_json(aws_session):
    session = DenyingSession(aws_session, {"sa-east-1": RDS_SCP})
    result = _run(session, _rds_region_check, {"us-east-1": True, "sa-east-1": True})
    entry = result.by_region["sa-east-1"]
    assert entry["skipped"] == "blocked_by_org_policy"
    assert entry["call"] == "rds:DescribeDBInstances: AccessDenied"
    assert "service control policy" in entry["note"] and "developer" in entry["note"]


def test_opt_in_required_only_region_is_not_checked(aws_session):
    session = DenyingSession(aws_session, {"sa-east-1": client_error("OptInRequired", "needs a subscription")})
    _run(session, _rds_region_check, {"us-east-1": True, "sa-east-1": True})
    states = current_ledger(session).states()
    assert states["sa-east-1"] == "not_enabled"
    assert states["us-east-1"] == "checked"


def test_org_denied_and_error_only_region_is_not_checked():
    ledger = RegionLedger("us-east-1", {"us-east-1": True, "sa-east-1": True})
    ledger.record("sa-east-1", "org_denied")
    ledger.record("sa-east-1", "error")
    ledger.record("us-east-1", "read")
    assert ledger.states() == {"sa-east-1": "not_read", "us-east-1": "checked"}


def test_region_where_every_service_of_a_check_failed_is_not_read(aws_session):
    """A multi-service region check that returns with every service unread read nothing."""
    from ada_cloud_audit.checks.base import assess_services

    def check(session, region):
        unread = []

        def rds():
            session.client("rds", region_name=region).describe_db_instances()

        def ec2():
            session.client("ec2", region_name=region).describe_instances()

        assess_services([("rds", rds), ("ec2", ec2)], unread)
        return region_result("nothing", 0, [], unread)

    session = DenyingSession(aws_session, {("sa-east-1", "rds"): RDS_SCP, ("sa-east-1", "ec2"): EC2_IDENTITY})
    result = _run(session, check, {"us-east-1": True, "sa-east-1": True})
    assert result.by_region["sa-east-1"]["verdict"] == "INC"
    assert current_ledger(session).states()["sa-east-1"] == "not_read"


def test_lambda_only_scp_denial_makes_1_2_1_inc_where_the_region_was_read(tmp_path, aws_session,
                                                                         patch_registry, monkeypatch):
    """The finding's case, with the real checks: 5.4.1 reads sa-east-1, Lambda is SCP-denied there."""
    from ada_cloud_audit.checks.aws.compute import check_lambda_runtimes
    from ada_cloud_audit.checks.aws.storage import check_ebs_encryption

    path = _list_file(tmp_path, [("1.2.1", "active"), ("5.4.1", "active")])
    patch_registry({"1.2.1": check_lambda_runtimes, "5.4.1": check_ebs_encryption})
    real_start = regions_mod.start_ledger
    monkeypatch.setattr(regions_mod, "start_ledger",
                        lambda s: real_start(s, offered={"us-east-1": True, "sa-east-1": True}))
    lambda_scp = client_error("AccessDeniedException", scp_denied("lambda:ListFunctions"))
    session = DenyingSession(aws_session, {("sa-east-1", "lambda"): lambda_scp})
    plan = prepare_run(Provider.AWS, path)
    runtimes, _ebs = run_checks(plan, session)
    assert runtimes.verdict == Verdict.INCONCLUSIVE, runtimes.evidence
    entry = runtimes.by_region["sa-east-1"]
    assert entry["verdict"] == "INC"
    assert entry["unread"][0].startswith("lambda:ListFunctions: AccessDeniedException")
    assert build_report(plan, [runtimes, _ebs], ARGS).regions["sa-east-1"] == "checked"
