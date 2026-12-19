"""Tests for the CLI entry point."""

import pytest

from ada_cloud_audit import cli


def test_cli_fail_closed_writes_nothing(tmp_path, monkeypatch):
    import boto3

    def no_session(*a, **k):
        raise AssertionError("a cloud session was created")

    monkeypatch.setattr(boto3, "Session", no_session)
    monkeypatch.setattr(
        "ada_cloud_audit.requirements_list.DEFAULT_LIST_PATH", tmp_path / "missing.json"
    )
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as e:
        cli.main(["--provider", "aws", "--output-dir", str(out)])
    assert e.value.code == 2
    assert not out.exists()


def test_docx_deprecation_warning(tmp_path, monkeypatch, capsys):
    from ada_cloud_audit.models import AssessmentReport, Provider, RequirementResult, Verdict

    report = AssessmentReport(
        provider=Provider.AWS,
        results=[
            RequirementResult(
                spec_id="2.8.1", title="t", platform="AWS", section_id="2.8",
                section_name="s", domain="d", verdict=Verdict.PASS, evidence="e",
            )
        ],
    )
    monkeypatch.setattr(cli, "run_assessment", lambda args, plan: report)
    out = tmp_path / "out"
    cli.main(["--provider", "aws", "--output-dir", str(out)])
    err = capsys.readouterr().err
    assert "DOCX reports are deprecated and will be removed in a later release" in err
    assert (out / "assessment_results.json").exists()


def test_no_docx_warning_with_json_only(tmp_path, monkeypatch, capsys):
    from ada_cloud_audit.models import AssessmentReport, Provider

    monkeypatch.setattr(
        cli, "run_assessment", lambda args, plan: AssessmentReport(provider=Provider.AWS)
    )
    cli.main(["--provider", "aws", "--output-dir", str(tmp_path / "o"), "--json-only"])
    assert "deprecated" not in capsys.readouterr().err


def test_regions_option_rejected(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--regions", "us-east-1"])
    assert e.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_json_tool_version_is_current(tmp_path, monkeypatch):
    import json

    from ada_cloud_audit import __version__
    from ada_cloud_audit.runner import build_report

    def stub(args, plan):
        return build_report(plan, [], args)

    monkeypatch.setattr(cli, "run_assessment", stub)
    out = tmp_path / "out"
    cli.main(["--provider", "gcp", "--project", "p", "--json-only", "--output-dir", str(out)])
    doc = json.loads((out / "assessment_results.json").read_text())
    assert __version__ == "0.2.0"
    assert doc["metadata"]["tool_version"] == "0.2.0"


def test_help_describes_region_scope(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "starting region" in out
    # REQ-025: every enabled region not blocked by an organization policy is assessed
    assert ("All regions the account has enabled are assessed, except regions an organization "
            "policy (a service control policy) blocks") in out


def _plan_and_session(monkeypatch):
    """Let ``cli.main`` run on AWS with a stub session and no checks."""
    from types import SimpleNamespace

    import boto3

    monkeypatch.setattr(boto3, "Session", lambda **k: SimpleNamespace(region_name="us-east-1"))
    monkeypatch.setattr(cli, "run_checks", lambda plan, session, progress: [])


def test_cli_identity_failure_writes_nothing(tmp_path, monkeypatch, capsys):
    from ada_cloud_audit.identity import IdentityError

    _plan_and_session(monkeypatch)
    ran = []
    monkeypatch.setattr(cli, "run_checks", lambda *a: ran.append(1) or [])

    def fail(provider, session):
        raise IdentityError("AWS: could not identify the account (denied)")

    monkeypatch.setattr(cli, "identify", fail)
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as e:
        cli.main(["--provider", "aws", "--region", "us-east-1", "--output-dir", str(out), "--json-only"])
    assert e.value.code == 2
    assert "ERROR: AWS: could not identify the account (denied)" in capsys.readouterr().err
    assert not out.exists()
    assert ran == []


def test_json_has_scope_principal_and_times(tmp_path, monkeypatch):
    import json

    from ada_cloud_audit.identity import RunIdentity

    _plan_and_session(monkeypatch)
    events = []
    monkeypatch.setattr(
        cli, "identify",
        lambda provider, session: events.append("identify") or RunIdentity(
            scope={"scope_id": "123456789012", "account_id": "123456789012"},
            principal={"arn": "arn:aws:iam::123456789012:user/u"},
        ),
    )
    monkeypatch.setattr(cli, "run_checks", lambda plan, session, progress: events.append("checks") or [])
    out = tmp_path / "out"
    cli.main(["--provider", "aws", "--region", "us-east-1", "--output-dir", str(out), "--json-only"])
    assert events == ["identify", "checks"]
    meta = json.loads((out / "assessment_results.json").read_text())["metadata"]
    assert meta["scope"]["scope_id"] == "123456789012"
    assert meta["principal"] == {"arn": "arn:aws:iam::123456789012:user/u"}
    for key in ("started_at", "finished_at"):
        assert meta[key].endswith("+00:00") and "." not in meta[key]
    assert meta["started_at"] <= meta["finished_at"]


REDACTED = "[redacted: looks like key content]"

# What a shell passes for an unquoted $(cat lab.key): the PEM split at whitespace.
# Each entry builds argv from those words; True if argparse would quote them.
KEY_IN_ARGUMENTS = {
    "signing-key-equals-unquoted": (lambda w: ["--signing-key=" + w[0], *w[1:]], True),
    "signing-key-space-unquoted": (lambda w: ["--signing-key", *w], False),
    "ambiguous-option-prefix": (lambda w: ["--s=" + w[3]], True),
    "invalid-choice": (lambda w: ["--provider", w[3]], True),
    "invalid-choice-quoted-pem": (
        lambda w: ["--provider", f"{' '.join(w[:3])}\n{w[3]}\n{' '.join(w[4:])}\n"], True
    ),
    "keygen": (lambda w: ["keygen", "--out-dir", "keys", "--name=" + w[0], *w[1:]], True),
    "verify": (
        lambda w: ["verify", "x.json", "--trusted-keys", "t.json", "--scope=" + w[0], *w[1:]],
        True,
    ),
}


@pytest.mark.parametrize("case", KEY_IN_ARGUMENTS)
def test_argument_errors_never_echo_key_content(tmp_path, monkeypatch, capsys, case):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from tests.test_signing import _pem, key_fragments

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run_assessment", lambda *a: pytest.fail("the run started"))
    key = Ed25519PrivateKey.generate()
    make_argv, quoted = KEY_IN_ARGUMENTS[case]
    with pytest.raises(SystemExit) as e:
        cli.main(make_argv(_pem(key).decode().split()))
    assert e.value.code == 2
    captured = capsys.readouterr()
    assert "error: " in captured.err
    if quoted:
        assert REDACTED in captured.err
    for text in (captured.out, captured.err):
        for needle in key_fragments(key):
            assert needle not in text
    assert not (tmp_path / "keys").exists()


def test_argument_errors_still_name_ordinary_arguments(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--provider", "oracle", "--bogus", "x"])
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "unrecognized arguments: --bogus x" in err or "invalid choice: 'oracle'" in err
    assert REDACTED not in err
