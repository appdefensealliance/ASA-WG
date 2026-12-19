"""Signing the results file with a lab's Ed25519 key, and checking the signature."""

import base64
import json
import logging
import os
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_cloud_audit import cli
from ada_cloud_audit.evidence import signing
from ada_cloud_audit.evidence.signing import (
    SigningError,
    VerificationError,
    load_private_key,
    load_trusted_keys,
    verify_signature,
)
from ada_cloud_audit.models import AssessmentReport, Provider, RequirementResult, Verdict
from ada_cloud_audit.report.json_report import write_json_report

UNSIGNED_WARNING = (
    "WARNING: no signing key supplied; the results file is unsigned and will fail "
    "'ada-cloud-audit verify'."
)


def _report():
    return AssessmentReport(
        provider=Provider.AWS,
        provider_key="aws",
        lab_name="Test Lab",
        results=[
            RequirementResult(
                spec_id="2.8.2", title="Password length", platform="AWS", section_id="2.8",
                section_name="s", domain="d", verdict=Verdict.PASS,
                evidence="MinimumPasswordLength is 14",
                details={
                    "MinimumPasswordLength": 14,
                    "CreateDate": datetime(2026, 12, 1, 9, 30, tzinfo=timezone.utc),
                    "Note": "café",
                },
            ),
            RequirementResult(
                spec_id="2.7.1", title="Root keys", platform="AWS", section_id="2.7",
                section_name="s", domain="d", verdict=Verdict.FAIL, evidence="Root keys exist",
            ),
        ],
    )


def _pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _public_raw(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _trusted(tmp_path, *entries):
    """Write a trusted-keys file listing ``(lab_name, Ed25519PrivateKey)`` pairs and load it."""
    path = tmp_path / "trusted_keys.json"
    path.write_text(json.dumps({"keys": [
        {"lab_name": lab, "public_key": base64.b64encode(_public_raw(key)).decode()}
        for lab, key in entries
    ]}))
    return load_trusted_keys(path)


def _signed_file(tmp_path, key, report=None):
    path = tmp_path / "assessment_results.json"
    write_json_report(report or _report(), str(path), signing_key=key)
    return path


def _stub_run(monkeypatch, report=None):
    """Let ``cli.main`` run without a cloud: no session, and ``report`` as the result."""
    import boto3

    calls = []

    def no_session(*a, **k):
        raise AssertionError("a cloud session was created")

    monkeypatch.setattr(boto3, "Session", no_session)
    monkeypatch.setattr(
        cli, "run_assessment", lambda args, plan: calls.append(1) or (report or _report())
    )
    return calls


def test_sign_and_verify_roundtrip(tmp_path):
    key = Ed25519PrivateKey.generate()
    doc = json.loads(_signed_file(tmp_path, key).read_text(encoding="utf-8"))

    sig = doc["signature"]
    assert sig["algorithm"] == "Ed25519" == signing.ALGORITHM
    assert sig["key_fingerprint"] == signing.fingerprint(_public_raw(key))
    assert len(base64.b64decode(sig["value"], validate=True)) == 64

    found = verify_signature(doc, _trusted(tmp_path, ("Test Lab", key)))
    assert found.lab_name == "Test Lab"
    assert found.fingerprint == sig["key_fingerprint"]
    assert found.public_key_raw == _public_raw(key)


def test_sign_details_with_datetime_verifies(tmp_path):
    # Review Focus 4: values JSON can't encode natively are signed as they are written.
    key = Ed25519PrivateKey.generate()
    doc = json.loads(_signed_file(tmp_path, key).read_text(encoding="utf-8"))
    assert doc["results"][0]["details"]["CreateDate"] == "2026-12-01 09:30:00+00:00"
    assert verify_signature(doc, _trusted(tmp_path, ("Test Lab", key))).lab_name == "Test Lab"


def test_canonical_bytes_ignore_signature_and_key_order():
    a = {"b": 1, "a": {"y": "é", "x": [1, 2]}, "signature": {"value": "x"}}
    b = {"a": {"x": [1, 2], "y": "é"}, "b": 1, "signature": None}
    assert signing.canonical_bytes(a) == signing.canonical_bytes(b)
    assert signing.canonical_bytes(a) == '{"a":{"x":[1,2],"y":"é"},"b":1}'.encode("utf-8")


def test_edited_value_fails(tmp_path):
    key = Ed25519PrivateKey.generate()
    doc = json.loads(_signed_file(tmp_path, key).read_text(encoding="utf-8"))
    assert doc["results"][1]["verdict"] == "F"
    doc["results"][1]["verdict"] = "P"
    with pytest.raises(VerificationError) as e:
        verify_signature(doc, _trusted(tmp_path, ("Test Lab", key)))
    assert e.value.reason == "invalid signature"


def test_unencodable_text_is_invalid_signature(tmp_path):
    # A file holding "\ud800" parses into a lone surrogate, which has no UTF-8
    # form; verification reports the file as failed instead of crashing.
    key = Ed25519PrivateKey.generate()
    text = _signed_file(tmp_path, key).read_text(encoding="utf-8")
    doc = json.loads(text.replace('"Root keys exist"', '"\\ud800"'))
    assert doc["results"][1]["evidence"] == "\ud800"
    with pytest.raises(VerificationError) as e:
        verify_signature(doc, _trusted(tmp_path, ("Test Lab", key)))
    assert e.value.reason == "invalid signature"


def test_unknown_key_is_untrusted(tmp_path):
    key = Ed25519PrivateKey.generate()
    doc = json.loads(_signed_file(tmp_path, key).read_text(encoding="utf-8"))
    with pytest.raises(VerificationError) as e:
        verify_signature(doc, _trusted(tmp_path, ("Other Lab", Ed25519PrivateKey.generate())))
    assert e.value.reason == "untrusted key"


@pytest.mark.parametrize("dump_kwargs", [{"indent": None}, {"indent": 4, "sort_keys": True}])
def test_reindented_file_still_verifies(tmp_path, dump_kwargs):
    key = Ed25519PrivateKey.generate()
    original = _signed_file(tmp_path, key).read_text(encoding="utf-8")
    reindented = tmp_path / "reindented.json"
    reindented.write_text(json.dumps(json.loads(original), **dump_kwargs), encoding="utf-8")
    assert reindented.read_text(encoding="utf-8") != original
    reloaded = json.loads(reindented.read_text(encoding="utf-8"))
    assert verify_signature(reloaded, _trusted(tmp_path, ("Test Lab", key))).lab_name == "Test Lab"


def test_unsigned_run_has_null_and_warns(tmp_path, monkeypatch, capsys):
    _stub_run(monkeypatch)
    out = tmp_path / "out"
    cli.main(["--provider", "aws", "--output-dir", str(out), "--json-only"])
    captured = capsys.readouterr()
    assert captured.err.count(UNSIGNED_WARNING) == 2  # before the run and after the file
    assert UNSIGNED_WARNING not in captured.out
    doc = json.loads((out / "assessment_results.json").read_text(encoding="utf-8"))
    assert "signature" in doc and doc["signature"] is None
    with pytest.raises(VerificationError) as e:
        verify_signature(doc, _trusted(tmp_path, ("Test Lab", Ed25519PrivateKey.generate())))
    assert e.value.reason == "unsigned"


def test_empty_env_var_is_unset(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ADA_EVIDENCE_SIGNING_KEY", "")
    _stub_run(monkeypatch)
    out = tmp_path / "out"
    cli.main(["--provider", "aws", "--output-dir", str(out), "--json-only"])
    assert capsys.readouterr().err.count(UNSIGNED_WARNING) == 2
    doc = json.loads((out / "assessment_results.json").read_text(encoding="utf-8"))
    assert doc["signature"] is None


def test_empty_signing_key_option_rejected(tmp_path, monkeypatch, capsys):
    # What `--signing-key "$UNSET_VAR"` passes: a missing key, not an unsigned run.
    calls = _stub_run(monkeypatch)
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as e:
        cli.main(["--provider", "aws", "--output-dir", str(out), "--signing-key", ""])
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "ERROR: --signing-key: the path is empty" in err
    assert "WARNING: no signing key" not in err
    assert calls == []
    assert not out.exists()


def test_signing_key_option_used(tmp_path, monkeypatch, capsys):
    key = Ed25519PrivateKey.generate()
    key_path = tmp_path / "lab.key"
    key_path.write_bytes(_pem(key))
    _stub_run(monkeypatch)
    out = tmp_path / "out"
    cli.main(["--provider", "aws", "--output-dir", str(out), "--json-only",
              "--signing-key", str(key_path)])
    assert "WARNING: no signing key" not in capsys.readouterr().err
    doc = json.loads((out / "assessment_results.json").read_text(encoding="utf-8"))
    assert verify_signature(doc, _trusted(tmp_path, ("Test Lab", key))).lab_name == "Test Lab"


def test_env_var_key_used(tmp_path, monkeypatch, capsys):
    key = Ed25519PrivateKey.generate()
    key_path = tmp_path / "lab.key"
    key_path.write_bytes(_pem(key))
    monkeypatch.setenv("ADA_EVIDENCE_SIGNING_KEY", str(key_path))
    _stub_run(monkeypatch)
    out = tmp_path / "out"
    cli.main(["--provider", "aws", "--output-dir", str(out), "--json-only"])
    assert "WARNING: no signing key" not in capsys.readouterr().err
    doc = json.loads((out / "assessment_results.json").read_text(encoding="utf-8"))
    assert doc["signature"]["key_fingerprint"] == signing.fingerprint(_public_raw(key))
    assert verify_signature(doc, _trusted(tmp_path, ("Test Lab", key))).lab_name == "Test Lab"


def _assert_bad_key(tmp_path, monkeypatch, capsys, key_path, problem, secret=b""):
    """``key_path`` is refused by ``load_private_key`` and by the CLI before any cloud call."""
    with pytest.raises(SigningError) as e:
        load_private_key(key_path)
    message = str(e.value)
    assert str(key_path) in message and problem in message

    calls = _stub_run(monkeypatch)
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--provider", "aws", "--output-dir", str(out), "--signing-key", str(key_path)])
    assert exit_info.value.code == 2
    captured = capsys.readouterr()
    assert f"ERROR: {message}" in captured.err
    assert calls == []
    assert not out.exists()
    assert "ADA Cloud Assessment Tool" not in captured.out
    for line in secret.decode().splitlines():
        if line and not line.startswith("-----"):
            assert line not in message and line not in captured.out + captured.err
    return message


def test_bad_key_missing(tmp_path, monkeypatch, capsys):
    _assert_bad_key(tmp_path, monkeypatch, capsys, tmp_path / "nope.key", "not found")


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0,
                    reason="needs POSIX file permissions and a non-root user")
def test_bad_key_unreadable(tmp_path, monkeypatch, capsys):
    key_path = tmp_path / "lab.key"
    secret = _pem(Ed25519PrivateKey.generate())
    key_path.write_bytes(secret)
    key_path.chmod(0)
    try:
        _assert_bad_key(tmp_path, monkeypatch, capsys, key_path, "cannot read", secret)
    finally:
        key_path.chmod(0o600)


def test_bad_key_malformed(tmp_path, monkeypatch, capsys):
    # A truncated key file still holds key material; the error must not echo it.
    key_path = tmp_path / "lab.key"
    secret = _pem(Ed25519PrivateKey.generate())[:70]
    key_path.write_bytes(secret)
    _assert_bad_key(tmp_path, monkeypatch, capsys, key_path, "not a PEM private key", secret)


def test_bad_key_not_ed25519(tmp_path, monkeypatch, capsys):
    key_path = tmp_path / "lab.key"
    secret = _pem(ec.generate_private_key(ec.SECP256R1()))
    key_path.write_bytes(secret)
    _assert_bad_key(tmp_path, monkeypatch, capsys, key_path, "not an Ed25519 private key", secret)


def test_bad_key_encrypted(tmp_path, monkeypatch, capsys):
    key_path = tmp_path / "lab.key"
    secret = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"passphrase"),
    )
    key_path.write_bytes(secret)
    _assert_bad_key(tmp_path, monkeypatch, capsys, key_path,
                    "encrypted private keys are not supported", secret)


def test_coverage_ignores_signing_key(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as e:
        cli.main(["--coverage", "--signing-key", str(tmp_path / "nope.key")])
    assert e.value.code == 0
    err = capsys.readouterr().err
    assert "ERROR" not in err and "WARNING: no signing key" not in err


def test_private_key_never_in_output_or_logs(tmp_path, monkeypatch, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    key = Ed25519PrivateKey.generate()
    pem = _pem(key)
    key_path = tmp_path / "lab.key"
    key_path.write_bytes(pem)
    _stub_run(monkeypatch)
    out = tmp_path / "out"
    cli.main(["--provider", "aws", "--output-dir", str(out), "--json-only", "--verbose",
              "--signing-key", str(key_path)])

    captured = capsys.readouterr()
    written = (out / "assessment_results.json").read_bytes()
    # The key was used: the file is signed with it.
    signature = json.loads(written).get("signature") or {}
    assert signature.get("key_fingerprint") == signing.fingerprint(_public_raw(key))
    texts = [captured.out, captured.err, caplog.text, written.decode("utf-8")]
    raw = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    body = [line for line in pem.decode().splitlines() if not line.startswith("-----")]
    forbidden = ["PRIVATE KEY", base64.b64encode(raw).decode(), raw.hex(), *body]
    for text in texts:
        for needle in forbidden:
            assert needle not in text
    assert raw not in written


def test_duplicate_trusted_key_rejected(tmp_path):
    # Review Focus 5: one public key under two lab names would make attribution ambiguous.
    key = Ed25519PrivateKey.generate()
    with pytest.raises(SigningError) as e:
        _trusted(tmp_path, ("Lab A", key), ("Lab B", key))
    assert signing.fingerprint(_public_raw(key)) in str(e.value)


def test_trusted_keys_keyed_by_fingerprint(tmp_path):
    a, b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    trusted = _trusted(tmp_path, ("Lab A", a), ("Lab A", b))
    assert set(trusted) == {signing.fingerprint(_public_raw(a)), signing.fingerprint(_public_raw(b))}
    assert {k.lab_name for k in trusted.values()} == {"Lab A"}


@pytest.mark.parametrize("content", [
    "not json",
    json.dumps({"labs": []}),
    json.dumps({"keys": [{"lab_name": "Lab A"}]}),
    json.dumps({"keys": [{"lab_name": "Lab A", "public_key": "!!!"}]}),
    json.dumps({"keys": [{"lab_name": "Lab A", "public_key": base64.b64encode(b"x" * 31).decode()}]}),
])
def test_bad_trusted_keys_file_rejected(tmp_path, content):
    path = tmp_path / "trusted_keys.json"
    path.write_text(content)
    with pytest.raises(SigningError) as e:
        load_trusted_keys(path)
    assert str(path) in str(e.value)


def _key_setting(key, form):
    """What a lab might put in the signing key setting instead of a path."""
    pem = _pem(key).decode()
    body = [line for line in pem.splitlines() if not line.startswith("-----")]
    return {
        "pem": pem,
        "pem_crlf": pem.replace("\n", "\r\n"),
        "pem_one_line": " ".join(pem.split()),
        "body": body[0],
        "body_newline": body[0] + "\n",
        # docker --env-file keeps quotes; a BOM or a NAME= prefix comes from
        # copying a line out of a file.
        "body_double_quoted": f'"{body[0]}"',
        "body_single_quoted": f"'{body[0]}'",
        "body_bom": "\ufeff" + body[0],
        "body_name_prefix": f"ADA_EVIDENCE_SIGNING_KEY={body[0]}",
    }[form]


def key_fragments(key) -> list[str]:
    """Text that must never be printed: the PEM lines, the raw key, and any
    12 characters of the base64 body past the prefix every Ed25519 key shares."""
    pem = _pem(key).decode()
    raw = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    body = next(line for line in pem.splitlines() if not line.startswith("-----"))
    fragments = [line for line in pem.splitlines() if line]
    fragments += ["PRIVATE KEY", base64.b64encode(raw).decode(), raw.hex()]
    fragments += [body[i:i + 12] for i in range(21, len(body) - 11)]
    return fragments


KEY_CONTENT_FORMS = [
    "pem", "pem_crlf", "pem_one_line", "body", "body_newline",
    "body_double_quoted", "body_single_quoted", "body_bom", "body_name_prefix",
]


@pytest.mark.parametrize("form", KEY_CONTENT_FORMS)
@pytest.mark.parametrize("source", ["--signing-key", "ADA_EVIDENCE_SIGNING_KEY"])
def test_key_content_in_setting_refused_without_echo(
    tmp_path, monkeypatch, capsys, caplog, source, form
):
    # CI systems usually hold the key itself in a variable; pasted into the
    # setting, it must not be printed back.
    caplog.set_level(logging.DEBUG)
    key = Ed25519PrivateKey.generate()
    value = _key_setting(key, form)
    calls = _stub_run(monkeypatch)
    out = tmp_path / "out"
    argv = ["--provider", "aws", "--output-dir", str(out), "--json-only", "--verbose"]
    if source == "--signing-key":
        argv += ["--signing-key", value]
    else:
        monkeypatch.setenv("ADA_EVIDENCE_SIGNING_KEY", value)
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code == 2
    captured = capsys.readouterr()
    assert (
        f"ERROR: the {source} setting looks like key content, not a file path; "
        "set it to the path of the .key file"
    ) in captured.err
    assert calls == []
    assert not out.exists()
    for text in (captured.out, captured.err, caplog.text):
        for needle in key_fragments(key):
            assert needle not in text


@pytest.mark.parametrize("form", KEY_CONTENT_FORMS)
def test_load_private_key_refuses_key_content_without_echo(form):
    key = Ed25519PrivateKey.generate()
    value = _key_setting(key, form)
    with pytest.raises(SigningError) as e:
        load_private_key(value)
    message = str(e.value)
    assert "looks like key content, not a file path" in message
    for needle in key_fragments(key):
        assert needle not in message


def test_signing_key_help_says_path(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "Path to the lab's Ed25519 private key file (PEM)" in out


@pytest.mark.parametrize("extra", [{"lab_name": "Some Other Lab"}, {"note": "checked by hand"}])
def test_unsigned_member_in_signature_is_invalid(tmp_path, extra):
    # Nothing in the signature object is covered by the signature, so a
    # reader must not see unsigned text next to a verified result.
    key = Ed25519PrivateKey.generate()
    doc = json.loads(_signed_file(tmp_path, key).read_text(encoding="utf-8"))
    doc["signature"].update(extra)
    with pytest.raises(VerificationError) as e:
        verify_signature(doc, _trusted(tmp_path, ("Test Lab", key)))
    assert e.value.reason == "invalid signature"
    assert "unexpected members" in str(e.value)


@pytest.mark.parametrize("member", ["algorithm", "key_fingerprint", "value"])
def test_signature_missing_a_member_fails(tmp_path, member):
    key = Ed25519PrivateKey.generate()
    doc = json.loads(_signed_file(tmp_path, key).read_text(encoding="utf-8"))
    del doc["signature"][member]
    with pytest.raises(VerificationError):
        verify_signature(doc, _trusted(tmp_path, ("Test Lab", key)))


def test_unsigned_warning_repeated_after_report_written(tmp_path, monkeypatch):
    # After a long run the first warning has scrolled away, and a signature
    # can't be added to the file later.
    import io
    import sys

    _stub_run(monkeypatch)
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(sys, "stderr", stream)
    out = tmp_path / "out"
    cli.main(["--provider", "aws", "--output-dir", str(out), "--json-only"])
    lines = stream.getvalue().splitlines()
    written = lines.index(f"JSON report written to: {out / 'assessment_results.json'}")
    assert lines[:written].count(UNSIGNED_WARNING) == 1
    assert lines[written + 1:].count(UNSIGNED_WARNING) == 1


def test_lone_surrogate_in_report_still_writes_a_signed_file(tmp_path):
    # Text with no UTF-8 form (here from a cloud API's answer) must not lose
    # the run at the very end: it is written, and signed, with "?" in its place.
    key = Ed25519PrivateKey.generate()
    report = _report()
    report.results[1].evidence = "Root keys exist \ud800"
    report.results[1].details = {"name\udc80": "value\udfff"}
    path = _signed_file(tmp_path, key, report)
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["results"][1]["evidence"] == "Root keys exist ?"
    assert doc["results"][1]["details"] == {"name?": "value?"}
    assert verify_signature(doc, _trusted(tmp_path, ("Test Lab", key))).lab_name == "Test Lab"
