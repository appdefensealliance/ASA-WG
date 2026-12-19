"""``ada-cloud-audit verify``: each results file is checked on its own."""

import base64
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ada_cloud_audit import cli
from ada_cloud_audit.evidence import verify
from ada_cloud_audit.evidence.signing import load_trusted_keys, sign_document
from ada_cloud_audit.models import AssessmentReport, Provider, RequirementResult, Verdict
from ada_cloud_audit.report.json_report import report_to_dict
from ada_cloud_audit.requirements_list import load_requirement_list

REQ_LIST = load_requirement_list()
KEY = Ed25519PrivateKey.generate()


def _public_raw(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _trusted(tmp_path, *entries):
    path = tmp_path / "trusted_keys.json"
    path.write_text(json.dumps({"keys": [
        {"lab_name": lab, "public_key": base64.b64encode(_public_raw(key)).decode()}
        for lab, key in entries
    ]}))
    return path


def _report(ids=None, lab="Lab A", list_sha=None):
    ids = ids if ids is not None else [r.id for r in REQ_LIST.for_provider("aws")]
    return AssessmentReport(
        provider=Provider.AWS,
        provider_key="aws",
        lab_name=lab,
        list_sha256=list_sha or REQ_LIST.sha256,
        scope={"scope_id": "111122223333"},
        started_at="2026-12-01T09:00:00Z",
        finished_at="2026-12-01T10:00:00Z",
        results=[
            RequirementResult(
                spec_id=i, title="t", platform="AWS", section_id="s", section_name="s",
                domain="d", verdict=Verdict.PASS, evidence="ok",
            )
            for i in ids
        ],
    )


def _doc(**kwargs):
    import copy
    return copy.deepcopy(json.loads(json.dumps(report_to_dict(_report(**kwargs)))))


def _write(tmp_path, doc, name="run.json", key=KEY):
    if key is not None:
        doc = sign_document(doc, key)
    path = tmp_path / name
    path.write_text(json.dumps(doc, indent=2))
    return path


def _check(tmp_path, path, key=KEY):
    trusted = load_trusted_keys(_trusted(tmp_path, ("Lab A", key)))
    return verify.verify_file(path, trusted, REQ_LIST)


def test_verify_valid_file(tmp_path):
    from ada_cloud_audit.evidence.signing import fingerprint

    out = _check(tmp_path, _write(tmp_path, _doc()))
    assert out.ok and out.reason is None
    assert out.lab_name == "Lab A"
    assert out.key_fingerprint == fingerprint(_public_raw(KEY))
    assert out.doc["metadata"]["lab_name"] == "Lab A"


def test_verify_unreadable_missing(tmp_path):
    out = _check(tmp_path, tmp_path / "nope.json")
    assert (out.ok, out.reason, out.doc, out.lab_name) == (False, "unreadable", None, None)


@pytest.mark.parametrize("content", [b"{not json", b"\xff\xfe\x00", b"[1, 2]", b'"x"'])
def test_verify_unreadable_content(tmp_path, content):
    path = tmp_path / "run.json"
    path.write_bytes(content)
    assert _check(tmp_path, path).reason == "unreadable"


def test_verify_unreadable_duplicate_key(tmp_path):
    good = _write(tmp_path, _doc()).read_text()
    # An earlier duplicate of a signed key: json.loads would keep the last value.
    dup = good.replace('"format_version": 2,', '"format_version": 2, "lab_name": "x", "lab_name": "y",', 1)
    assert dup != good
    path = tmp_path / "dup.json"
    path.write_text(dup)
    assert _check(tmp_path, path).reason == "unreadable"


def test_verify_unreadable_nested_duplicate_key(tmp_path):
    good = _write(tmp_path, _doc()).read_text()
    dup = good.replace('"metadata": {', '"metadata": {"lab_name": "x",', 1)
    path = tmp_path / "dup.json"
    path.write_text(dup)
    assert _check(tmp_path, path).reason == "unreadable"


@pytest.mark.parametrize("version", ["missing", 1, 3, 2.0, True, "2"])
def test_verify_unsupported_format_version(tmp_path, version):
    doc = _doc()
    if version == "missing":
        del doc["format_version"]
    else:
        doc["format_version"] = version
    assert _check(tmp_path, _write(tmp_path, doc)).reason == "unsupported format_version"


def test_verify_unsigned(tmp_path):
    out = _check(tmp_path, _write(tmp_path, _doc(), key=None))
    assert out.reason == "unsigned"


def test_verify_untrusted_key(tmp_path):
    path = _write(tmp_path, _doc(), key=Ed25519PrivateKey.generate())
    assert _check(tmp_path, path).reason == "untrusted key"


def test_verify_invalid_signature(tmp_path):
    doc = sign_document(_doc(), KEY)
    doc["metadata"]["lab_name"] = "Other"
    path = tmp_path / "run.json"
    path.write_text(json.dumps(doc))
    assert _check(tmp_path, path).reason == "invalid signature"


def test_verify_list_mismatch(tmp_path):
    out = _check(tmp_path, _write(tmp_path, _doc(list_sha="0" * 64)))
    assert out.reason == "list mismatch"


def test_verify_list_sha_missing_is_mismatch(tmp_path):
    doc = _doc()
    del doc["metadata"]["list_sha256"]
    assert _check(tmp_path, _write(tmp_path, doc)).reason == "list mismatch"


def _ids():
    return [r.id for r in REQ_LIST.for_provider("aws")]


def test_verify_missing_id(tmp_path):
    ids = _ids()
    out = _check(tmp_path, _write(tmp_path, _doc(ids=ids[1:])))
    assert out.reason == f"requirement IDs differ: missing [{ids[0]}], extra [], duplicate []"


def test_verify_extra_id(tmp_path):
    out = _check(tmp_path, _write(tmp_path, _doc(ids=_ids() + ["99.9.9"])))
    assert out.reason == "requirement IDs differ: missing [], extra [99.9.9], duplicate []"


def test_verify_duplicate_id(tmp_path):
    ids = _ids()
    out = _check(tmp_path, _write(tmp_path, _doc(ids=ids + [ids[0]])))
    assert out.reason == f"requirement IDs differ: missing [], extra [], duplicate [{ids[0]}]"


def test_verify_odd_structure_does_not_crash(tmp_path):
    doc = _doc()
    doc["results"] = "nope"
    out = _check(tmp_path, _write(tmp_path, doc))
    assert out.ok is False and out.reason.startswith("requirement IDs differ")

    doc = _doc()
    doc["metadata"]["provider_key"] = "oracle"
    out = _check(tmp_path, _write(tmp_path, doc))
    assert out.reason.startswith("requirement IDs differ")

    doc = _doc()
    doc["results"].append({"status": "automated"})
    out = _check(tmp_path, _write(tmp_path, doc))
    assert out.reason.startswith("requirement IDs differ") and "no spec_id" in out.reason

    doc = _doc()
    doc["metadata"] = []
    assert _check(tmp_path, _write(tmp_path, doc)).reason == "list mismatch"


def test_collect_run_files(tmp_path):
    d = tmp_path / "runs"
    d.mkdir()
    (d / "b.json").write_text("{}")
    (d / "a.json").write_text("{}")
    (d / "rollup.json").write_text("{}")
    (d / "notes.txt").write_text("x")
    missing = tmp_path / "missing.json"
    got = verify.collect_run_files([d, d / "b.json", missing])
    assert got == [d / "a.json", d / "b.json", missing]


@pytest.fixture(autouse=True)
def _run_in_tmp(tmp_path, monkeypatch):
    # A passing verify writes ./verify-output; keep it out of the checkout.
    monkeypatch.chdir(tmp_path)


def _cli_setup(tmp_path, *docs_keys):
    trusted = _trusted(tmp_path, ("Lab A", KEY))
    paths = [_write(tmp_path, d, name=f"run{i}.json", key=k) for i, (d, k) in enumerate(docs_keys)]
    return trusted, paths


def test_verify_valid_set_exits_zero(tmp_path, capsys):
    other = _doc()
    other["metadata"]["scope"] = {"scope_id": "444455556666"}
    trusted, paths = _cli_setup(tmp_path, (_doc(), KEY), (other, KEY))
    cli.main(["verify", *map(str, paths), "--trusted-keys", str(trusted)])
    out = capsys.readouterr().out.splitlines()
    assert out == [f"VERIFIED {p} (Lab A)" for p in paths] + ["Roll-up written to: verify-output"]


def test_verify_failure_exits_one(tmp_path, capsys):
    trusted, paths = _cli_setup(tmp_path, (_doc(), KEY), (_doc(), None))
    with pytest.raises(SystemExit) as exc:
        cli.main(["verify", *map(str, paths), "--trusted-keys", str(trusted)])
    assert exc.value.code == 1
    out = capsys.readouterr().out.splitlines()
    assert out == [f"VERIFIED {paths[0]} (Lab A)", f"FAILED {paths[1]}: unsigned"]


def test_verify_no_files_is_setup_error(tmp_path, capsys):
    trusted = _trusted(tmp_path, ("Lab A", KEY))
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(SystemExit) as exc:
        cli.main(["verify", str(empty), "--trusted-keys", str(trusted)])
    assert exc.value.code == 2
    assert "ERROR: no run files found" in capsys.readouterr().err


def test_verify_bad_trusted_keys_is_setup_error(tmp_path, capsys):
    run = _write(tmp_path, _doc())
    with pytest.raises(SystemExit) as exc:
        cli.main(["verify", str(run), "--trusted-keys", str(tmp_path / "none.json")])
    assert exc.value.code == 2
    assert capsys.readouterr().err.startswith("ERROR: ")


def test_verify_needs_no_credentials(tmp_path, monkeypatch, capsys):
    import boto3

    def boom(*a, **k):
        raise AssertionError("a cloud session was created")

    monkeypatch.setattr(boto3, "Session", boom)
    for mod, attr in (("azure.identity", "DefaultAzureCredential"), ("google.auth", "default")):
        try:
            module = __import__(mod, fromlist=[attr])
        except ImportError:
            continue
        monkeypatch.setattr(module, attr, boom)
    trusted, paths = _cli_setup(tmp_path, (_doc(), KEY))
    cli.main(["verify", str(paths[0]), "--trusted-keys", str(trusted)])
    assert capsys.readouterr().out.startswith("VERIFIED ")


@pytest.mark.parametrize("spec_id", ["1.²", "9" * 5000])
def test_verify_unusual_extra_id_does_not_crash(tmp_path, spec_id):
    out = _check(tmp_path, _write(tmp_path, _doc(ids=_ids() + [spec_id])))
    assert out.ok is False and out.reason.startswith("requirement IDs differ")


def _symlink(link, target):
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported")


def test_verify_symlink_loop_is_unreadable(tmp_path, capsys):
    trusted = _trusted(tmp_path, ("Lab A", KEY))
    loop = tmp_path / "loop.json"
    _symlink(loop, loop)
    good = _write(tmp_path, _doc())
    with pytest.raises(SystemExit) as exc:
        cli.main(["verify", str(loop), str(good), "--trusted-keys", str(trusted)])
    assert exc.value.code == 1
    assert capsys.readouterr().out.splitlines() == [
        f"FAILED {loop}: unreadable",
        f"VERIFIED {good} (Lab A)",
    ]


def test_verify_dangling_symlink_in_directory_is_unreadable(tmp_path):
    d = tmp_path / "runs"
    d.mkdir()
    _symlink(d / "x.json", tmp_path / "nowhere.json")
    files = verify.collect_run_files([d])
    assert files == [d / "x.json"]
    assert _check(tmp_path, files[0]).reason == "unreadable"


def test_verify_signature_with_unsigned_members_fails(tmp_path):
    doc = sign_document(_doc(), KEY)
    doc["signature"]["lab_name"] = "Some Other Lab"
    doc["signature"]["note"] = "reviewed"
    path = tmp_path / "run.json"
    path.write_text(json.dumps(doc))
    out = _check(tmp_path, path)
    assert (out.ok, out.reason) == (False, "invalid signature")


def _runs_dir_with_subdirectories(tmp_path):
    d = tmp_path / "runs"
    (d / "acct2").mkdir(parents=True)
    (d / "notes").mkdir()
    (d / "old-verify").mkdir()
    (d / "a.json").write_text("{}")
    (d / "rollup.json").write_text("{}")
    (d / "acct2" / "assessment_results.json").write_text("{}")
    (d / "notes" / "readme.txt").write_text("x")
    (d / "old-verify" / "rollup.json").write_text("{}")
    return d


def test_collect_run_files_notes_skipped_rollup_and_unchecked_subdirectory(tmp_path):
    d = _runs_dir_with_subdirectories(tmp_path)
    skipped, warnings = [], []
    got = verify.collect_run_files([d], skipped, warnings)
    assert got == [d / "a.json"]
    assert skipped == [d / "rollup.json"]
    assert warnings == [
        f"{d / 'acct2'} contains .json files that were not checked; pass it as its own argument"
    ]


def test_collect_run_files_no_warning_for_subdirectory_also_given(tmp_path):
    d = _runs_dir_with_subdirectories(tmp_path)
    for extra in (d / "acct2", d / "acct2" / "assessment_results.json"):
        warnings = []
        verify.collect_run_files([d, extra], [], warnings)
        assert warnings == []


def test_verify_cli_warns_about_unchecked_subdirectory(tmp_path, capsys):
    trusted = _trusted(tmp_path, ("Lab A", KEY))
    d = tmp_path / "runs"
    d.mkdir()
    _write(d, _doc(), name="run.json")
    (d / "rollup.json").write_text("{}")
    other = _doc()
    other["metadata"]["scope"] = {"scope_id": "444455556666"}
    (d / "acct2").mkdir()
    _write(d / "acct2", other, name="run.json")
    cli.main(["verify", str(d), "--trusted-keys", str(trusted), "--out-dir", str(tmp_path / "o")])
    captured = capsys.readouterr()
    warning = (
        f"WARNING: {d / 'acct2'} contains .json files that were not checked; "
        "pass it as its own argument"
    )
    assert captured.err.splitlines().count(warning) == 1
    assert captured.out.splitlines()[:2] == [
        f"SKIPPED {d / 'rollup.json'}: roll-up file",
        f"VERIFIED {d / 'run.json'} (Lab A)",
    ]
    written = json.loads((tmp_path / "o" / "rollup.json").read_text(encoding="utf-8"))
    assert warning.removeprefix("WARNING: ") in written["warnings"]
    assert [r["scope_id"] for r in written["runs"]] == ["111122223333"]


def test_verify_cli_only_subdirectories_warns_then_errors(tmp_path, capsys):
    trusted = _trusted(tmp_path, ("Lab A", KEY))
    d = tmp_path / "runs"
    (d / "acct1").mkdir(parents=True)
    _write(d / "acct1", _doc(), name="run.json")
    with pytest.raises(SystemExit) as exc:
        cli.main(["verify", str(d), "--trusted-keys", str(trusted)])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert f"WARNING: {d / 'acct1'} contains .json files that were not checked" in err
    assert "ERROR: no run files found" in err
