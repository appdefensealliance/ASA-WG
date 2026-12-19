"""Roll-up of verified runs and the scope manifest."""

import csv
import json
from pathlib import Path

import pytest

from ada_cloud_audit import __version__, cli
from ada_cloud_audit.evidence import rollup as rollup_mod
from ada_cloud_audit.evidence.rollup import (
    RollupError,
    build_rollup,
    check_manifest,
    rollup_csv_rows,
)
from ada_cloud_audit.evidence.verify import FileOutcome
from ada_cloud_audit.requirements_list import load_requirement_list
from tests.test_verify import KEY, _trusted, _write

REQ_LIST = load_requirement_list()
AWS = REQ_LIST.for_provider("aws")
AWS_ACTIVE = [r.id for r in AWS if r.status == "active"]
AWS_RETIRED = [r.id for r in AWS if r.status == "retired"]
GCP_ACTIVE = [r.id for r in REQ_LIST.for_provider("gcp") if r.status == "active"]


def _doc(provider="aws", scope="111", finished="2026-12-01T10:00:00+00:00", lab="Lab A",
         verdicts=None, manual=(), drop_scope=False, drop_finished=False, tool_version=None):
    verdicts = verdicts or {}
    results = []
    for r in REQ_LIST.for_provider(provider):
        if r.status == "retired":
            results.append({"spec_id": r.id, "status": "retired", "verdict": None})
        elif r.id in manual:
            results.append({"spec_id": r.id, "status": "manual", "verdict": None})
        else:
            results.append({"spec_id": r.id, "status": "automated",
                            "verdict": verdicts.get(r.id, "P")})
    metadata = {"provider_key": provider, "lab_name": lab, "list_sha256": REQ_LIST.sha256,
                "scope": {"scope_id": scope}, "finished_at": finished}
    if drop_scope:
        del metadata["scope"]
    if drop_finished:
        del metadata["finished_at"]
    if tool_version is not None:
        metadata["tool_version"] = tool_version
    return {"format_version": 2, "metadata": metadata, "results": results}


def _outcome(name="a.json", doc=None, lab="Lab A", key_fingerprint="sha256:aa", **kwargs):
    return FileOutcome(Path(name), True, None, doc or _doc(**kwargs), lab, key_fingerprint)


def _by_id(rollup):
    return {(r["provider"], r["id"]): r for r in rollup["requirements"]}


def test_rollup_two_accounts_matrix_and_overall():
    f, inc, man, ok = AWS_ACTIVE[:4]
    a = _outcome("a.json", scope="A", verdicts={f: "F", inc: "INC"})
    b = _outcome("b.json", scope="B", verdicts={inc: "INC", ok: "NA"}, manual={man})
    rollup = build_rollup([a, b], REQ_LIST)
    reqs = _by_id(rollup)
    assert rollup["rollup_format_version"] == 1
    assert rollup["tool_version"] == __version__
    assert rollup["profile_version"] == REQ_LIST.profile_version
    assert rollup["list_sha256"] == REQ_LIST.sha256
    assert reqs[("aws", f)]["by_scope"] == {"A": "F", "B": "P"}
    assert reqs[("aws", f)]["overall"] == "fail"
    assert reqs[("aws", inc)]["by_scope"] == {"A": "INC", "B": "INC"}
    assert reqs[("aws", inc)]["overall"] == "incomplete"
    assert reqs[("aws", man)]["by_scope"] == {"A": "P", "B": "manual"}
    assert reqs[("aws", man)]["overall"] == "incomplete"
    assert reqs[("aws", ok)]["by_scope"] == {"A": "P", "B": "NA"}
    assert reqs[("aws", ok)]["overall"] == "no_failures_found"
    counts = {(c["provider"], c["scope_id"]): c for c in rollup["scope_counts"]}
    assert counts[("aws", "A")]["F"] == 1 and counts[("aws", "A")]["INC"] == 1
    assert counts[("aws", "B")]["manual"] == 1 and counts[("aws", "B")]["NA"] == 1
    assert counts[("aws", "B")]["retired"] == len(AWS_RETIRED)
    assert [r["file"] for r in rollup["runs"]] == ["a.json", "b.json"]
    assert rollup["runs"][0]["lab_name"] == "Lab A"


def test_rollup_requirements_only_for_providers_with_runs_in_list_order():
    rollup = build_rollup([_outcome(provider="gcp", scope="p"), _outcome(scope="A")], REQ_LIST)
    providers = [r["provider"] for r in rollup["requirements"]]
    assert set(providers) == {"aws", "gcp"}
    assert providers == sorted(providers, key=["aws", "azure", "gcp"].index)
    assert len(rollup["requirements"]) == len(AWS) + len(REQ_LIST.for_provider("gcp"))
    assert [r["id"] for r in rollup["requirements"] if r["provider"] == "aws"] == [r.id for r in AWS]


def test_rollup_retired_overall():
    rid = AWS_RETIRED[0]
    rollup = build_rollup([_outcome(scope="A")], REQ_LIST)
    entry = _by_id(rollup)[("aws", rid)]
    assert entry["overall"] == "retired"
    assert entry["by_scope"] == {"A": "retired"}


def test_rollup_superseded_latest_wins():
    old = _outcome("old.json", scope="A", finished="2026-12-01T10:00:00+00:00",
                   verdicts={AWS_ACTIVE[0]: "F"})
    new = _outcome("new.json", scope="A", finished="2026-12-02T10:00:00+00:00")
    rollup = build_rollup([new, old], REQ_LIST)
    assert [r["file"] for r in rollup["runs"]] == ["new.json"]
    assert [(e["file"], e["superseded_by"]) for e in rollup["superseded"]] == [
        ("old.json", "new.json")]
    assert _by_id(rollup)[("aws", AWS_ACTIVE[0])]["overall"] == "no_failures_found"
    assert len(rollup["scope_counts"]) == 1


def test_rollup_records_each_runs_tool_version_and_signing_key():
    # The top-level tool_version is the verifier's; each run says which
    # version produced it and which key signed it.
    old = _outcome("old.json", scope="A", finished="2026-12-01T10:00:00+00:00",
                   tool_version="0.1.0", key_fingerprint="sha256:11")
    new = _outcome("new.json", scope="A", finished="2026-12-02T10:00:00+00:00",
                   tool_version="0.2.0", key_fingerprint="sha256:22")
    bare = _outcome("bare.json", scope="B", key_fingerprint="sha256:33")
    rollup = build_rollup([old, new, bare], REQ_LIST)
    runs = {r["file"]: r for r in rollup["runs"]}
    assert (runs["new.json"]["tool_version"], runs["new.json"]["key_fingerprint"]) == (
        "0.2.0", "sha256:22")
    assert (runs["bare.json"]["tool_version"], runs["bare.json"]["key_fingerprint"]) == (
        None, "sha256:33")
    assert rollup["superseded"] == [{
        "file": "old.json", "superseded_by": "new.json",
        "tool_version": "0.1.0", "key_fingerprint": "sha256:11",
    }]


def test_rollup_superseded_compares_instants_not_strings():
    early = _outcome("early.json", scope="A", finished="2026-12-01T12:00:00+02:00")  # 10:00Z
    late = _outcome("late.json", scope="A", finished="2026-12-01T11:00:00+00:00")
    rollup = build_rollup([late, early], REQ_LIST)
    assert [r["file"] for r in rollup["runs"]] == ["late.json"]


def test_rollup_equal_finished_at_keeps_later_file_and_warns():
    a = _outcome("a.json", scope="A")
    b = _outcome("b.json", scope="A")
    rollup = build_rollup([a, b], REQ_LIST)
    assert [r["file"] for r in rollup["runs"]] == ["b.json"]
    assert [(e["file"], e["superseded_by"]) for e in rollup["superseded"]] == [
        ("a.json", "b.json")]
    assert any("a.json" in w and "b.json" in w for w in rollup["warnings"])


def test_rollup_lab_name_mismatch_warning():
    rollup = build_rollup([_outcome("a.json", lab="Lab A", doc=_doc(lab="Other Lab"))], REQ_LIST)
    assert rollup["runs"][0]["lab_name"] == "Lab A"
    assert any("a.json" in w and "Other Lab" in w and "Lab A" in w for w in rollup["warnings"])


def test_rollup_missing_lab_name_warning():
    rollup = build_rollup([_outcome("a.json", doc=_doc(lab=""))], REQ_LIST)
    assert "run has no lab_name; attributed to Lab A" in " ".join(rollup["warnings"])


def test_rollup_matching_lab_name_no_warning():
    assert build_rollup([_outcome()], REQ_LIST)["warnings"] == []


@pytest.mark.parametrize("kwargs", [{"drop_scope": True}, {"drop_finished": True}])
def test_rollup_run_without_scope_or_finished_at_is_an_error(kwargs):
    with pytest.raises(RollupError, match="a.json"):
        build_rollup([_outcome("a.json", **kwargs)], REQ_LIST)


def test_rollup_csv_header_and_rows():
    f = AWS_ACTIVE[0]
    rollup = build_rollup([
        _outcome("a.json", scope="A", verdicts={f: "F"}),
        _outcome("g.json", provider="gcp", scope="proj"),
        _outcome("b.json", scope="B"),
    ], REQ_LIST)
    rows = rollup_csv_rows(rollup)
    assert rows[0] == ["provider", "id", "title", "overall", "aws:A", "aws:B", "gcp:proj"]
    assert len(rows) == 1 + len(rollup["requirements"])
    assert rows[1][:2] == ["aws", AWS[0].id]
    row = next(r for r in rows if r[:2] == ["aws", f])
    assert row[3:] == ["fail", "F", "P", ""]
    grow = next(r for r in rows if r[0] == "gcp")
    assert grow[4:6] == ["", ""] and grow[6] == "P"


# --- manifest ---------------------------------------------------------------


def _manifest(tmp_path, text, encoding="utf-8"):
    path = tmp_path / "scope.csv"
    path.write_bytes(text.encode(encoding))
    return path


def _simple_rollup():
    return build_rollup([_outcome(scope="A"), _outcome("g.json", provider="gcp", scope="p")],
                        REQ_LIST)


def test_manifest_matching_passes(tmp_path):
    m = _manifest(tmp_path, "provider,scope_id,note\naws,A,x\ngcp,p,y\n")
    assert check_manifest(_simple_rollup(), m) == ([], [])


def test_manifest_missing_unit_fails(tmp_path):
    m = _manifest(tmp_path, "provider,scope_id\naws,A\ngcp,p\nazure,sub1\n")
    assert check_manifest(_simple_rollup(), m) == (["azure:sub1"], [])


def test_manifest_unexpected_run_warns(tmp_path):
    m = _manifest(tmp_path, "provider,scope_id\naws,A\n")
    assert check_manifest(_simple_rollup(), m) == ([], ["gcp:p"])


def test_manifest_bom_case_whitespace_and_duplicates(tmp_path):
    m = _manifest(tmp_path, "provider,scope_id\n AWS , A \naws,A\nGcp,p\n", encoding="utf-8-sig")
    assert check_manifest(_simple_rollup(), m) == ([], [])


def test_manifest_superseded_run_does_not_count_as_missing(tmp_path):
    m = _manifest(tmp_path, "provider,scope_id\naws,A\n")
    rollup = build_rollup([_outcome("a.json", scope="A")], REQ_LIST)
    assert check_manifest(rollup, m) == ([], [])


@pytest.mark.parametrize("text", ["provider,account\naws,A\n", "scope_id\nA\n", ""])
def test_manifest_missing_columns_errors(tmp_path, text):
    with pytest.raises(RollupError, match="provider.*scope_id"):
        check_manifest(_simple_rollup(), _manifest(tmp_path, text))


def test_manifest_unreadable_errors(tmp_path):
    with pytest.raises(RollupError):
        check_manifest(_simple_rollup(), tmp_path / "none.csv")


# --- CLI --------------------------------------------------------------------


def _cli(tmp_path, docs, *extra, keys=None):
    trusted = _trusted(tmp_path, ("Lab A", KEY))
    paths = [_write(tmp_path, d, name=f"run{i}.json") for i, d in enumerate(docs)]
    out = tmp_path / "out"
    argv = ["verify", *map(str, paths), "--trusted-keys", str(trusted),
            "--out-dir", str(out), *extra]
    return argv, out


def _run(argv):
    try:
        cli.main(argv)
    except SystemExit as exc:
        return exc.code
    return 0


def test_rollup_cli_writes_json_and_csv(tmp_path, capsys):
    argv, out = _cli(tmp_path, [_doc(scope="A"), _doc(scope="B")])
    assert _run(argv) == 0
    captured = capsys.readouterr()
    assert f"Roll-up written to: {out}" in captured.out.splitlines()
    data = json.loads((out / "rollup.json").read_text(encoding="utf-8"))
    assert data["rollup_format_version"] == 1
    with open(out / "rollup.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.reader(f))
    assert rows[0] == ["provider", "id", "title", "overall", "aws:A", "aws:B"]


def test_rollup_cli_runs_carry_tool_version_and_key_fingerprint(tmp_path):
    from ada_cloud_audit.evidence.signing import fingerprint
    from tests.test_verify import _public_raw

    argv, out = _cli(tmp_path, [_doc(scope="A", tool_version="0.1.9")])
    assert _run(argv) == 0
    run = json.loads((out / "rollup.json").read_text(encoding="utf-8"))["runs"][0]
    assert run["tool_version"] == "0.1.9"
    assert run["key_fingerprint"] == fingerprint(_public_raw(KEY))


def test_rollup_cli_default_out_dir(tmp_path, monkeypatch):
    argv, _ = _cli(tmp_path, [_doc()])
    argv = argv[:-2]
    monkeypatch.chdir(tmp_path)
    assert _run(argv) == 0
    assert (tmp_path / "verify-output" / "rollup.json").is_file()


def test_rollup_one_failing_file_writes_nothing(tmp_path, capsys):
    trusted = _trusted(tmp_path, ("Lab A", KEY))
    good = _write(tmp_path, _doc(scope="A"), name="good.json")
    bad = _write(tmp_path, _doc(scope="B"), name="bad.json", key=None)
    out = tmp_path / "out"
    code = _run(["verify", str(good), str(bad), "--trusted-keys", str(trusted),
                 "--out-dir", str(out)])
    assert code == 1
    assert not out.exists()


def test_rollup_cli_leftover_files_warned_not_deleted(tmp_path, capsys):
    trusted = _trusted(tmp_path, ("Lab A", KEY))
    bad = _write(tmp_path, _doc(), name="bad.json", key=None)
    out = tmp_path / "out"
    out.mkdir()
    (out / "rollup.json").write_text("old")
    code = _run(["verify", str(bad), "--trusted-keys", str(trusted), "--out-dir", str(out)])
    assert code == 1
    err = capsys.readouterr().err
    assert "WARNING:" in err and "rollup.json" in err and "not updated" in err
    assert (out / "rollup.json").read_text() == "old"


def test_rollup_cli_overwrites_earlier_files(tmp_path):
    argv, out = _cli(tmp_path, [_doc(scope="A")])
    out.mkdir()
    (out / "rollup.json").write_text("old")
    assert _run(argv) == 0
    assert json.loads((out / "rollup.json").read_text())["rollup_format_version"] == 1


def test_rollup_cli_missing_scope_stops_the_rollup(tmp_path, capsys):
    argv, out = _cli(tmp_path, [_doc(drop_scope=True)])
    assert _run(argv) == 1
    assert "ERROR:" in capsys.readouterr().err
    assert not out.exists()


def test_rollup_cli_warnings_go_to_stderr_and_file(tmp_path, capsys):
    argv, out = _cli(tmp_path, [_doc(lab="")])
    assert _run(argv) == 0
    err = capsys.readouterr().err
    assert "WARNING: " in err and "no lab_name" in err
    assert any("no lab_name" in w for w in json.loads((out / "rollup.json").read_text())["warnings"])


def test_manifest_cli_missing_unit_writes_no_rollup(tmp_path, capsys):
    m = _manifest(tmp_path, "provider,scope_id\naws,A\naws,B\n")
    argv, out = _cli(tmp_path, [_doc(scope="A")], "--scope", str(m))
    assert _run(argv) == 1
    assert "MISSING aws:B" in capsys.readouterr().out.splitlines()
    assert not out.exists()


def test_manifest_cli_matching_writes_rollup(tmp_path):
    m = _manifest(tmp_path, "\ufeffprovider,scope_id\nAWS,A\n", encoding="utf-8")
    argv, out = _cli(tmp_path, [_doc(scope="A")], "--scope", str(m))
    assert _run(argv) == 0
    assert (out / "rollup.json").is_file()


def test_manifest_cli_unexpected_run_is_a_warning(tmp_path, capsys):
    m = _manifest(tmp_path, "provider,scope_id\naws,A\n")
    argv, out = _cli(tmp_path, [_doc(scope="A"), _doc(scope="B")], "--scope", str(m))
    assert _run(argv) == 0
    assert "WARNING: " in capsys.readouterr().err
    warnings = json.loads((out / "rollup.json").read_text())["warnings"]
    assert any("aws:B" in w for w in warnings)


def test_manifest_cli_bad_columns_is_setup_error(tmp_path, capsys):
    m = _manifest(tmp_path, "a,b\n1,2\n")
    argv, out = _cli(tmp_path, [_doc()], "--scope", str(m))
    assert _run(argv) == 2
    assert capsys.readouterr().err.startswith("ERROR: ")
    assert not out.exists()


def _lock(monkeypatch, path):
    """Act as if another program (a spreadsheet, say) holds ``path`` open, as on Windows.

    The file can't be opened for writing, replaced or renamed.
    """
    import builtins
    import io
    import os

    real_open, real_replace = builtins.open, os.replace

    def locked_open(file, mode="r", *args, **kwargs):
        if isinstance(file, (str, os.PathLike)) and Path(file) == path and set(mode) & set("wax+"):
            raise PermissionError(13, "Permission denied", str(file))
        return real_open(file, mode, *args, **kwargs)

    def locked_replace(src, dst, *args, **kwargs):
        if path in (Path(src), Path(dst)):
            raise PermissionError(13, "Permission denied", str(src), None, str(dst))
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", locked_open)
    monkeypatch.setattr(io, "open", locked_open)
    monkeypatch.setattr(os, "replace", locked_replace)


def test_rollup_cli_out_dir_is_a_file_is_setup_error(tmp_path, capsys):
    argv, out = _cli(tmp_path, [_doc(scope="A")])
    out.write_text("not a directory")
    assert _run(argv) == 2
    err = capsys.readouterr().err
    assert "ERROR: could not write the roll-up: " in err
    assert "Traceback" not in err
    assert out.read_text() == "not a directory"


@pytest.mark.parametrize("locked", ["rollup.csv", "rollup.json"])
def test_rollup_cli_write_failure_leaves_existing_files_untouched(
    tmp_path, monkeypatch, capsys, locked
):
    argv, out = _cli(tmp_path, [_doc(scope="A")])
    out.mkdir()
    (out / "rollup.json").write_text("old json")
    (out / "rollup.csv").write_text("old csv")
    _lock(monkeypatch, out / locked)
    assert _run(argv) == 2
    err = capsys.readouterr().err
    assert f"ERROR: could not write the roll-up: {out / locked}: Permission denied" in err
    assert (
        f"WARNING: rollup.json and rollup.csv in {out} are left over from an earlier run "
        "and were not updated"
    ) in err
    assert (out / "rollup.json").read_text() == "old json"
    assert (out / "rollup.csv").read_text() == "old csv"
    assert sorted(p.name for p in out.iterdir()) == ["rollup.csv", "rollup.json"]


def test_write_rollup_leaves_no_temporary_files(tmp_path):
    out = tmp_path / "new" / "out"
    rollup_mod.write_rollup(_simple_rollup(), out)
    assert sorted(p.name for p in out.iterdir()) == ["rollup.csv", "rollup.json"]
    assert json.loads((out / "rollup.json").read_text(encoding="utf-8"))["rollup_format_version"] == 1
    with open(out / "rollup.csv", encoding="utf-8", newline="") as f:
        assert list(csv.reader(f)) == rollup_csv_rows(_simple_rollup())


def test_rollup_cli_directory_in_the_way_is_not_moved(tmp_path, capsys):
    argv, out = _cli(tmp_path, [_doc(scope="A")])
    (out / "rollup.json").mkdir(parents=True)
    (out / "rollup.json" / "keep.txt").write_text("x")
    assert _run(argv) == 2
    assert "ERROR: could not write the roll-up: " in capsys.readouterr().err
    assert (out / "rollup.json" / "keep.txt").read_text() == "x"
    assert sorted(p.name for p in out.iterdir()) == ["rollup.json"]
