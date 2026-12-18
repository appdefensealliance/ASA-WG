"""Tests for the packaged requirement list loader."""

import hashlib
import json

import pytest

from ada_cloud_audit.requirements_list import (
    DEFAULT_LIST_PATH,
    ListError,
    load_requirement_list,
)


def _write(tmp_path, doc):
    p = tmp_path / "list.json"
    p.write_text(json.dumps(doc))
    return p


def test_loads_packaged_list():
    lst = load_requirement_list()
    assert lst.schema_version == 1
    assert lst.profile_version == "2.1.1"
    assert len(lst.for_provider("aws")) == 50


def test_sha256_matches_file_bytes():
    lst = load_requirement_list()
    raw = DEFAULT_LIST_PATH.read_bytes()
    assert b"\r" not in raw  # the packaged list is LF (see .gitattributes)
    assert lst.sha256 == hashlib.sha256(raw).hexdigest()


def test_for_provider_id_order():
    ids = [r.id for r in load_requirement_list().for_provider("gcp")]
    keys = [tuple(int(x) for x in i.split(".")) for i in ids]
    assert keys == sorted(keys)


def test_display_name():
    lst = load_requirement_list()
    assert lst.display_name("gcp") == "Google"
    assert lst.display_name("aws") == "AWS"


def test_missing_file_raises(tmp_path):
    p = tmp_path / "nope.json"
    with pytest.raises(ListError, match="nope.json"):
        load_requirement_list(p)


def test_malformed_json_raises(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not json")
    with pytest.raises(ListError):
        load_requirement_list(p)


def test_unsupported_schema_raises(tmp_path):
    p = _write(tmp_path, {"schema_version": 99})
    with pytest.raises(ListError, match="99"):
        load_requirement_list(p)


def _req(rid="1.2.1", **over):
    r = {
        "id": rid, "provider": "aws", "section_id": "1.2",
        "title": "T", "status": "active", "retired_reason": None,
    }
    r.update(over)
    return r


def _doc(requirements):
    return {
        "schema_version": 1,
        "profile_version": "2.1.1",
        "providers": {"aws": {"display_name": "AWS"}},
        "sections": {"1.2": "S"},
        "requirements": requirements,
    }


def test_valid_minimal_document_loads(tmp_path):
    lst = load_requirement_list(_write(tmp_path, _doc([_req(), _req("1.2.2", status="retired")])))
    assert [r.id for r in lst.for_provider("aws")] == ["1.2.1", "1.2.2"]


def test_unknown_status_raises(tmp_path):
    p = _write(tmp_path, _doc([_req(status="Retired")]))
    with pytest.raises(ListError, match="status"):
        load_requirement_list(p)


def test_duplicate_provider_and_id_raises(tmp_path):
    p = _write(tmp_path, _doc([_req(), _req()]))
    with pytest.raises(ListError, match="1.2.1"):
        load_requirement_list(p)


def test_same_id_under_different_providers_is_fine(tmp_path):
    p = _write(tmp_path, _doc([_req(), _req(provider="gcp")]))
    assert len(load_requirement_list(p).requirements) == 2


def test_missing_required_key_raises(tmp_path):
    bad = _req()
    del bad["title"]
    with pytest.raises(ListError, match="title"):
        load_requirement_list(_write(tmp_path, _doc([bad])))


def test_non_object_document_raises(tmp_path):
    p = tmp_path / "list.json"
    p.write_text("[1, 2]")
    with pytest.raises(ListError, match="object"):
        load_requirement_list(p)


def test_directory_path_raises(tmp_path):
    with pytest.raises(ListError):
        load_requirement_list(tmp_path)


def test_sha256_ignores_line_endings(tmp_path):
    raw = DEFAULT_LIST_PATH.read_bytes()
    crlf = tmp_path / "crlf.json"
    crlf.write_bytes(raw.replace(b"\n", b"\r\n"))
    lone_cr = tmp_path / "cr.json"
    lone_cr.write_bytes(raw.replace(b"\n", b"\r"))
    expected = load_requirement_list().sha256
    assert load_requirement_list(crlf).sha256 == expected
    assert load_requirement_list(lone_cr).sha256 == expected
