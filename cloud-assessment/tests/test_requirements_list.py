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
    assert lst.sha256 == hashlib.sha256(DEFAULT_LIST_PATH.read_bytes()).hexdigest()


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
