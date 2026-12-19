"""``ada-cloud-audit keygen``: a lab's Ed25519 signing key pair."""

import base64
import json
import os
import re
import stat

import pytest

from ada_cloud_audit import cli
from ada_cloud_audit.evidence.signing import (
    fingerprint,
    load_private_key,
    load_trusted_keys,
    verify_signature,
)
from ada_cloud_audit.models import AssessmentReport, Provider


def _keygen(capsys, *args):
    cli.main(["keygen", *args])
    return capsys.readouterr().out


def test_keygen_writes_pair_and_prints_paths(tmp_path, capsys):
    out_dir = tmp_path / "keys" / "new"
    out = _keygen(capsys, "--out-dir", str(out_dir))
    key_path, pub_path = out_dir / "lab.key", out_dir / "lab.pub"
    assert str(key_path) in out and str(pub_path) in out

    key = load_private_key(key_path)
    pub_text = pub_path.read_text()
    assert pub_text.endswith("\n") and pub_text.count("\n") == 1
    raw = base64.b64decode(pub_text.strip(), validate=True)
    assert len(raw) == 32
    assert f"Public key fingerprint: {fingerprint(raw)}" in out
    assert key.public_key().public_bytes_raw() == raw
    assert "PRIVATE KEY" not in out


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes only")
def test_keygen_mode_0600(tmp_path, capsys):
    _keygen(capsys, "--out-dir", str(tmp_path))
    assert stat.S_IMODE((tmp_path / "lab.key").stat().st_mode) == 0o600


@pytest.mark.parametrize("existing", ["lab.key", "lab.pub"])
def test_keygen_refuses_overwrite(tmp_path, capsys, existing):
    (tmp_path / existing).write_text("keep me\n")
    with pytest.raises(SystemExit) as e:
        cli.main(["keygen", "--out-dir", str(tmp_path)])
    assert e.value.code == 2
    captured = capsys.readouterr()
    assert "ERROR:" in captured.err and str(tmp_path / existing) in captured.err
    assert (tmp_path / existing).read_text() == "keep me\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == [existing]


def test_keygen_fingerprint_matches_signature(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ADA_EVIDENCE_SIGNING_KEY", raising=False)
    keys = tmp_path / "keys"
    out = _keygen(capsys, "--out-dir", str(keys), "--name", "acme")
    printed = re.search(r"^Public key fingerprint: (sha256:[0-9a-f]{64})$", out, re.MULTILINE).group(1)

    monkeypatch.setattr(
        cli, "run_assessment",
        lambda args, plan: AssessmentReport(provider=Provider.AWS, lab_name="Acme Lab"),
    )
    results = tmp_path / "out"
    cli.main(["--provider", "aws", "--output-dir", str(results), "--json-only",
              "--signing-key", str(keys / "acme.key")])
    doc = json.loads((results / "assessment_results.json").read_text(encoding="utf-8"))
    assert doc["signature"]["key_fingerprint"] == printed

    trusted_path = tmp_path / "trusted_keys.json"
    trusted_path.write_text(json.dumps({"keys": [
        {"lab_name": "Acme Lab", "public_key": (keys / "acme.pub").read_text()},
    ]}))
    trusted = load_trusted_keys(trusted_path)
    assert verify_signature(doc, trusted).fingerprint == printed


def test_keygen_reads_sys_argv(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["ada-cloud-audit", "keygen", "--out-dir", str(tmp_path)])
    cli.main()
    assert (tmp_path / "lab.key").exists() and (tmp_path / "lab.pub").exists()
