"""Tests for the Cloud requirement list generator."""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import cloud_requirements as cr

SPEC = """# Cloud
## Specification
Version 2.1.1 - 2026-06-03

## 1.1 Section Title
| ID | Platform | Description |
| --- | --- | --- |
| 1.1.1 | Azure | REMOVED — Not in CIS X |
| 1.1.2 | AWS | Ensure A |
| 1.1.10 | Google | Ensure C |

## 1.2 Other Section
"""

GUIDE = """# Guide
[1.1.2 Ensure A](#112)

### 1.1.1 REMOVED — Not in CIS X

**Status:** Removed

---

### 1.1.2 Ensure A
**Platform:** AWS

Body A.

### 1.1.10 Ensure C
**Platform:** Google

Body C.

## 1.2 Other Section

Trailing text.
"""

AWS_GUIDE = "### 1.1.2 Ensure A\nBody A.\n"
GCP_GUIDE = "### 1.1.10 Ensure C\nBody C.\n"
AZ_GUIDE = "### 1.1.1 REMOVED — Not in CIS X\n"


def make_root(spec=SPEC, guide=GUIDE, extra=None, newline="\n"):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    files = {cr.SPEC_PATH: spec}
    if guide is not None:
        files[cr.COMBINED_GUIDE_PATH] = guide
    files.update(extra or {})
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.replace("\n", newline).encode("utf-8"))
    return tmp, root


class Base(unittest.TestCase):
    def root(self, **kw):
        tmp, root = make_root(**kw)
        self.addCleanup(tmp.cleanup)
        return root

    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cr.main(list(argv))
        return code, out.getvalue()


class BuildTests(Base):
    def test_profile_version_parsed(self):
        self.assertEqual(cr.build_list(self.root())["profile_version"], "2.1.1")

    def test_missing_version_fails(self):
        with self.assertRaises(cr.GeneratorError):
            cr.build_list(self.root(spec=SPEC.replace("Version 2.1.1", "Ver")))

    def test_active_and_retired(self):
        reqs = {r["id"]: r for r in cr.build_list(self.root())["requirements"]}
        self.assertEqual(reqs["1.1.1"]["status"], "retired")
        self.assertEqual(reqs["1.1.1"]["retired_reason"], "Not in CIS X")
        self.assertEqual(reqs["1.1.1"]["provider"], "azure")
        self.assertEqual(reqs["1.1.1"]["section_id"], "1.1")
        self.assertEqual(reqs["1.1.2"]["status"], "active")
        self.assertIsNone(reqs["1.1.2"]["retired_reason"])
        self.assertEqual(reqs["1.1.2"]["title"], "Ensure A")

    def test_sorted_numerically(self):
        ids = [r["id"] for r in cr.build_list(self.root())["requirements"]]
        self.assertEqual(ids, ["1.1.1", "1.1.2", "1.1.10"])

    def test_sections_from_spec(self):
        self.assertEqual(cr.build_list(self.root())["sections"]["1.1"], "Section Title")

    def test_providers_only_those_with_requirements(self):
        data = cr.build_list(self.root())
        self.assertEqual(list(data["providers"]), ["aws", "azure", "gcp"])
        self.assertEqual(data["providers"]["gcp"]["display_name"], "Google")

    def test_crlf_documents_render_identically(self):
        lf = self.root()
        crlf = self.root(newline="\r\n")
        self.assertEqual(cr.render(cr.build_list(lf)), cr.render(cr.build_list(crlf)))

    def test_hash_stops_at_any_heading(self):
        def h(guide):
            data = cr.build_list(self.root(guide=guide))
            return {r["id"]: r["guide_sha256"] for r in data["requirements"]}
        base = h(GUIDE)
        after = h(GUIDE.replace("Trailing text.", "Changed trailing."))
        self.assertEqual(base["1.1.10"], after["1.1.10"])
        inside = h(GUIDE.replace("Body A.", "Body A changed."))
        self.assertNotEqual(base["1.1.2"], inside["1.1.2"])
        self.assertEqual(base["1.1.10"], inside["1.1.10"])

    def test_per_provider_guides(self):
        spec = SPEC.replace("| 1.1.1 | Azure | REMOVED — Not in CIS X |\n", "")
        extra = {"g/aws.md": AWS_GUIDE, "g/gcp.md": GCP_GUIDE}
        root = self.root(spec=spec, guide=None, extra=extra)
        data = cr.build_list(root, guides={"AWS": "g/aws.md", "Google": "g/gcp.md"})
        self.assertEqual(set(data["providers"]), {"aws", "gcp"})
        self.assertEqual(data["providers"]["aws"]["guide_path"], "g/aws.md")
        self.assertEqual(data["providers"]["gcp"]["guide_path"], "g/gcp.md")

    def test_combined_guide_paths(self):
        data = cr.build_list(self.root())
        for p in data["providers"].values():
            self.assertEqual(p["guide_path"], cr.COMBINED_GUIDE_PATH)

    def test_guide_sources_falls_back_to_combined(self):
        root = self.root(extra={"scripts/spec_guide_lint.py": "PAIRS = {}\n"})
        self.assertEqual(cr.guide_sources(root), {None: cr.COMBINED_GUIDE_PATH})

    def test_guide_sources_reads_cloud_guides(self):
        lint = 'PAIRS = {"Cloud": {"guides": {"AWS": "a.md"}}}\n'
        root = self.root(extra={"scripts/spec_guide_lint.py": lint})
        self.assertEqual(cr.guide_sources(root), {"AWS": "a.md"})

    def test_guide_sources_survives_dataclass_in_lint_script(self):
        lint = (
            "from __future__ import annotations\n"
            "from dataclasses import dataclass\n"
            "from typing import ClassVar\n"
            "@dataclass\n"
            "class Pair:\n"
            "    name: str = 'x'\n"
            "    kind: ClassVar[str] = 'y'\n"
            'PAIRS = {"Cloud": {"guides": {"AWS": "a.md"}}}\n'
        )
        root = self.root(extra={"scripts/spec_guide_lint.py": lint})
        self.assertEqual(cr.guide_sources(root), {"AWS": "a.md"})
        self.assertNotIn("_spec_guide_lint_for_cloud", sys.modules)

    def test_guide_sources_failed_import_leaves_no_module(self):
        root = self.root(extra={"scripts/spec_guide_lint.py": "raise RuntimeError('x')\n"})
        with self.assertRaises(RuntimeError):
            cr.guide_sources(root)
        self.assertNotIn("_spec_guide_lint_for_cloud", sys.modules)

    def test_duplicate_id_fails(self):
        spec = SPEC.replace("| 1.1.10 | Google | Ensure C |", "| 1.1.2 | AWS | Ensure A |")
        with self.assertRaises(cr.GeneratorError) as ctx:
            cr.build_list(self.root(spec=spec))
        self.assertIn("1.1.2", str(ctx.exception))

    def test_empty_spec_fails(self):
        with self.assertRaises(cr.GeneratorError):
            cr.build_list(self.root(spec="Version 2.1.1 - x\n"))

    def test_unknown_platform_fails(self):
        spec = SPEC.replace("| 1.1.2 | AWS |", "| 1.1.2 | Mars |")
        with self.assertRaises(cr.GeneratorError) as ctx:
            cr.build_list(self.root(spec=spec))
        self.assertIn("Mars", str(ctx.exception))

    def test_output_is_deterministic(self):
        root = self.root()
        self.assertEqual(cr.render(cr.build_list(root)), cr.render(cr.build_list(root)))


class DisagreementTests(Base):
    def fails(self, **kw):
        with self.assertRaises(cr.GeneratorError) as ctx:
            cr.build_list(self.root(**kw))
        return str(ctx.exception)

    def test_disagreement_missing_from_guide(self):
        guide = GUIDE.replace("### 1.1.2 Ensure A\n**Platform:** AWS", "### 1.1.2x Ensure A\n**Platform:** AWS")
        self.assertIn("1.1.2", self.fails(guide=guide))

    def test_disagreement_missing_from_spec(self):
        spec = SPEC.replace("| 1.1.2 | AWS | Ensure A |\n", "")
        self.assertIn("1.1.2", self.fails(spec=spec))

    def test_disagreement_lists_all(self):
        spec = SPEC.replace("| 1.1.2 | AWS | Ensure A |\n", "").replace("| 1.1.10 | Google | Ensure C |\n", "")
        msg = self.fails(spec=spec)
        self.assertIn("1.1.2", msg)
        self.assertIn("1.1.10", msg)

    def test_disagreement_platform_combined(self):
        msg = self.fails(guide=GUIDE.replace("**Platform:** AWS", "**Platform:** Azure"))
        self.assertIn("1.1.2", msg)

    def test_disagreement_platform_per_provider(self):
        spec = SPEC.replace("| 1.1.1 | Azure | REMOVED — Not in CIS X |\n", "").replace(
            "| 1.1.2 | AWS |", "| 1.1.2 | Azure |")
        extra = {"g/aws.md": AWS_GUIDE, "g/gcp.md": GCP_GUIDE}
        root = self.root(spec=spec, guide=None, extra=extra)
        with self.assertRaises(cr.GeneratorError) as ctx:
            cr.build_list(root, guides={"AWS": "g/aws.md", "Google": "g/gcp.md"})
        self.assertIn("1.1.2", str(ctx.exception))

    def test_disagreement_id_in_two_guides(self):
        spec = SPEC.replace("| 1.1.1 | Azure | REMOVED — Not in CIS X |\n", "")
        extra = {"g/aws.md": AWS_GUIDE, "g/gcp.md": GCP_GUIDE + AWS_GUIDE}
        root = self.root(spec=spec, guide=None, extra=extra)
        with self.assertRaises(cr.GeneratorError) as ctx:
            cr.build_list(root, guides={"AWS": "g/aws.md", "Google": "g/gcp.md"})
        self.assertIn("1.1.2", str(ctx.exception))

    def test_disagreement_removed_in_one_document(self):
        msg = self.fails(guide=GUIDE.replace("### 1.1.1 REMOVED — Not in CIS X", "### 1.1.1 Ensure Z"))
        self.assertIn("1.1.1", msg)
        msg = self.fails(spec=SPEC.replace("REMOVED — Not in CIS X", "Ensure Z"))
        self.assertIn("1.1.1", msg)

    def test_title_difference_alone_passes(self):
        data = cr.build_list(self.root(guide=GUIDE.replace("### 1.1.2 Ensure A", "### 1.1.2 Ensure A, reworded")))
        reqs = {r["id"]: r for r in data["requirements"]}
        self.assertEqual(reqs["1.1.2"]["title"], "Ensure A")


class CliTests(Base):
    def test_check_stale_fails_with_write_command(self):
        root = self.root()
        code, out = self.run_main("--check", "--root", str(root))
        self.assertEqual(code, 1)
        self.assertIn("python3 scripts/cloud_requirements.py --write", out)

    def test_check_fresh_passes(self):
        root = self.root()
        self.assertEqual(self.run_main("--write", "--root", str(root))[0], 0)
        self.assertEqual(self.run_main("--check", "--root", str(root))[0], 0)

    def test_check_detects_changed_guide(self):
        root = self.root()
        self.run_main("--write", "--root", str(root))
        guide = root / cr.COMBINED_GUIDE_PATH
        guide.write_text(guide.read_text().replace("Body A.", "Body A2."))
        self.assertEqual(self.run_main("--check", "--root", str(root))[0], 1)

    def test_check_crlf_copy_passes(self):
        root = self.root()
        self.run_main("--write", "--root", str(root))
        p = root / cr.LIST_PATH
        p.write_bytes(p.read_text().replace("\n", "\r\n").encode("utf-8"))
        self.assertEqual(self.run_main("--check", "--root", str(root))[0], 0)

    def test_counts_prints_and_writes_nothing(self):
        root = self.root()
        code, out = self.run_main("--counts", "--root", str(root))
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines(), [
            "aws active=1 retired=0",
            "azure active=0 retired=1",
            "gcp active=1 retired=0",
        ])
        self.assertFalse((root / cr.LIST_PATH).exists())

    def test_generator_error_returns_nonzero(self):
        root = self.root(spec="Version 2.1.1 - x\n")
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            code, _ = self.run_main("--counts", "--root", str(root))
        self.assertEqual(code, 1)
        self.assertIn("no requirement rows", buf.getvalue().lower())


if __name__ == "__main__":
    unittest.main()
