#!/usr/bin/env python3
"""Specification <-> Test Guide consistency lint for ADA ASA-WG profiles.

Every ADA profile ships as a *Specification* (defines requirements) paired with a
*Test Guide* (defines how a lab tests them). The two must stay in lockstep. This
lint fails when they diverge, i.e. when:

  * a Specification requirement has **no** corresponding test in its Guide, or
  * a Guide test maps to **no** Specification requirement (an orphan/undocumented
    requirement).

MASA and CASA join on their stable numeric audit IDs. AI Tool and AI Agent
use explicit namespaced requirement/test tags, with multiple coverage targets
where necessary. AI assessment metadata is checked by ai_assessment_lint.py.
Empty parses, duplicate IDs, invalid variant gates, changed published CASA
criteria and missing evidence types fail independently of the drift baseline.

Known, already-accepted divergences are recorded in
`scripts/spec_guide_lint_baseline.json` so CI blocks *new* drift without being
held hostage by pre-existing debt (a ratchet). Burn the baseline down as the
reconciliation lands; regenerate it with `--update-baseline`.

Usage:
  python3 scripts/spec_guide_lint.py                 # lint every pair
  python3 scripts/spec_guide_lint.py --pair MASA     # one pair
  python3 scripts/spec_guide_lint.py --strict        # ignore the baseline (report all debt)
  python3 scripts/spec_guide_lint.py --update-baseline

Exit codes: 0 = clean (modulo baseline) · 1 = new divergence · 2 = usage/IO error.
No third-party dependencies (standard library only).
"""

from __future__ import annotations
import argparse
import json
import os
import re
import sys
import ai_assessment_lint

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "spec_guide_lint_baseline.json")

# --- Per-pair adapters -------------------------------------------------------
# spec_re / guide_re: the capture group (1) is the requirement ID for "id"
# strategy, or the requirement title for "title" strategy.
PAIRS = {
    "AI Tool": {
        "spec": "AI Profile/AI Tool Specification.md",
        "guide": "AI Profile/AI Tool Testing Guide.md",
        "strategy": "tags",
        "namespace": "Tool",
    },
    "AI Agent": {
        "spec": "AI Profile/AI Agent Specification.md",
        "guide": "AI Profile/AI Agent Test Guide.md",
        "strategy": "tags",
        "namespace": "Agent",
    },
    "MASA": {
        "spec": "MASA/MASA Specification.md",
        "guide": "MASA/MASA Test Guide.md",
        "strategy": "id",
        # Spec audit items are table rows `| X.Y.Z.W | ... |`
        "spec_re": r"^\|\s*(\d+\.\d+\.\d+\.\d+)\s*\|",
        # Guide tests are `#### X.Y.Z.W ...`
        "guide_re": r"^####\s+(\d+\.\d+\.\d+\.\d+)\b",
    },
    "CASA": {
        "spec": "CASA/CASA Specification.md",
        "guide": "CASA/CASA Test Guide.md",
        "strategy": "id",
        # Spec audit items are table rows `| [N.M.K](url) | ... |`
        "spec_re": r"^\|\s*\[(\d+\.\d+\.\d+)\]",
        # Guide tests are `### N.M.K ...`
        "guide_re": r"^###\s+(\d+\.\d+\.\d+)\b",
    },
    "Cloud": {
        "spec": "Cloud App and Config Profile/Cloud App and Config Specification.md",
        "guides": {
            "Alibaba Cloud": "Cloud App and Config Profile/Test Guides/Alibaba Cloud Test Guide.md",
            "AWS": "Cloud App and Config Profile/Test Guides/AWS Test Guide.md",
            "Azure": "Cloud App and Config Profile/Test Guides/Azure Test Guide.md",
            "Google": "Cloud App and Config Profile/Test Guides/Google Cloud Test Guide.md",
            "IBM Cloud": "Cloud App and Config Profile/Test Guides/IBM Cloud Test Guide.md",
            "OCI": "Cloud App and Config Profile/Test Guides/OCI Test Guide.md",
            "Snowflake": "Cloud App and Config Profile/Test Guides/Snowflake Test Guide.md",
            "Tencent Cloud": "Cloud App and Config Profile/Test Guides/Tencent Cloud Test Guide.md",
        },
        "strategy": "cloud_split",
        # Spec audit items are table rows `| D.S.N | Platform | Description |`
        "spec_re": r"^\|\s*(\d+\.\d+\.\d+)\s*\|\s*([^|]+?)\s*\|",
        # Per-provider guide tests are `### D.S.N ...`
        "guide_re": r"^###\s+(\d+\.\d+\.\d+)\b",
    },
}

_FILLER = re.compile(r"\b(mandatory|ensure|shall|the app)\b")


def norm_title(text: str) -> str:
    """Normalize a requirement title into a fuzzy join key."""
    t = text.lower()
    t = re.sub(r"\(duplicate\)", "", t)
    t = re.sub(r"[^a-z0-9 ]", " ", t)   # drop markdown/punctuation
    t = _FILLER.sub(" ", t)             # drop filler adjectives that drift
    return " ".join(t.split())


def _read(rel_path: str) -> str:
    path = os.path.join(ROOT, rel_path)
    if not os.path.exists(path):
        print(f"ERROR: file not found: {rel_path}", file=sys.stderr)
        raise SystemExit(2)
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def extract(rel_path: str, regex: str, strategy: str) -> dict:
    """Return {join_key: {"label": raw, "line": n}} for a document."""
    rx = re.compile(regex)
    out: dict = {}
    for lineno, line in enumerate(_read(rel_path).splitlines(), 1):
        m = rx.match(line)
        if not m:
            continue
        raw = m.group(1).strip()
        key = norm_title(raw) if strategy == "title" else raw
        if not key:
            continue
        if key in out:
            raise ValueError(f"{rel_path}:{lineno}: duplicate audit ID {key}")
        out[key] = {"label": raw, "line": lineno}
    if not out:
        raise ValueError(f"{rel_path}: parsed zero audit IDs")
    return out


def lint_cloud_split(cfg: dict) -> dict:
    """Validate one shared Cloud Specification against per-provider Test Guides."""
    spec_rx = re.compile(cfg["spec_re"])
    spec: dict = {}
    errors: list[str] = []
    for lineno, line in enumerate(_read(cfg["spec"]).splitlines(), 1):
        m = spec_rx.match(line)
        if not m:
            continue
        req_id = m.group(1).strip()
        platform = m.group(2).strip()
        if req_id in spec:
            raise ValueError(f"{cfg['spec']}:{lineno}: duplicate audit ID {req_id}")
        spec[req_id] = {"label": f"{req_id} ({platform})", "line": lineno, "platform": platform}
    if not spec:
        raise ValueError(f"{cfg['spec']}: parsed zero audit IDs")

    guide: dict = {}
    guides_cfg = cfg["guides"]
    for platform, rel_path in guides_cfg.items():
        per_guide = extract(rel_path, cfg["guide_re"], "id")
        for req_id, entry in per_guide.items():
            if req_id in guide:
                raise ValueError(
                    f"{rel_path}:{entry['line']}: duplicate audit ID {req_id} "
                    f"(already defined in {guide[req_id]['platform']} guide)"
                )
            guide[req_id] = {
                "label": f"{req_id} ({platform})",
                "line": entry["line"],
                "platform": platform,
                "file": rel_path,
            }

    spec_platforms = {v["platform"] for v in spec.values()}
    for plat in sorted(spec_platforms - set(guides_cfg)):
        errors.append(f"platform '{plat}' appears in Specification but has no registered Test Guide")

    for req_id in sorted(set(spec) & set(guide)):
        sp = spec[req_id]["platform"]
        gp = guide[req_id]["platform"]
        if sp != gp:
            errors.append(
                f"{req_id}: Specification assigns platform '{sp}' (spec:{spec[req_id]['line']}) "
                f"but test appears in '{gp}' guide ({guide[req_id]['file']}:{guide[req_id]['line']})"
            )

    untested = {k: spec[k] for k in (set(spec) - set(guide))}
    orphans = {k: guide[k] for k in (set(guide) - set(spec))}
    return {
        "spec_count": len(spec),
        "guide_count": len(guide),
        "untested": untested,
        "orphans": orphans,
        "errors": errors,
    }


def lint_pair(name: str, cfg: dict) -> dict:
    if cfg["strategy"] == "tags":
        return ai_assessment_lint.lint_pair(ROOT, name, cfg)
    if cfg["strategy"] == "cloud_split":
        return lint_cloud_split(cfg)
    spec = extract(cfg["spec"], cfg["spec_re"], cfg["strategy"])
    guide = extract(cfg["guide"], cfg["guide_re"], cfg["strategy"])
    untested = {k: spec[k] for k in (set(spec) - set(guide))}   # requirement w/ no test
    orphans = {k: guide[k] for k in (set(guide) - set(spec))}   # test w/ no requirement
    return {
        "spec_count": len(spec),
        "guide_count": len(guide),
        "untested": untested,
        "orphans": orphans,
    }


def load_baseline() -> dict:
    if not os.path.exists(BASELINE_PATH):
        return {}
    with open(BASELINE_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def _baseline_keys(entry: dict, kind: str) -> set:
    return {row["id"] for row in entry.get(kind, [])}


def render(name: str, result: dict, baseline: dict, strict: bool) -> bool:
    """Print a report for one pair. Return True if it has NEW divergence."""
    b = baseline.get(name, {})
    base_untested = set() if strict else _baseline_keys(b, "untested")
    base_orphans = set() if strict else _baseline_keys(b, "orphans")

    new_untested = {k: v for k, v in result["untested"].items() if k not in base_untested}
    new_orphans = {k: v for k, v in result["orphans"].items() if k not in base_orphans}
    n_base = len(result["untested"]) - len(new_untested) + len(result["orphans"]) - len(new_orphans)

    errors = result.get("errors", [])
    status = "FAIL" if (new_untested or new_orphans or errors) else "ok"
    print(f"\n[{status}] {name}: {result['spec_count']} requirements / "
          f"{result['guide_count']} tests"
          + (f"  ({n_base} known-debt suppressed)" if n_base and not strict else ""))

    for error in errors:
        print(f"  ERROR: {error}")
    if new_untested:
        print(f"  Requirements with NO test ({len(new_untested)}):")
        for k, v in sorted(new_untested.items(), key=lambda kv: kv[1]["line"]):
            print(f"    - {v['label']}   (spec:{v['line']})")
    if new_orphans:
        print(f"  Tests with NO matching requirement ({len(new_orphans)}):")
        for k, v in sorted(new_orphans.items(), key=lambda kv: kv[1]["line"]):
            print(f"    - {v['label']}   (guide:{v['line']})")

    return bool(new_untested or new_orphans or errors)


def build_baseline(names) -> dict:
    out = {}
    for name in names:
        r = lint_pair(name, PAIRS[name])
        if r.get("errors"):
            raise ValueError("Structural/assessment errors cannot be baselined: " + "; ".join(r["errors"]))
        out[name] = {
            "untested": [{"id": k, "label": v["label"], "spec_line": v["line"]}
                         for k, v in sorted(r["untested"].items(), key=lambda kv: kv[1]["line"])],
            "orphans": [{"id": k, "label": v["label"], "guide_line": v["line"]}
                        for k, v in sorted(r["orphans"].items(), key=lambda kv: kv[1]["line"])],
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pair", choices=list(PAIRS), help="lint only this pair")
    ap.add_argument("--strict", action="store_true",
                    help="ignore the baseline and report ALL divergence")
    ap.add_argument("--update-baseline", action="store_true",
                    help="regenerate the baseline from the current documents")
    args = ap.parse_args()

    names = [args.pair] if args.pair else list(PAIRS)

    if args.update_baseline:
        current = load_baseline()
        current.update(build_baseline(names))
        with open(BASELINE_PATH, "w", encoding="utf-8") as fh:
            json.dump(current, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        total = sum(len(v["untested"]) + len(v["orphans"]) for v in current.values())
        print(f"Wrote baseline for {', '.join(names)} -> {os.path.relpath(BASELINE_PATH, ROOT)} "
              f"({total} known-debt entries total).")
        return 0

    baseline = load_baseline()
    failed = False
    for name in names:
        result = lint_pair(name, PAIRS[name])
        if render(name, result, baseline, args.strict):
            failed = True

    print()
    if failed:
        print("RESULT: FAIL - Spec/Guide divergence introduced. Add the missing test, "
              "fix the requirement mapping, or (if intentional) update the baseline.")
        return 1
    print("RESULT: ok - no new Spec/Guide divergence.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
