#!/usr/bin/env python3
"""Generate the packaged Cloud requirement list from the Cloud profile documents.

Reads the Cloud Specification and Test Guide(s) and writes
cloud-assessment/ada_cloud_audit/data/cloud_requirements.json. When a
specification change adds, removes or retires a requirement, run
`python3 scripts/cloud_requirements.py --write` and commit the result in the
same pull request; CI runs `--check` to catch a stale list.

Standard library only.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

SCHEMA_VERSION = 1
PLATFORM_KEYS = {
    "AWS": "aws",
    "Azure": "azure",
    "Google": "gcp",
    "OCI": "oci",
    "IBM Cloud": "ibm_cloud",
    "Alibaba Cloud": "alibaba_cloud",
    "Tencent Cloud": "tencent_cloud",
    "Snowflake": "snowflake",
}
SPEC_PATH = "Cloud App and Config Profile/Cloud App and Config Specification.md"
COMBINED_GUIDE_PATH = "Cloud App and Config Profile/Cloud App and Config Test Guide.md"
LIST_PATH = "cloud-assessment/ada_cloud_audit/data/cloud_requirements.json"
STALE_MESSAGE = (
    "cloud_requirements.json is stale. Run: python3 scripts/cloud_requirements.py --write"
)

VERSION_RE = re.compile(r"^Version (\d+\.\d+\.\d+)\b", re.M)
SECTION_RE = re.compile(r"^## (\d+\.\d+) (.+?)\s*$", re.M)
ROW_RE = re.compile(r"^\|\s*(\d+\.\d+\.\d+)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*$", re.M)
GUIDE_HEADING_RE = re.compile(r"^### (\d+\.\d+\.\d+)\s+(.*?)\s*$")
ANY_HEADING_RE = re.compile(r"^#{1,6}\s")
PLATFORM_LINE_RE = re.compile(r"^\*\*Platform:\*\*\s*(.+?)\s*$")
REMOVED_PREFIX = "REMOVED — "


class GeneratorError(Exception):
    """The documents cannot be turned into a requirement list."""


def normalise(text):
    return text.replace("\r\n", "\n").replace("\r", "\n")


def read_text(root, rel):
    try:
        return normalise((Path(root) / rel).read_bytes().decode("utf-8"))
    except OSError as exc:
        raise GeneratorError(f"cannot read {rel}: {exc.strerror or exc}") from exc


def id_key(req_id):
    return tuple(int(p) for p in req_id.split("."))


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def retired_reason(title):
    if not title.startswith("REMOVED"):
        return None
    reason = title[len(REMOVED_PREFIX):] if title.startswith(REMOVED_PREFIX) else title[len("REMOVED"):]
    return reason.strip()


def guide_sources(root):
    """Return {platform: guide path}, or {None: combined guide path} if not split."""
    lint_path = Path(root) / "scripts" / "spec_guide_lint.py"
    if lint_path.is_file():
        name = "_spec_guide_lint_for_cloud"
        spec = importlib.util.spec_from_file_location(name, lint_path)
        module = importlib.util.module_from_spec(spec)
        # Register before executing (dataclasses and typing look the module up
        # by name), and never leave a half-initialised module behind.
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        finally:
            sys.modules.pop(name, None)
        guides = getattr(module, "PAIRS", {}).get("Cloud", {}).get("guides")
        if guides:
            return dict(guides)
    return {None: COMBINED_GUIDE_PATH}


def parse_spec(text):
    match = VERSION_RE.search(text)
    if not match:
        raise GeneratorError("Specification has no 'Version X.Y.Z' line")
    sections = {m.group(1): m.group(2) for m in SECTION_RE.finditer(text)}
    rows, seen, dups, unknown = [], set(), [], set()
    for m in ROW_RE.finditer(text):
        req_id, platform, title = m.groups()
        if req_id in seen:
            dups.append(req_id)
        seen.add(req_id)
        if platform not in PLATFORM_KEYS:
            unknown.add(platform)
        rows.append((req_id, platform, title))
    if not rows:
        raise GeneratorError("Specification has no requirement rows")
    problems = []
    if dups:
        problems.append("duplicate requirement IDs in Specification: " + ", ".join(sorted(set(dups), key=id_key)))
    if unknown:
        problems.append("unknown platform in Specification: " + ", ".join(sorted(unknown)))
    if problems:
        raise GeneratorError("; ".join(problems))
    return match.group(1), sections, rows


def parse_guide(text):
    """Return {id: {"title", "platform", "sha256"}} for each ### entry."""
    lines = text.split("\n")
    entries = {}
    i = 0
    while i < len(lines):
        m = GUIDE_HEADING_RE.match(lines[i])
        if not m:
            i += 1
            continue
        j = i + 1
        while j < len(lines) and not ANY_HEADING_RE.match(lines[j]):
            j += 1
        chunk = lines[i:j]
        platform = None
        for line in chunk[1:]:
            pm = PLATFORM_LINE_RE.match(line)
            if pm:
                platform = pm.group(1)
                break
        entries.setdefault(m.group(1), []).append(
            {"title": m.group(2), "platform": platform, "sha256": sha256("\n".join(chunk))}
        )
        i = j
    return entries


def build_list(root, guides=None):
    root = Path(root)
    if guides is None:
        guides = guide_sources(root)
    version, sections, rows = parse_spec(read_text(root, SPEC_PATH))
    spec_by_id = {r[0]: r for r in rows}

    guide_hashes = {}
    guide_entries = {}  # id -> (entry, per-provider platform or None, path)
    errors = []
    for platform, path in guides.items():
        text = read_text(root, path)
        guide_hashes[platform] = sha256(text)
        for req_id, found in parse_guide(text).items():
            if len(found) > 1 or req_id in guide_entries:
                errors.append(f"{req_id}: listed more than once in the guide(s)")
                continue
            guide_entries[req_id] = (found[0], platform, path)

    for req_id in sorted(set(spec_by_id) - set(guide_entries), key=id_key):
        errors.append(f"{req_id}: in the Specification but not in a guide")
    for req_id in sorted(set(guide_entries) - set(spec_by_id), key=id_key):
        errors.append(f"{req_id}: in a guide but not in the Specification")
    for req_id in sorted(set(spec_by_id) & set(guide_entries), key=id_key):
        _, spec_platform, spec_title = spec_by_id[req_id]
        entry, guide_platform, _path = guide_entries[req_id]
        if guide_platform is None:
            guide_platform = entry["platform"]  # combined mode: may be absent
        if guide_platform is not None and guide_platform != spec_platform:
            errors.append(
                f"{req_id}: platform is {spec_platform} in the Specification but {guide_platform} in the guide"
            )
        if spec_title.startswith("REMOVED") != entry["title"].startswith("REMOVED"):
            errors.append(f"{req_id}: REMOVED in only one of the Specification and the guide")
    if errors:
        raise GeneratorError("Specification and guides disagree:\n  " + "\n  ".join(errors))

    requirements = []
    used = set()
    for req_id in sorted(spec_by_id, key=id_key):
        _, platform, title = spec_by_id[req_id]
        entry = guide_entries[req_id][0]
        reason = retired_reason(title)
        used.add(platform)
        requirements.append({
            "id": req_id,
            "provider": PLATFORM_KEYS[platform],
            "section_id": ".".join(req_id.split(".")[:2]),
            "title": title,
            "status": "retired" if reason is not None else "active",
            "retired_reason": reason,
            "guide_sha256": entry["sha256"],
        })

    providers = {}
    for platform, key in PLATFORM_KEYS.items():
        if platform not in used:
            continue
        # Per-provider mode: the guide listed under the platform. Combined: the single guide.
        gkey = platform if platform in guides else None
        path = guides[gkey]
        providers[key] = {
            "display_name": platform,
            "guide_path": path,
            "guide_sha256": guide_hashes[gkey],
        }
    return {
        "schema_version": SCHEMA_VERSION,
        "profile_version": version,
        "providers": providers,
        "sections": sections,
        "requirements": requirements,
    }


def render(data):
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def counts(data):
    out = []
    for key in data["providers"]:
        reqs = [r for r in data["requirements"] if r["provider"] == key]
        retired = sum(1 for r in reqs if r["status"] == "retired")
        out.append(f"{key} active={len(reqs) - retired} retired={retired}")
    return out


def main(argv=None):
    default_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description=(
            "Generate the Cloud requirement list from the Specification and Test Guide(s). "
            "In a spec pull request, run --write and commit the regenerated file."
        )
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="write the list file")
    mode.add_argument("--check", action="store_true", help="fail if the committed list is stale")
    mode.add_argument("--counts", action="store_true", help="print active/retired counts per provider")
    parser.add_argument("--root", type=Path, default=default_root, help="repository root (default: this script's repo)")
    args = parser.parse_args(argv)
    root = args.root

    try:
        data = build_list(root)
    except GeneratorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.counts:
        print("\n".join(counts(data)))
        return 0
    text = render(data)
    target = Path(root) / LIST_PATH
    if args.write:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
        return 0
    try:
        committed = normalise(target.read_bytes().decode("utf-8"))
    except OSError:
        committed = None
    if committed != text:
        print(STALE_MESSAGE)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
