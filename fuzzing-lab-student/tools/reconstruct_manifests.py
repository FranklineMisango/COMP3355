#!/usr/bin/env python3
"""Recreate targets/<slug>/manifest.json from BUILD.md + oss-fuzz/project.yaml.

The handout's scripts (fetch-sources.sh, build-target.sh, fuzz-target.sh) read
targets/<slug>/manifest.json, but the file is missing from the shipped package.
Everything they need is still in each target's BUILD.md, so this tool rebuilds
the manifest exactly in the schema the scripts expect:

    slug, repository, source_commit, source_path,
    oss_fuzz_project, entry, input_type   (+ snapshot for mpg123)

Usage:
    python3 tools/reconstruct_manifests.py            # every target
    python3 tools/reconstruct_manifests.py cjson      # selected targets
    python3 tools/reconstruct_manifests.py --check    # report only, never write
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ROOT / "targets"


def bullet(text: str, label: str) -> str:
    """Return the value of the ``- <label>: <value>`` bullet in a BUILD.md."""
    match = re.search(rf"^-\s*{re.escape(label)}\s*:\s*(.+?)\s*$", text, re.MULTILINE)
    if not match:
        return ""
    value = match.group(1).strip()
    # "- Upstream project: <https://...>" wraps the URL in angle brackets,
    # "- Pinned commit: `deadbeef`" wraps the value in markdown backticks.
    value = value.strip("<>").strip().strip("`").strip()
    return "" if value.startswith("(") else value


def yaml_scalar(text: str, key: str) -> str:
    """Return a ``key: value`` scalar from project.yaml (single or double quoted)."""
    match = re.search(rf"^{key}\s*:\s*['\"]?([^'\"\n]+)['\"]?\s*$", text, re.MULTILINE)
    return match.group(1).strip() if match else ""


def build_manifest(slug: str) -> dict:
    target_dir = TARGETS / slug
    build_md = (target_dir / "BUILD.md").read_text(encoding="utf-8")
    project_yaml_path = target_dir / "oss-fuzz" / "project.yaml"
    project_yaml = (
        project_yaml_path.read_text(encoding="utf-8") if project_yaml_path.exists() else ""
    )

    repository = bullet(build_md, "Upstream project") or yaml_scalar(project_yaml, "main_repo")
    commit = bullet(build_md, "Pinned commit")
    source_path = bullet(build_md, "Source directory inside OSS-Fuzz")
    project = bullet(build_md, "OSS-Fuzz project") or slug
    entry = bullet(build_md, "Fuzz target (entry point)")
    input_type = bullet(build_md, "Input type")

    manifest: dict = {
        "slug": slug,
        "repository": repository,
        "source_commit": commit,
        "source_path": source_path,
        "oss_fuzz_project": project,
        "entry": entry,
        "input_type": input_type,
    }

    # libwebp's OSS-Fuzz entry point is a FuzzTest named test; the README and
    # docs/fuzzers.md spell it <binary>@<TestName>. Record it in that form: the
    # helper scripts split on "@" to get the binary name.
    if slug == "libwebp":
        manifest["entry"] = "enc_dec_fuzzer@EncArbitraryDec.EncDecTest"

    # mpg123 publishes snapshot tarballs, not git revisions.
    if slug == "mpg123":
        manifest["snapshot"] = {
            "url": "https://www.mpg123.de/download/mpg123-1.32.9.tar.bz2",
            "sha256": "",
            "note": "upstream snapshot; the container route needs no hash",
        }
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("slugs", nargs="*", help="target slugs (default: all)")
    parser.add_argument("--check", action="store_true", help="report, do not write")
    args = parser.parse_args(argv)

    slugs = args.slugs or sorted(p.name for p in TARGETS.iterdir() if p.is_dir())
    missing = [s for s in slugs if not (TARGETS / s / "BUILD.md").exists()]
    if missing:
        print(f"unknown target(s): {' '.join(missing)}", file=sys.stderr)
        return 2

    written = 0
    for slug in slugs:
        manifest = build_manifest(slug)
        path = TARGETS / slug / "manifest.json"
        payload = json.dumps(manifest, indent=2) + "\n"
        state = "ok" if path.exists() else "missing"
        if args.check:
            print(f"{slug:16s} {state:8s} entry={manifest['entry']} commit={manifest['source_commit'][:12]}")
            continue
        path.write_text(payload, encoding="utf-8")
        written += 1
        print(f"{slug:16s} wrote {path.relative_to(ROOT)}  entry={manifest['entry']}")

    if not args.check:
        print(f"\n{written} manifest(s) written")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
