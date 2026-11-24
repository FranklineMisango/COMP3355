#!/usr/bin/env python3
"""Collapse a seed corpus to a near-minimal set by *gcov branch* coverage.

The central evaluator scores the union of your seeds' gcov **branch** coverage,
not libFuzzer's edge coverage. ``cloud_fuzz.sh merge`` runs ``-merge=1``, which
minimises by edges, so two seeds that are distinct edges can be the same gcov
branch — and the 20 MiB budget then spends bytes on seeds that add nothing to
your score. This tool does the selection the evaluator actually rewards.

How it works (the same greedy that afl-cmin uses, but on gcov counters):

  1. ensure the one-shot ``build/<slug>/bin-gcov/target`` binary exists
     (delegating to ``tools/seed_coverage.sh``, which builds and caches it);
  2. run every candidate seed once, alone, and record its standalone branch
     count (``Taken at least once``);
  3. sort seeds by that count, largest first, then replay them in that order
     with the gcov counters accumulating, keeping a seed iff it increases the
     union branch total.

The output is the selected seeds copied into <outdir> as ``seed-XXXX.bin``,
smallest-count-first is *not* applied here — callers that want the 20 MiB
budget spent well should chain this into ``tools/pack_submission.sh`` or
``tools/cloud_fuzz.sh pack`` afterwards.

    python3 tools/gcov_min.py cjson work/cjson/gcov-min corpora/cjson.zip work/cjson/cloud/libfuzzer
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
BRANCH_RE = re.compile(r"Taken at least once:\s*([0-9.]+)%\s*of\s*([0-9]+)")


def fail(msg: str) -> "None":
    print(f"gcov_min: {msg}", file=sys.stderr)
    raise SystemExit(1)


def collect_seeds(args: list[str]) -> list[Path]:
    seeds: list[Path] = []
    for a in args:
        p = Path(a)
        if p.is_dir():
            seeds.extend(sorted(f for f in p.iterdir() if f.is_file()))
        elif p.is_file():
            seeds.append(p)
        else:
            print(f"gcov_min: no such seed path: {a}", file=sys.stderr)
    if not seeds:
        fail("no seed files found")
    # De-duplicate by bytes: identical inputs can never add a distinct branch.
    seen: dict[bytes, Path] = {}
    for s in seeds:
        b = s.read_bytes()
        seen.setdefault(b, s)
    return list(seen.values())


def ensure_binary(slug: str, bin_dir: Path, first_seed: Path) -> Path:
    target = bin_dir / "target"
    gcno = list(bin_dir.glob("*.gcno"))
    if target.is_file() and gcno:
        return target
    print(f"gcov_min: building {slug} coverage binary via seed_coverage.sh ...",
          file=sys.stderr)
    subprocess.run(["./tools/seed_coverage.sh", slug, str(first_seed)],
                   cwd=HERE, check=False, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    if not target.is_file() or not list(bin_dir.glob("*.gcno")):
        fail(f"could not build gcov binary for {slug} (run "
             f"./tools/seed_coverage.sh {slug} <seed> once to see why)")
    return target


def branch_total(bin_dir: Path) -> tuple[int, int]:
    """Return (taken, total) summed over every .gcno via `gcov -b -c`."""
    gcno = list(bin_dir.glob("*.gcno"))
    if not gcno:
        fail(f"no .gcno files in {bin_dir}")
    out = subprocess.run(["gcov", "-b", "-c", "-o", str(bin_dir), *[str(g) for g in gcno]],
                         capture_output=True, text=True, cwd=bin_dir)
    taken = 0
    total = 0
    for line in out.stdout.splitlines():
        m = BRANCH_RE.search(line)
        if m:
            pct = float(m.group(1))
            n = int(m.group(2))
            taken += int(pct / 100.0 * n + 0.5)
            total += n
    return taken, total


def run_seed(target: Path, bin_dir: Path, seed: Path) -> None:
    # Run with cwd in bin_dir so gcov writes .gcda next to .gcno.
    subprocess.run([str(target), str(seed)], cwd=bin_dir,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=False)


def clear_counters(bin_dir: Path) -> None:
    for f in bin_dir.glob("*.gcda"):
        f.unlink()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("slug")
    ap.add_argument("outdir")
    ap.add_argument("seeds", nargs="+")
    args = ap.parse_args()

    bin_dir = HERE / "build" / args.slug / "bin-gcov"
    seeds = collect_seeds(args.seeds)
    target = ensure_binary(args.slug, bin_dir, seeds[0])

    # Pass 1: standalone branch count per seed (counter reset each time).
    # Snapshot the bytes up front: pass 2 wipes <outdir>, and outdir may also
    # be one of the seed sources (min corpus reused as input).
    standalone: list[tuple[int, int, Path, bytes]] = []  # (taken, size, path, bytes)
    for i, s in enumerate(seeds):
        clear_counters(bin_dir)
        run_seed(target, bin_dir, s)
        taken, _ = branch_total(bin_dir)
        standalone.append((taken, s.stat().st_size, s, s.read_bytes()))
        if (i + 1) % 500 == 0:
            print(f"gcov_min: measured {i + 1}/{len(seeds)} seeds", file=sys.stderr)

    # Pass 2: greedy keep, largest standalone coverage first.
    standalone.sort(key=lambda t: (-t[0], t[1]))
    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)
    for f in out.iterdir():
        if f.is_file():
            f.unlink()

    clear_counters(bin_dir)
    union_taken = 0
    kept = 0
    probe = bin_dir / ".gcov-min-probe"
    for taken, size, s, data in standalone:
        # <outdir> may overlap with the seed sources, so replay from the
        # snapshot bytes instead of the (possibly deleted) original path.
        probe.write_bytes(data)
        run_seed(target, bin_dir, probe)
        new_taken, _ = branch_total(bin_dir)
        if new_taken > union_taken:
            union_taken = new_taken
            dst = out / f"seed-{kept:04d}.bin"
            dst.write_bytes(data)
            kept += 1
    probe.unlink(missing_ok=True)

    print(f"gcov_min: kept {kept}/{len(seeds)} seeds -> {out} "
          f"(union branches {union_taken})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
