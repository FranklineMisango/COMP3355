#!/usr/bin/env python3
"""Triage fuzzing crash artifacts into *confirmable* vs *noise* findings.

The evaluator awards +10 per *distinct* confirmed memory-safety bug, and a
sanitizer report is only a candidate. This tool re-runs each crash artifact
through the instrumented binary, extracts the sanitizer verdict, and splits the
findings into the two buckets that actually matter:

  * confirmable  — AddressSanitizer / real memory errors (heap-buffer-overflow,
                   use-after-free, stack-buffer-overflow, global-buffer-overflow,
                   SEGV, double-free, allocation-size-too-big). These are what
                   you email the tutor about.
  * noise        — UndefinedBehaviorSanitizer findings (signed-integer-overflow,
                   shift-exponent-is-too-large, float-cast-overflow,
                   inf-is-outside-the-range, left-shift-of-negative, ...).
                   These are almost never confirmed; they are not bugs.

It also deduplicates by (error type, top stack frame) so you can see how many
*distinct* bugs a crash directory holds, which is what the bonus actually pays.

    python3 tools/triage_bugs.py libsndfile work/libsndfile/bugs \
        --binary build/libsndfile/libfuzzer/sndfile_fuzzer

For each distinct confirmable finding it writes
``<outdir>/../triaged/<signature>.txt`` containing the minimized reproducer and
the full report, ready to paste into your bug email.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from collections import OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent

# ASan / real memory errors -> confirmable.
ASAN_TYPES = re.compile(
    r"(?:ERROR: AddressSanitizer|AddressSanitizer:|"
    r"heap-buffer-overflow|stack-buffer-overflow|global-buffer-overflow|"
    r"heap-use-after-free|stack-use-after-scope|use-after-free|"
    r"double-free|SEGV|allocation-size-too-big|"
    r"attempting free on address|negative-size-param|"
    r"out of bounds|container-overflow|dynamic-stack-buffer-overflow|"
    r"memcpy-param-overlap|initialization-order-fiasco)",
    re.IGNORECASE,
)

# UBSan findings that are almost never real bugs -> noise.
UBSAN_TYPES = re.compile(
    r"(?:runtime error:|UndefinedBehaviorSanitizer:)"
    r"(?:signed integer overflow|shift exponent|left shift of negative|"
    r"left shift of [0-9]|float-cast-overflow|negation of|"
    r"division by zero|inf is outside|outside the range|"
    r"load of misaligned|null pointer|integer overflow)",
    re.IGNORECASE,
)


def error_verdict(text: str) -> tuple[str, str]:
    """Return (bucket, error_type) for one sanitizer run's output."""
    for pat in (
        r"ERROR: AddressSanitizer: ([A-Za-z0-9 _-]+)",
        r"AddressSanitizer: ([A-Za-z0-9 _-]+)",
        r"runtime error: ([^\n:]+)",
    ):
        m = re.search(pat, text)
        if m:
            etype = m.group(1).strip()
            if "outside the range of representable values" in etype:
                etype = "float-cast-overflow"
            elif ":" in etype:
                etype = etype.split(":", 1)[0].strip()
            if ASAN_TYPES.search(etype) or ASAN_TYPES.search(text[:2000]):
                return ("confirmable", etype)
            if UBSAN_TYPES.search(etype) or "runtime error:" in text:
                return ("noise", etype)
            return ("unknown", etype)
    if "AddressSanitizer" in text:
        return ("confirmable", "address-sanitizer")
    if "runtime error:" in text:
        return ("noise", "undefined-behaviour")
    return ("unknown", "unknown")


def top_frame(text: str) -> str:
    """First source frame of the stack, for dedup + the report."""
    m = re.search(r"#0 [^\n]*\n", text)
    if m:
        line = m.group(0).strip()
        # strip build paths that differ across machines
        return re.sub(r"\(/?(src|source-repos|/work|/src)/[^)]*", "(", line)
    return "?"


def sig(bucket: str, etype: str, frame: str) -> str:
    h = hashlib.sha1(f"{bucket}|{etype}|{frame}".encode()).hexdigest()[:16]
    return h


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("slug")
    ap.add_argument("crash_dir")
    ap.add_argument("--binary", default=None,
                    help="instrumented binary (default build/<slug>/libfuzzer/<entry>)")
    args = ap.parse_args()

    crash = Path(args.crash_dir)
    if not crash.is_dir():
        print(f"no such crash dir: {crash}", file=sys.stderr)
        return 2

    bin_path = Path(args.binary) if args.binary else None
    if bin_path is None:
        # default: the libFuzzer binary for the slug's manifest entry
        import json
        manifest = json.loads((HERE / "targets" / args.slug / "manifest.json").read_text())
        entry = manifest["entry"].split("@")[0]
        bin_path = HERE / "build" / args.slug / "libfuzzer" / entry
    if not bin_path.is_file():
        print(f"binary not found: {bin_path}", file=sys.stderr)
        return 2

    arts = sorted(f for f in crash.iterdir() if f.is_file())
    if not arts:
        print(f"no crash artifacts in {crash}")
        return 0

    env = {
        "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1:symbolize=1:print_summary=0",
        "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=0",
    }

    findings: "OrderedDict[str, dict]" = OrderedDict()
    for art in arts:
        r = subprocess.run([str(bin_path), str(art), "-runs=1"],
                           capture_output=True, text=True, timeout=120,
                           env={**__import__("os").environ, **env})
        text = r.stdout + "\n" + r.stderr
        bucket, etype = error_verdict(text)
        frame = top_frame(text)
        key = sig(bucket, etype, frame)
        findings.setdefault(key, {
            "bucket": bucket, "type": etype, "frame": frame,
            "seed": None, "count": 0, "report": "",
        })
        findings[key]["count"] += 1
        if findings[key]["seed"] is None:
            findings[key]["seed"] = art
            findings[key]["report"] = text

    conf = [f for f in findings.values() if f["bucket"] == "confirmable"]
    noise = [f for f in findings.values() if f["bucket"] == "noise"]
    unk = [f for f in findings.values() if f["bucket"] == "unknown"]

    print(f"=== {args.slug}: {len(arts)} artifact(s) -> "
          f"{len(findings)} distinct finding(s)")
    print(f"  confirmable (email these):  {len(conf)}")
    print(f"  noise (UBSan, ignore):      {len(noise)}")
    print(f"  unknown:                    {len(unk)}")
    print()
    for label, group in (("CONFIRMABLE", conf), ("NOISE", noise), ("UNKNOWN", unk)):
        if not group:
            continue
        print(f"--- {label} ---")
        for f in group:
            print(f"  [{f['type']}] x{f['count']}  {f['frame']}")

    # Write a triage report + one seed per confirmable finding.
    if conf:
        out = crash.parent / "triaged"
        out.mkdir(exist_ok=True)
        for i, f in enumerate(conf):
            name = f"{args.slug}-{i:02d}-{sig(f['bucket'], f['type'], f['frame'])}"
            (out / f"{name}.txt").write_text(
                f"# {args.slug}: {f['type']} (x{f['count']} artifacts)\n\n"
                f"top frame: {f['frame']}\n\n"
                f"reproducer: {f['seed'].name}\n\n"
                f"{f['report']}\n"
            )
            (out / f"{name}.seed").write_bytes(f["seed"].read_bytes())
        print(f"\nWrote {len(conf)} confirmable finding(s) + reproducers to {out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
