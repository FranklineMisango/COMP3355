#!/usr/bin/env python3
"""Replay inputs through an ASan+UBSan build and group the sanitizer reports
into distinct, reportable findings (one per error type + source location).

Why this changed
----------------
The previous version classified every UndefinedBehaviorSanitizer report as
"noise". That was wrong for this lab: the evaluator runs an ASan **and** UBSan
build, docs/workflow.md lists "a signed integer overflow" as a real defect, and
the muparser bonuses the class leaders received come from UBSan integer
overflows in muParserInt.cpp. Both kinds are now treated as reportable:

  * memory  - AddressSanitizer reports (heap-buffer-overflow, SEGV, ...)
  * ub      - UndefinedBehaviorSanitizer reports (signed-integer-overflow,
              float-cast-overflow, negation overflow, invalid shift, ...)

Usage
-----
    # legacy form: one directory of crash artifacts
    python3 tools/triage_bugs.py muparser work/muparser/cloud/bugs \\
        --binary build/muparser/ubsan/c_api_fuzzer

    # many corpora, parallel replay, custom output dir
    python3 tools/triage_bugs.py libsndfile work/libsndfile/submission \\
        work/libsndfile/corpus-hunt --binary build/libsndfile/ubsan/sndfile_fuzzer \\
        --jobs 2 --out work/libsndfile/triage

Output (in --out, default work/<slug>/triage/):
    SUMMARY.md                  table of every distinct finding
    findings.json               machine-readable version
    <NN>-<kind>-<sig>/seed      smallest input reproducing the finding
    <NN>-<kind>-<sig>/log.txt   full sanitizer output for that input
    <NN>-<kind>-<sig>/report.md draft email following tools/bug_report_TEMPLATE.md
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent

ASAN_RE = re.compile(r"(?:ERROR:\s*)?AddressSanitizer:\s*([A-Za-z0-9_-]+)")
UBSAN_RE = re.compile(
    r"([A-Za-z0-9_./+-]+\.(?:c|cc|cpp|cxx|h|hpp)):(\d+)(?::(\d+))?: runtime error: ([^\n]+)")
LIBFUZZER_DEADLY_RE = re.compile(r"ERROR: libFuzzer: ([^\n]+)")
ASSERT_RE = re.compile(r"Assertion `([^']+)' failed")
FRAME_RE = re.compile(r"^\s*#(\d+) 0x[0-9a-f]+ in (\S+) (\S+?):(\d+)(?::(\d+))?", re.M)
IGNORED_FRAME = re.compile(
    r"(compiler-rt|sanitizer_common|asan_|ubsan_|libFuzzer|FuzzerLoop|"
    r"/usr/include|/usr/lib|libc\.so|libstdc\+\+|interceptors)")


def ub_type(msg: str) -> str:
    """Normalise a UBSan message to a short error type."""
    m = msg.lower()
    if "unsigned integer overflow" in m:
        return "unsigned-integer-overflow"
    if "signed integer overflow" in m:
        return "signed-integer-overflow"
    if "outside the range of representable values" in m:
        return "float-cast-overflow"
    if m.startswith("negation of"):
        return "unsigned-negation" if "unsigned" in m else "negation-overflow"
    if "shift exponent" in m or "left shift" in m:
        return "invalid-shift"
    if "division by zero" in m:
        return "division-by-zero"
    if "misaligned" in m:
        return "misaligned-access"
    if "null pointer" in m:
        return "null-pointer-use"
    if "index" in m and "out of bounds" in m:
        return "array-index-out-of-bounds"
    if "not a valid value for type" in m or "load of value" in m:
        return "invalid-enum-or-bool-load"
    return re.sub(r"[^a-z]+", "-", m.split(":")[0])[:40].strip("-") or "undefined-behaviour"


def short_path(p: str) -> str:
    """Strip machine-specific prefixes so signatures match across hosts."""
    for marker in ("source-repos/", "/src/", "targets/"):
        if marker in p:
            p = p.split(marker, 1)[1]
            break
    return p


def first_project_frame(text: str) -> tuple[str, str]:
    for m in FRAME_RE.finditer(text):
        func, path, line = m.group(2), m.group(3), m.group(4)
        if IGNORED_FRAME.search(path) or IGNORED_FRAME.search(func):
            continue
        return func, f"{short_path(path)}:{line}"
    return "?", "?"


def parse_findings(text: str, returncode: int = 0) -> list[dict]:
    """All distinct findings in one run's output (UBSan, ASan, signals, asserts)."""
    out = []
    for m in UBSAN_RE.finditer(text):
        path, line, _col, msg = m.groups()
        out.append({"kind": "ub", "type": ub_type(msg),
                    "location": f"{short_path(path)}:{line}",
                    "message": msg.strip()})

    asan_matches = list(ASAN_RE.finditer(text))
    if asan_matches:
        am = next((m for m in asan_matches if m.group(1) != "DEADLYSIGNAL"), asan_matches[0])
        func, loc = first_project_frame(text[am.start():])
        if loc == "?":
            func, loc = first_project_frame(text)
        out.append({"kind": "memory", "type": am.group(1), "location": loc,
                    "function": func,
                    "message": text[am.start():am.start() + 200].splitlines()[0]})
    else:
        asm = ASSERT_RE.search(text)
        lfm = LIBFUZZER_DEADLY_RE.search(text)
        if asm:
            func, loc = first_project_frame(text)
            out.append({"kind": "crash", "type": "assertion-failure", "location": loc,
                        "function": func, "message": asm.group(0)})
        elif lfm:
            func, loc = first_project_frame(text)
            ctype = re.sub(r"[^a-z0-9]+", "-", lfm.group(1).lower()).strip("-")[:40] or "libfuzzer-error"
            out.append({"kind": "crash", "type": ctype, "location": loc,
                        "function": func, "message": lfm.group(0)})
        elif returncode != 0 and returncode != -1 and not out and "[triage] timed out" not in text:
            func, loc = first_project_frame(text)
            out.append({"kind": "crash", "type": f"exit-{returncode}", "location": loc,
                        "function": func, "message": f"exited with code {returncode}"})
    return out


def signature(f: dict) -> str:
    return hashlib.sha1(f"{f['kind']}|{f['type']}|{f['location']}".encode()).hexdigest()[:10]


def run_one(binary: str, seed: str, timeout: int) -> tuple[str, str, int]:
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = ("detect_leaks=0:abort_on_error=0:symbolize=1:"
                           "allocator_may_return_null=1:handle_abort=1")
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=0:symbolize=1"
    sym = Path(binary).parent / "llvm-symbolizer"
    if sym.is_file():
        env.setdefault("ASAN_SYMBOLIZER_PATH", str(sym))
    try:
        r = subprocess.run([binary, seed], capture_output=True, text=True,
                           errors="replace", timeout=timeout, env=env)
        return seed, (r.stdout + "\n" + r.stderr), r.returncode
    except subprocess.TimeoutExpired as e:
        txt = (e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes)
               else (e.stderr or ""))
        return seed, txt + "\n[triage] timed out\n", -1


def collect_inputs(paths: list[str]) -> list[Path]:
    """Every regular file under the given paths, deduplicated by content."""
    seen, files = set(), []
    for p in map(Path, paths):
        cands = [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else []
        for f in cands:
            try:
                h = hashlib.sha1(f.read_bytes()).digest()
            except OSError:
                continue
            if h not in seen:
                seen.add(h)
                files.append(f)
    return files


def source_excerpt(slug: str, location: str, ctx: int = 4) -> str:
    path, _, line = location.rpartition(":")
    if not line.isdigit():
        return ""
    for root in (HERE / "source-repos" / slug, HERE / "source-repos", HERE / "targets" / slug):
        cand = list(root.rglob(Path(path).name)) if root.is_dir() else []
        cand = [c for c in cand if str(c).endswith(path)] or cand
        if cand:
            lines = cand[0].read_text(errors="replace").splitlines()
            n = int(line)
            lo, hi = max(1, n - ctx), min(len(lines), n + ctx)
            return "\n".join(f"{'>' if i == n else ' '}{i:5d}  {lines[i-1]}" for i in range(lo, hi + 1))
    return ""


def note_for(slug: str, location: str) -> dict:
    try:
        sys.path.insert(0, str(HERE / "tools"))
        import bug_notes  # type: ignore
        return bug_notes.lookup(slug, location)
    except Exception:
        return {}


def draft_report(slug: str, manifest: dict, f: dict, seed_rel: str, binary: str,
                 log: str) -> str:
    sanitizer = {
        "memory": "AddressSanitizer",
        "ub": "UndefinedBehaviorSanitizer",
        "crash": "Runtime crash / signal",
    }.get(f["kind"], f["kind"])
    note = note_for(slug, f["location"])
    root = note.get("root_cause") or (
        "TODO - explain the defect: which value is attacker-controlled, why it is "
        "not validated, and what the consequence is. Use the source excerpt below.")
    title = note.get("title") or f"{f['type']} at {f['location']}"
    stack = "\n".join(l for l in log.splitlines()
                      if "runtime error" in l or "AddressSanitizer:" in l
                      or "ERROR: libFuzzer:" in l or "Assertion `" in l
                      or re.match(r"\s*#\d+ ", l))[:4000]
    return f"""**Subject:** `[COMP3355 fuzzing] {slug} - {title}`

**1. Target and commit**

- Target: `{slug}`
- Pinned commit: `{manifest.get('source_commit') or manifest.get('snapshot_sha256', '?')}`
- Harness entry point: `{manifest.get('entry')}`

**2. Manifestation**

- Sanitizer: `{sanitizer}`
- Error type: `{f['type']}`
- Location: `{f['location']}`
- Message: `{f['message']}`
- Seen in {f['count']} distinct input(s) during triage.

**3. Root cause**

{root}

```text
{f.get('excerpt') or '(source excerpt unavailable)'}
```

**4. Reproducer**

- Seed file: `{seed_rel}` (attached, {f['seed_size']} bytes)
- Command:
  ```bash
  UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \\
    {binary} {seed_rel}
  ```

**5. Sanitizer output (first frames)**

```text
{stack}
```
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("slug")
    ap.add_argument("inputs", nargs="+", help="files or directories to replay")
    ap.add_argument("--binary", help="ASan+UBSan binary (default build/<slug>/ubsan/<entry>)")
    ap.add_argument("--out", help="output dir (default work/<slug>/triage)")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    ap.add_argument("--timeout", type=int, default=30, help="seconds per input")
    args = ap.parse_args()

    manifest = json.loads((HERE / "targets" / args.slug / "manifest.json").read_text())
    entry = manifest["entry"].split("@")[0]
    binary = Path(args.binary) if args.binary else HERE / "build" / args.slug / "ubsan" / entry
    if not binary.is_file():
        print(f"binary not found: {binary}", file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else HERE / "work" / args.slug / "triage"
    out.mkdir(parents=True, exist_ok=True)

    inputs = collect_inputs(args.inputs)
    print(f"=== {args.slug}: replaying {len(inputs)} unique input(s) with {args.jobs} job(s)")
    findings: dict[str, dict] = {}
    done = 0
    with cf.ThreadPoolExecutor(max_workers=args.jobs) as ex:
        futs = [ex.submit(run_one, str(binary), str(f), args.timeout) for f in inputs]
        for fut in cf.as_completed(futs):
            seed, text, returncode = fut.result()
            done += 1
            if done % 500 == 0:
                print(f"  ... {done}/{len(inputs)} replayed, {len(findings)} distinct so far",
                      flush=True)
            size = Path(seed).stat().st_size
            seen_in_seed: set[str] = set()
            for f in parse_findings(text, returncode):
                key = signature(f)
                if key in seen_in_seed:
                    continue
                seen_in_seed.add(key)
                cur = findings.get(key)
                if cur is None:
                    findings[key] = {**f, "sig": key, "count": 1, "seed": seed,
                                     "seed_size": size, "log": text}
                else:
                    cur["count"] += 1
                    if size < cur["seed_size"]:  # keep the smallest reproducer
                        cur.update(seed=seed, seed_size=size, log=text)

    ordered = sorted(
        findings.values(),
        key=lambda f: ({"memory": 0, "crash": 1, "ub": 2}.get(f["kind"], 3), f["location"]),
    )
    rows = []
    for i, f in enumerate(ordered):
        d = out / f"{i:02d}-{f['kind']}-{f['sig']}"
        d.mkdir(exist_ok=True)
        (d / "seed").write_bytes(Path(f["seed"]).read_bytes())
        (d / "log.txt").write_text(f["log"])
        f["excerpt"] = source_excerpt(args.slug, f["location"])
        seed_rel = os.path.relpath(d / "seed", HERE)
        bin_rel = os.path.relpath(binary, HERE)
        (d / "report.md").write_text(
            draft_report(args.slug, manifest, f, seed_rel, bin_rel, f["log"]))
        has_note = bool(note_for(args.slug, f["location"]))
        rows.append({k: f[k] for k in ("kind", "type", "location", "message", "count",
                                        "seed_size", "sig")} | {
            "dir": os.path.relpath(d, HERE), "original_seed": f["seed"],
            "root_cause_written": has_note})

    (out / "findings.json").write_text(json.dumps(rows, indent=2))
    md = [f"# {args.slug}: {len(rows)} distinct sanitizer finding(s)\n",
          f"Replayed {len(inputs)} unique inputs through `{os.path.relpath(binary, HERE)}`.\n",
          "| # | kind | type | location | inputs | seed bytes | root cause | dir |",
          "|---|---|---|---|---|---|---|---|"]
    for i, r in enumerate(rows):
        md.append(f"| {i} | {r['kind']} | {r['type']} | `{r['location']}` | {r['count']} | "
                  f"{r['seed_size']} | {'written' if r['root_cause_written'] else 'TODO'} | "
                  f"`{r['dir']}` |")
    (out / "SUMMARY.md").write_text("\n".join(md) + "\n")

    print(f"\n{len(rows)} distinct finding(s):")
    for i, r in enumerate(rows):
        print(f"  [{i:02d}] {r['kind']:6} {r['type']:28} {r['location']:40} x{r['count']}")
    print(f"\nDraft reports: {out}/*/report.md   summary: {out}/SUMMARY.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
