#!/usr/bin/env python3
"""Report the code a seed corpus does NOT reach, from a gcov file.

The lab website's coverage map shows the same thing, but locally and without
waiting for a submission. Use it to aim at the gaps that everybody else has
also not reached: those branches are worth uniqueness points.

    # 1. produce a .gcov (tools/seed_coverage.sh already builds the binary)
    gcov -b -c -o build/cjson/bin-gcov build/cjson/bin-gcov/target-cJSON.gcno

    # 2. read it
    python3 tools/uncovered.py cJSON.c.gcov --top 20
    python3 tools/uncovered.py cJSON.c.gcov --function print_number --lines

The parser understands gcov's two interesting markers:
    `#####:`   the line was never executed
    `branch N never executed`   one arm of a conditional was never taken
"""

from __future__ import annotations

import argparse
import re
from collections import OrderedDict
from pathlib import Path

LINE_RE = re.compile(r"^\s*(?P<count>#####|-|\d+\*?):\s*(?P<line>\d+):\s?(?P<code>.*)$")
FUNC_RE = re.compile(r"^function\s+(?P<name>\S+)\s+called\s+(?P<called>\d+)")
BRANCH_RE = re.compile(r"^branch\s+(?P<idx>\d+)\s+(?P<taken>taken|never executed)")


def parse(gcov_path: Path):
    """Yield (function, line_no, code, count) for uncovered lines, plus stats."""
    functions: "OrderedDict[str, dict]" = OrderedDict()

    def new_entry() -> dict:
        return {"uncovered": [], "branches_never": 0, "branches": 0,
                "lines": 0, "covered": 0, "called": 0}

    current = "<file scope>"
    functions[current] = new_entry()

    for raw in gcov_path.read_text(errors="replace").splitlines():
        match = FUNC_RE.match(raw)
        if match:
            current = match.group("name")
            entry = functions.setdefault(current, new_entry())
            entry["called"] = int(match.group("called"))
            continue

        branch = BRANCH_RE.match(raw)
        if branch:
            entry = functions[current]
            entry["branches"] += 1
            if branch.group("taken") == "never executed":
                entry["branches_never"] += 1
            continue

        line = LINE_RE.match(raw)
        if not line:
            continue
        code = line.group("code").strip()
        if not code or code in ("{", "}", "};"):
            continue
        entry = functions[current]
        entry["lines"] += 1
        if line.group("count") == "#####":
            entry["uncovered"].append((int(line.group("line")), code))
        else:
            entry["covered"] += 1
    return functions


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("gcov_file", type=Path)
    parser.add_argument("--top", type=int, default=15,
                        help="show this many functions with the most uncovered lines")
    parser.add_argument("--function", help="show every uncovered line of this function")
    parser.add_argument("--lines", action="store_true", help="print the uncovered source lines")
    args = parser.parse_args(argv)

    if not args.gcov_file.exists():
        print(f"no such gcov file: {args.gcov_file}")
        return 1

    functions = parse(args.gcov_file)
    total_lines = sum(f["lines"] for f in functions.values())
    total_uncovered = sum(len(f["uncovered"]) for f in functions.values())
    total_branches = sum(f["branches"] for f in functions.values())
    total_branches_never = sum(f["branches_never"] for f in functions.values())

    # A function gcov reports as `called 0` is never entered by this harness at
    # all, so none of its branches can ever be covered by ANY seed. Excluding
    # them gives the ceiling an honest campaign is competing for.
    dead = {name: f for name, f in functions.items() if f["called"] == 0 and f["lines"]}
    dead_branches = sum(f["branches"] for f in dead.values())
    dead_lines = sum(f["lines"] for f in dead.values())
    live_branches = total_branches - dead_branches
    live_never = total_branches_never - sum(f["branches_never"] for f in dead.values())

    if args.function:
        wanted = [name for name in functions if args.function.lower() in name.lower()]
        if not wanted:
            print(f"no function matching {args.function!r}")
            return 1
        for name in wanted:
            entry = functions[name]
            mark = "  [unreachable: never called]" if entry["called"] == 0 else ""
            print(f"\n=== {name}: called {entry['called']}, "
                  f"{len(entry['uncovered'])}/{entry['lines']} lines uncovered, "
                  f"{entry['branches_never']}/{entry['branches']} branch arms never taken{mark}")
            for line_no, code in entry["uncovered"]:
                print(f"  {line_no:6d}  {code}")
        return 0

    print(f"{args.gcov_file}")
    print(f"  lines     : {total_uncovered}/{total_lines} uncovered")
    print(f"  branches  : {total_branches - total_branches_never}/{total_branches} taken "
          f"({100 * (total_branches - total_branches_never) / max(total_branches, 1):.2f}%)")
    print(f"  unreachable: {dead_lines} lines / {dead_branches} branch arms in "
          f"{len(dead)} never-called function(s)")
    print(f"  reachable ceiling: {100 * live_branches / max(total_branches, 1):.1f}% of all "
          f"{total_branches} branch arms; {live_never} reachable arms still untaken")
    print()
    print(f"{'uncovered':>10} {'branches':>9} {'lines':>7}  function")
    reachable = [(name, f) for name, f in functions.items() if f["called"] > 0]
    ranked = sorted(reachable, key=lambda kv: (-len(kv[1]["uncovered"]), -kv[1]["branches_never"]))
    for name, entry in ranked[: args.top]:
        if not entry["uncovered"] and not entry["branches_never"]:
            continue
        print(f"{len(entry['uncovered']):>10} "
              f"{entry['branches_never']:>4}/{entry['branches']:<4} "
              f"{entry['lines']:>7}  {name}")
        if args.lines:
            for line_no, code in entry["uncovered"][:12]:
                print(f"{'':>10} {'':>9} {line_no:>7}    {code}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
