#!/usr/bin/env python3
"""Minimal client for the COMP3355 fuzzing lab API.

    ./tools/flab_api.py login
    ./tools/flab_api.py score [target]
    ./tools/flab_api.py bugs <target> [--limit N] [--max-seeds N]
    ./tools/flab_api.py coverage <target> [--file <path>] [--top N] [--scope SCOPE]
    ./tools/flab_api.py submit <target> <path...>

Credentials are read from FLAB_USER/FLAB_PASSWORD or auto-loaded from
<lab_root>/.flab-creds, and are never written to disk or argv.
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
BASE = os.environ.get("FLAB_URL", "https://comp3355-fuzzing.lantern.cool").rstrip("/")

# Cloudflare fronts the site and answers error 1010 ("banned browser
# signature") to Python's default `Python-urllib/3.x` user-agent, so a plain
# urllib POST dies with 403 before it ever reaches the login endpoint.
_USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")


def _load_creds() -> None:
    if os.environ.get("FLAB_USER") and os.environ.get("FLAB_PASSWORD"):
        return
    creds = HERE / ".flab-creds"
    if not creds.is_file():
        return
    for raw in creds.read_text(errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key in ("FLAB_USER", "FLAB_PASSWORD") and not os.environ.get(key):
            os.environ[key] = val


def _headers() -> dict[str, str]:
    return {"User-Agent": _USER_AGENT, "Accept": "application/json"}


# The session lives in `__Host-session` / `__Host-csrf` cookies, which are
# Secure + host-only. `http.cookiejar` silently drops them for this host, and
# replaying only the CSRF token as a cookie gets "login required". So capture
# the Set-Cookie headers by hand and echo them on every later request.
_cookies: dict[str, str] = {}


def _absorb_cookies(headers) -> None:
    for raw in headers.get_all("Set-Cookie") or []:
        pair = raw.split(";", 1)[0]
        if "=" in pair:
            name, _, value = pair.partition("=")
            _cookies[name.strip()] = value.strip()


def _cookie_header() -> str:
    return "; ".join(f"{name}={value}" for name, value in _cookies.items())


def _send(request) -> tuple[int, dict]:
    if _cookies:
        request.add_header("Cookie", _cookie_header())
    try:
        with urllib.request.urlopen(request, timeout=240) as response:
            _absorb_cookies(response.headers)
            return response.status, _as_json(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, _as_json(exc.read())


def _post(path: str, payload: dict, csrf: str | None = None) -> tuple[int, dict]:
    headers = _headers()
    headers["Content-Type"] = "application/json"
    if csrf:
        headers["X-CSRF-Token"] = csrf
    data = json.dumps(payload).encode()
    return _send(urllib.request.Request(BASE + path, data=data, headers=headers, method="POST"))


def _post_bytes(path: str, data: bytes, content_type: str, csrf: str | None = None) -> tuple[int, dict]:
    headers = _headers()
    headers["Content-Type"] = content_type
    if csrf:
        headers["X-CSRF-Token"] = csrf
    return _send(urllib.request.Request(BASE + path, data=data, headers=headers, method="POST"))


def _get(path: str, csrf: str | None = None) -> tuple[int, dict]:
    headers = _headers()
    if csrf:
        headers["X-CSRF-Token"] = csrf
    return _send(urllib.request.Request(BASE + path, headers=headers, method="GET"))


def _as_json(raw: bytes):
    try:
        return json.loads(raw.decode() or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"raw": raw[:400].decode("utf-8", "replace")}


def login() -> tuple[str | None, dict]:
    _load_creds()
    user = os.environ.get("FLAB_USER", "")
    password = os.environ.get("FLAB_PASSWORD", "")
    if not user or not password:
        raise SystemExit("Set FLAB_USER and FLAB_PASSWORD (or create .flab-creds) first.")
    # The API field is `student_id`, not `username`. Sending `username` yields a
    # generic 401 "invalid credentials" that looks exactly like a bad password.
    status, body = _post("/api/login", {"student_id": user, "password": password})
    if status != 200:
        return None, {"status": status, **body}
    return body.get("csrf_token", ""), body


def _get_authed(path: str, csrf: str) -> tuple[int, dict, str]:
    """GET with automatic re-login if a concurrent submission invalidates the session."""
    status, body = _get(path, csrf)
    for _ in range(4):
        if status != 401:
            break
        time.sleep(3)
        new_csrf, _ = login()
        if new_csrf is None:
            break
        csrf = new_csrf
        status, body = _get(path, csrf)
    return status, body, csrf


def _fetch_report_page(q_target: str, cursor: str, limit: int,
                       csrf: str) -> tuple[int, dict, int, str]:
    """Fetch one report page, shrinking limit on 502/503/504 processing-budget errors."""
    sizes = [limit]
    cur = limit
    while cur > 25:
        cur = max(25, cur // 2)
        if cur not in sizes:
            sizes.append(cur)
    for s in (25, 10, 5, 2, 1):
        if s <= limit and s not in sizes:
            sizes.append(s)

    status, body, used = 503, {}, limit
    for attempt in range(6):
        used = sizes[min(attempt, len(sizes) - 1)]
        path = f"/api/reports/{q_target}?limit={used}"
        if cursor:
            path += f"&cursor={urllib.parse.quote(cursor, safe='')}"
        status, body, csrf = _get_authed(path, csrf)
        if status not in (502, 503, 504):
            return status, body, used, csrf
        time.sleep(2)
    return status, body, used, csrf


def _fetch_seed_detail(q_target: str, fid: str, csrf: str) -> tuple[int, dict, str]:
    status, body = 503, {}
    for attempt in range(4):
        status, body, csrf = _get_authed(f"/api/reports/{q_target}/seeds/{fid}", csrf)
        if status not in (502, 503, 504) or attempt == 3:
            break
        time.sleep(2)
    return status, body, csrf


def cmd_bugs(target: str, csrf: str, limit: int = 25, max_seeds: int = 0) -> int:
    q_target = urllib.parse.quote(target, safe="")
    cursor = ""
    cur_limit = max(1, limit)
    flagged_seeds: list[dict] = []
    seen_ids: set[str] = set()
    scanned = 0
    last_milestone = 0
    total_reported = None
    partial_error = None

    print(f"=== Fetching evaluator report for {target} (page limit={cur_limit}) ===",
          flush=True)
    while True:
        status, report, used_limit, csrf = _fetch_report_page(
            q_target, cursor, cur_limit, csrf
        )
        if status != 200:
            partial_error = f"status={status}: {json.dumps(report)[:200]}"
            print(f"WARN: stopped at cursor {cursor!r} after partial scan ({partial_error}); "
                  f"saving findings collected so far", file=sys.stderr, flush=True)
            break
        if used_limit < cur_limit:
            cur_limit = min(used_limit, 10)
        if total_reported is None:
            total_reported = report.get("file_count")
        files = report.get("files") or []
        for f in files:
            fid = str(f.get("id", ""))
            if fid in seen_ids:
                continue
            seen_ids.add(fid)
            scanned += 1
            if (f.get("memory_error_count") or 0) > 0:
                flagged_seeds.append(f)
            if max_seeds > 0 and scanned >= max_seeds:
                break
        if scanned - last_milestone >= 500:
            last_milestone = (scanned // 500) * 500
            total_str = f"/{total_reported}" if total_reported is not None else ""
            print(f"  ... {scanned}{total_str} seeds scanned, {len(flagged_seeds)} flagged",
                  flush=True)
        if max_seeds > 0 and scanned >= max_seeds:
            break
        if not report.get("has_more") or not report.get("next_cursor"):
            break
        cursor = str(report["next_cursor"])

    if scanned == 0 and partial_error is not None:
        return 1

    print(f"Scanned {scanned} seed(s); {len(flagged_seeds)} have memory_errors.", flush=True)

    dedup: dict[tuple[str, str, str], dict] = {}
    for idx, f in enumerate(flagged_seeds, 1):
        fid = urllib.parse.quote(str(f["id"]), safe="")
        status, detail, csrf = _fetch_seed_detail(q_target, fid, csrf)
        if status != 200:
            print(f"  WARN: seed {f.get('id')} fetch failed ({status})", file=sys.stderr)
            continue
        for err in detail.get("memory_errors") or []:
            etype = str(err.get("type") or "")
            summary = str(err.get("summary") or "")
            frames = [str(x) for x in (err.get("frames") or [])]
            top_frame = frames[0] if frames else ""
            key = (etype, summary, top_frame)
            entry = dedup.get(key)
            seed_meta = {
                "id": f.get("id"),
                "filename": f.get("filename"),
                "kept": bool(f.get("kept")),
                "evaluated_at": f.get("evaluated_at"),
            }
            if entry is None:
                dedup[key] = {
                    "type": etype,
                    "summary": summary,
                    "top_frame": top_frame,
                    "frames": frames,
                    "count": 1,
                    "sample_seeds": [seed_meta],
                }
            else:
                entry["count"] += 1
                if len(entry["sample_seeds"]) < 5:
                    entry["sample_seeds"].append(seed_meta)
        if idx % 25 == 0:
            print(f"  ... fetched details for {idx}/{len(flagged_seeds)} flagged seed(s)",
                  flush=True)

    ordered = sorted(dedup.values(), key=lambda r: (-r["count"], r["type"], r["top_frame"]))
    out_dir = HERE / "work" / target
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "evaluator_bugs.json"
    md_path = out_dir / "evaluator_bugs.md"
    json_path.write_text(json.dumps({
        "target": target,
        "scanned_seeds": scanned,
        "flagged_seeds": len(flagged_seeds),
        "distinct_findings": len(ordered),
        "findings": ordered,
    }, indent=2))

    md = [
        f"# Evaluator sanitizer candidates: {target}\n",
        f"Scanned {scanned} evaluated seed(s); {len(flagged_seeds)} flagged; "
        f"{len(ordered)} distinct finding(s).\n",
        "| # | type | seeds | top frame | sample seed(s) |",
        "|---|---|---|---|---|",
    ]
    for i, r in enumerate(ordered):
        samples = ", ".join(
            f"`{s['filename']}`{' (kept)' if s['kept'] else ''}" for s in r["sample_seeds"]
        )
        top = r["top_frame"].replace("|", "\\|")
        md.append(f"| {i} | `{r['type']}` | {r['count']} | `{top}` | {samples} |")
    md.append("")
    for i, r in enumerate(ordered):
        md.append(f"## [{i:02d}] {r['type']} ({r['count']} seed(s))\n")
        if r["summary"]:
            md.append(f"Summary: `{r['summary']}`\n")
        md.append("Sample seeds: " + ", ".join(
            f"`{s['filename']}` (id={s['id']}, kept={s['kept']})" for s in r["sample_seeds"]
        ) + "\n")
        if r["frames"]:
            md.append("```text\n" + "\n".join(r["frames"]) + "\n```\n")
    md_path.write_text("\n".join(md))

    print(f"\n{len(ordered)} distinct evaluator finding(s) for {target}:")
    for i, r in enumerate(ordered):
        print(f"  [{i:02d}] {r['type']:28} x{r['count']:<4} {r['top_frame']}")
    print(f"\nWrote {md_path.relative_to(HERE)} and {json_path.relative_to(HERE)}")
    return 0


def _pick_personal_scope(scopes: list[dict], user: str) -> str | None:
    """Choose the student's own scope value from `/api/source` scope options."""
    candidates = [str(s.get("value") or "") for s in scopes if s.get("value") and s.get("value") != "class"]
    if not candidates:
        return None
    preferred = ("self", "mine", "me", "myself", f"student:{user}", user)
    for pref in preferred:
        if pref in candidates:
            return pref
    return candidates[0]


def _collapse_ranges(nums: list[int]) -> list[str]:
    """Format sorted line numbers into compact `a-b` / `a` range strings."""
    if not nums:
        return []
    ranges: list[str] = []
    start = prev = nums[0]
    for n in nums[1:]:
        if n == prev + 1:
            prev = n
        else:
            ranges.append(f"{start}-{prev}" if prev > start else str(start))
            start = prev = n
    ranges.append(f"{start}-{prev}" if prev > start else str(start))
    return ranges


def _cmd_coverage_file(target: str, file_path: str, csrf: str, scope: str = "class") -> int:
    q_target = urllib.parse.quote(target, safe="")
    q_file = urllib.parse.quote(file_path, safe="")
    user = os.environ.get("FLAB_USER", "")
    used_scope = scope
    status, data, csrf = _get_authed(
        f"/api/source/{q_target}?file={q_file}&scope={urllib.parse.quote(used_scope, safe='')}", csrf
    )
    if status in (502, 503, 504) and used_scope == "class" and user:
        print(f"WARN: scope=class timed out ({status}); falling back to scope={user}", file=sys.stderr)
        used_scope = user
        status, data, csrf = _get_authed(
            f"/api/source/{q_target}?file={q_file}&scope={urllib.parse.quote(used_scope, safe='')}", csrf
        )
    if status != 200:
        print(f"source file fetch failed ({status}): {json.dumps(data)[:300]}", file=sys.stderr)
        return 1

    lines = data.get("lines") or []
    uncovered = [int(ln["n"]) for ln in lines if ln.get("state") == "uncovered" and ln.get("n") is not None]
    exclusive = [int(ln["n"]) for ln in lines
                 if ln.get("state") == "covered" and ln.get("students") == 1 and ln.get("n") is not None]
    print(f"{target} :: {data.get('file', file_path)} (scope={used_scope}) "
          f"({data.get('covered_lines')}/{data.get('executable_lines')} lines = {data.get('coverage_percent')}%)")
    print(f"  Uncovered ({len(uncovered)} line(s)): " +
          (", ".join(_collapse_ranges(uncovered)[:40]) or "none"))
    if len(_collapse_ranges(uncovered)) > 40:
        print(f"    ... +{len(_collapse_ranges(uncovered)) - 40} more ranges")
    if used_scope == "class":
        print(f"  Exclusive students==1 ({len(exclusive)} line(s)): " +
              (", ".join(_collapse_ranges(exclusive)[:40]) or "none"))
    return 0


def cmd_coverage(target: str, csrf: str, file_path: str | None = None,
                 top: int = 20, scope: str = "class") -> int:
    """Fetch class vs personal source coverage map and rank catch-up/uniqueness files."""
    if file_path:
        return _cmd_coverage_file(target, file_path, csrf, scope=scope)

    q_target = urllib.parse.quote(target, safe="")
    user = os.environ.get("FLAB_USER", "")
    class_data: dict | None = None
    my_data: dict = {}
    personal_scope: str | None = None

    if scope == "class":
        status, body, csrf = _get_authed(f"/api/source/{q_target}?scope=class", csrf)
        if status == 200:
            class_data = body
            personal_scope = _pick_personal_scope(class_data.get("scopes") or [], user)
            if personal_scope:
                st, my_body, csrf = _get_authed(
                    f"/api/source/{q_target}?scope={urllib.parse.quote(personal_scope, safe='')}", csrf
                )
                if st == 200:
                    my_data = my_body
                else:
                    print(f"WARN: personal scope {personal_scope!r} returned {st}", file=sys.stderr)
        elif status in (502, 503, 504) and user:
            print(f"WARN: scope=class timed out ({status}); falling back to personal scope {user!r}",
                  file=sys.stderr)
            personal_scope = user
        else:
            print(f"coverage fetch failed ({status}): {json.dumps(body)[:300]}", file=sys.stderr)
            return 1
    else:
        personal_scope = scope

    if class_data is None:
        assert personal_scope is not None
        st, my_body, csrf = _get_authed(
            f"/api/source/{q_target}?scope={urllib.parse.quote(personal_scope, safe='')}", csrf
        )
        if st != 200:
            print(f"coverage fetch failed ({st}): {json.dumps(my_body)[:300]}", file=sys.stderr)
            return 1
        my_data = my_body

    base_files = (class_data.get("files") if class_data is not None else my_data.get("files")) or []
    my_by_file = {f.get("file"): f for f in (my_data.get("files") or []) if f.get("file")}
    rows = []
    for cf in base_files:
        fname = str(cf.get("file") or "")
        mf = my_by_file.get(fname, {})
        c_exec = int(cf.get("executable_lines") or mf.get("executable_lines") or 0)
        m_cov = int(mf.get("covered_lines") or 0)
        m_pct = float(mf.get("coverage_percent") or 0.0)
        if class_data is not None:
            c_cov = int(cf.get("covered_lines") or 0)
            c_pct = float(cf.get("coverage_percent") or 0.0)
            gap = c_cov - m_cov
            uncov = max(0, c_exec - c_cov)
        else:
            c_cov = m_cov
            c_pct = m_pct
            gap = 0
            uncov = max(0, c_exec - m_cov)
        rows.append({
            "file": fname,
            "short_name": cf.get("short_name") or fname,
            "has_source": bool(cf.get("has_source", True)),
            "executable_lines": c_exec,
            "class_covered_lines": c_cov,
            "class_coverage_percent": c_pct,
            "my_covered_lines": m_cov,
            "my_coverage_percent": m_pct,
            "catchup_gap": gap,
            "class_uncovered": uncov,
        })

    if class_data is not None:
        catchup = sorted(rows, key=lambda r: (-r["catchup_gap"], -(r["class_coverage_percent"] - r["my_coverage_percent"]), r["file"]))
    else:
        catchup = sorted(rows, key=lambda r: (-r["class_uncovered"], r["my_coverage_percent"], r["file"]))
    uniqueness = sorted(rows, key=lambda r: (-r["class_uncovered"], r["class_coverage_percent"], r["file"]))

    src_summary = class_data if class_data is not None else my_data
    stats = src_summary.get("stats") or {}
    summary = stats.get("summary") or {}
    viewer = summary.get("viewer") or {}
    average = summary.get("average") or {}
    best = summary.get("best") or {}

    out_dir = HERE / "work" / "coverage-maps"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"{target}.json"
    md_path = out_dir / f"{target}.md"
    payload = {
        "target": target,
        "personal_scope": personal_scope,
        "has_class_scope": class_data is not None,
        "scopes": src_summary.get("scopes") or [],
        "class_total_covered_lines": class_data.get("total_covered_lines") if class_data else None,
        "class_total_executable_lines": src_summary.get("total_executable_lines"),
        "class_coverage_percent": class_data.get("coverage_percent") if class_data else None,
        "my_total_covered_lines": my_data.get("total_covered_lines"),
        "my_coverage_percent": my_data.get("coverage_percent"),
        "stats": stats,
        "catchup_top": catchup[:top],
        "uniqueness_top": uniqueness[:top],
        "all_files": rows,
    }
    json_path.write_text(json.dumps(payload, indent=2))

    md = [f"# Coverage Map: {target}\n"]
    if class_data is not None:
        md.append(
            f"- Class lines: **{class_data.get('total_covered_lines')}/{class_data.get('total_executable_lines')}** "
            f"(**{stats.get('class_coverage_percent', class_data.get('coverage_percent'))}%**), "
            f"class branches: **{stats.get('class_branch_percent', '?')}%** "
            f"({stats.get('students', '?')} students, {stats.get('seeds_evaluated', '?')} seeds)"
        )
    else:
        md.append(
            f"- Personal fallback mode (`scope=class` timed out; showing personal scope `{personal_scope}`)"
        )
    md.extend([
        f"- Personal scope (`{personal_scope}`): "
        f"**{my_data.get('total_covered_lines', '?')}/{my_data.get('total_executable_lines', '?')}** lines "
        f"(**{my_data.get('coverage_percent', '?')}%**)",
        f"- Branch summary — you: `{viewer.get('coverage', '?')}%` cov / `{viewer.get('uniqueness', '?')}%` uniq; "
        f"avg: `{average.get('coverage', '?')}%`; best: `{best.get('coverage', '?')}%` cov / `{best.get('uniqueness', '?')}%` uniq\n",
    ])
    if class_data is not None:
        md.extend([
            f"## Catch-up Gaps (top {top} by class_covered - my_covered)\n",
            "| file | exec | mine | class | gap (lines) | mine % | class % |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ])
        for r in catchup[:top]:
            md.append(
                f"| `{r['short_name']}` (`{r['file']}`) | {r['executable_lines']} | "
                f"{r['my_covered_lines']} | {r['class_covered_lines']} | {r['catchup_gap']} | "
                f"{r['my_coverage_percent']:.2f}% | {r['class_coverage_percent']:.2f}% |"
            )
        md.extend([
            f"\n## Uniqueness Targets (top {top} by executable - class_covered)\n",
            "| file | exec | class | uncovered by class | class % | mine % |",
            "|---|---:|---:|---:|---:|---:|",
        ])
        for r in uniqueness[:top]:
            md.append(
                f"| `{r['short_name']}` (`{r['file']}`) | {r['executable_lines']} | "
                f"{r['class_covered_lines']} | {r['class_uncovered']} | "
                f"{r['class_coverage_percent']:.2f}% | {r['my_coverage_percent']:.2f}% |"
            )
    else:
        md.extend([
            f"## Personal Uncovered Files (top {top} by executable - my_covered)\n",
            "| file | exec | mine | uncovered | mine % |",
            "|---|---:|---:|---:|---:|",
        ])
        for r in uniqueness[:top]:
            md.append(
                f"| `{r['short_name']}` (`{r['file']}`) | {r['executable_lines']} | "
                f"{r['my_covered_lines']} | {r['class_uncovered']} | "
                f"{r['my_coverage_percent']:.2f}% |"
            )
    md_path.write_text("\n".join(md) + "\n")

    print(f"\n=== {target} coverage (scope={personal_scope}, class={class_data is not None}) ===")
    if class_data is not None:
        print(f"Class: {class_data.get('total_covered_lines')}/{class_data.get('total_executable_lines')} lines, "
              f"class_branch={stats.get('class_branch_percent', '?')}% | "
              f"You: cov={viewer.get('coverage', '?')}% uniq={viewer.get('uniqueness', '?')}% | "
              f"Best: cov={best.get('coverage', '?')}% uniq={best.get('uniqueness', '?')}%")
        print("Top catch-up files:")
        for r in catchup[:min(10, top)]:
            print(f"  gap={r['catchup_gap']:>4}  mine={r['my_covered_lines']:>4}/{r['executable_lines']:<4} "
                  f"class={r['class_covered_lines']:>4}  {r['file']}")
        print("Top uniqueness files (uncovered by whole class):")
        for r in uniqueness[:min(10, top)]:
            print(f"  uncov={r['class_uncovered']:>4}  class={r['class_covered_lines']:>4}/{r['executable_lines']:<4} "
                  f"({r['class_coverage_percent']:5.1f}%)  {r['file']}")
    else:
        print(f"Personal: {my_data.get('total_covered_lines')}/{my_data.get('total_executable_lines')} lines "
              f"({my_data.get('coverage_percent')}%), You: cov={viewer.get('coverage', '?')}% | "
              f"Best: cov={best.get('coverage', '?')}%")
        print("Top personal uncovered files:")
        for r in uniqueness[:min(15, top)]:
            print(f"  uncov={r['class_uncovered']:>4}  mine={r['my_covered_lines']:>4}/{r['executable_lines']:<4} "
                  f"({r['my_coverage_percent']:5.1f}%)  {r['file']}")
    print(f"Wrote {md_path.relative_to(HERE)} and {json_path.relative_to(HERE)}")
    return 0


def cmd_submit(target: str, paths: list[str], csrf: str) -> int:
    """Pack seed files into an uncompressed ZIP + gzip stream and POST to /api/submit-archive."""
    seen_names: set[str] = set()
    files: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            candidates = sorted(x for x in p.iterdir() if x.is_file())
        elif p.is_file():
            candidates = [p]
        else:
            print(f"No such seed path: {raw}", file=sys.stderr)
            return 2
        for c in candidates:
            if c.name in seen_names:
                continue
            seen_names.add(c.name)
            files.append(c)

    if not files:
        print("No seed files to submit.", file=sys.stderr)
        return 2

    limit = 20 * 1024 * 1024
    selected: list[tuple[str, bytes]] = []
    total_raw = 0
    for f in files:
        data = f.read_bytes()
        if not data:
            continue
        if total_raw + len(data) > limit:
            print(f"WARN: hit 20 MiB cap after {len(selected)}/{len(files)} file(s)", file=sys.stderr)
            break
        total_raw += len(data)
        selected.append((f.name, data))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in selected:
            zf.writestr(name, data)
    payload = gzip.compress(buf.getvalue())
    endpoint = f"/api/submit-archive?target={urllib.parse.quote(target, safe='')}"
    print(f"Uploading {len(selected)} seed(s) ({total_raw} raw B, {len(payload)} B gzipped) to {target}...",
          flush=True)

    for attempt in range(1, 11):
        status, body = _post_bytes(endpoint, payload, "application/octet-stream", csrf)
        if status == 401:
            time.sleep(3)
            new_csrf, _ = login()
            if new_csrf is not None:
                csrf = new_csrf
                status, body = _post_bytes(endpoint, payload, "application/octet-stream", csrf)
        if status == 202:
            print(f"Queued: {json.dumps(body)}")
            return 0
        if status == 409:
            print(f"Evaluator busy (409, attempt {attempt}/10), waiting 30s...", flush=True)
            time.sleep(30)
            continue
        print(f"Submission failed (HTTP {status}): {json.dumps(body)[:400]}", file=sys.stderr)
        return 1

    print("Gave up after 10 busy retries (409).", file=sys.stderr)
    return 1


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2

    cmd = argv[1]
    if cmd not in ("login", "score", "bugs", "coverage", "submit"):
        print(__doc__)
        return 2
    bugs_args = None
    cov_args = None
    sub_args = None
    if cmd == "bugs":
        ap = argparse.ArgumentParser(prog="flab_api.py bugs")
        ap.add_argument("target")
        ap.add_argument("--limit", type=int, default=25)
        ap.add_argument("--max-seeds", type=int, default=0)
        bugs_args = ap.parse_args(argv[2:])
    elif cmd == "coverage":
        ap = argparse.ArgumentParser(prog="flab_api.py coverage")
        ap.add_argument("target")
        ap.add_argument("--file", default=None)
        ap.add_argument("--top", type=int, default=20)
        ap.add_argument("--scope", default="class")
        cov_args = ap.parse_args(argv[2:])
    elif cmd == "submit":
        ap = argparse.ArgumentParser(prog="flab_api.py submit")
        ap.add_argument("target")
        ap.add_argument("paths", nargs="+")
        sub_args = ap.parse_args(argv[2:])

    csrf, info = login()
    if csrf is None:
        print("login FAILED:", json.dumps(info)[:400])
        return 1

    must_change = bool(info.get("must_change_password"))
    print(f"login ok as {os.environ.get('FLAB_USER')} "
          f"must_change_password={must_change}")
    if must_change:
        print("!! the CLI cannot submit until you set a new password on the website")

    if cmd == "login":
        return 0
    if cmd == "bugs":
        assert bugs_args is not None
        return cmd_bugs(bugs_args.target, csrf,
                        limit=bugs_args.limit, max_seeds=bugs_args.max_seeds)
    if cmd == "coverage":
        assert cov_args is not None
        return cmd_coverage(cov_args.target, csrf,
                            file_path=cov_args.file, top=cov_args.top, scope=cov_args.scope)
    if cmd == "submit":
        assert sub_args is not None
        return cmd_submit(sub_args.target, sub_args.paths, csrf)

    status, score, csrf = _get_authed("/api/my-score", csrf)
    if status != 200:
        print("score fetch failed:", status, json.dumps(score)[:300])
        return 1

    wanted = argv[2] if len(argv) > 2 else None
    targets = score.get("targets") or score.get("by_target") or {}
    if isinstance(targets, dict):
        rows = [{"target": k, **v} if isinstance(v, dict) else {"target": k, "value": v}
                for k, v in targets.items()]
    else:
        rows = targets
    for row in rows:
        if wanted and row.get("target") != wanted:
            continue
        print(json.dumps(row, sort_keys=True))
    if not rows:
        print(json.dumps(score, indent=2, sort_keys=True)[:1500])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
