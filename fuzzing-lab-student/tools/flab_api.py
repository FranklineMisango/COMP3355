#!/usr/bin/env python3
"""Minimal client for the COMP3355 fuzzing lab API.

    ./tools/flab_api.py login
    ./tools/flab_api.py score [target]
    ./tools/flab_api.py bugs <target>

Credentials are read from FLAB_USER/FLAB_PASSWORD or auto-loaded from
<lab_root>/.flab-creds, and are never written to disk or argv.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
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
        with urllib.request.urlopen(request, timeout=30) as response:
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


def cmd_bugs(target: str, csrf: str) -> int:
    q_target = urllib.parse.quote(target, safe="")
    cursor = ""
    flagged_seeds: list[dict] = []
    seen_ids: set[str] = set()
    scanned = 0
    last_milestone = 0
    total_reported = None

    print(f"=== Fetching evaluator report for {target} ===", flush=True)
    while True:
        path = f"/api/reports/{q_target}?limit=100"
        if cursor:
            path += f"&cursor={urllib.parse.quote(cursor, safe='')}"
        status, report, csrf = _get_authed(path, csrf)
        if status != 200:
            print(f"report fetch failed ({status}): {json.dumps(report)[:300]}", file=sys.stderr)
            return 1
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
        if scanned - last_milestone >= 500:
            last_milestone = (scanned // 500) * 500
            total_str = f"/{total_reported}" if total_reported is not None else ""
            print(f"  ... {scanned}{total_str} seeds scanned, {len(flagged_seeds)} flagged",
                  flush=True)
        if not report.get("has_more") or not report.get("next_cursor"):
            break
        cursor = str(report["next_cursor"])

    print(f"Scanned {scanned} seed(s); {len(flagged_seeds)} have memory_errors.", flush=True)

    dedup: dict[tuple[str, str, str], dict] = {}
    for idx, f in enumerate(flagged_seeds, 1):
        fid = urllib.parse.quote(str(f["id"]), safe="")
        status, detail, csrf = _get_authed(f"/api/reports/{q_target}/seeds/{fid}", csrf)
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


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2

    cmd = argv[1]
    if cmd not in ("login", "score", "bugs"):
        print(__doc__)
        return 2
    if cmd == "bugs" and len(argv) < 3:
        print("usage: flab_api.py bugs <target>", file=sys.stderr)
        return 2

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
        return cmd_bugs(argv[2], csrf)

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
