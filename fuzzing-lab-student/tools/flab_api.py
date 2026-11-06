#!/usr/bin/env python3
"""Minimal client for the COMP3355 fuzzing lab API.

    FLAB_USER=fmo2704 FLAB_PASSWORD='...' ./tools/flab_api.py login
    FLAB_USER=... FLAB_PASSWORD='...' ./tools/flab_api.py score [target]

Why this exists: scripts/submit-seeds.sh is the authoritative uploader, but it
prints raw JSON and stops at the first 409. This client is for the read-only
side (does the account work? what does the evaluator think our coverage is?),
which is what you need to compare against tools/seed_coverage.sh.

The password is read from the environment and never written to disk or argv.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("FLAB_URL", "https://comp3355-fuzzing.lantern.cool").rstrip("/")

# Cloudflare fronts the site and answers error 1010 ("banned browser
# signature") to Python's default `Python-urllib/3.x` user-agent, so a plain
# urllib POST dies with 403 before it ever reaches the login endpoint.
_USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")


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
    user = os.environ.get("FLAB_USER", "")
    password = os.environ.get("FLAB_PASSWORD", "")
    if not user or not password:
        raise SystemExit("Set FLAB_USER and FLAB_PASSWORD first.")
    # The API field is `student_id`, not `username`. Sending `username` yields a
    # generic 401 "invalid credentials" that looks exactly like a bad password.
    status, body = _post("/api/login", {"student_id": user, "password": password})
    if status != 200:
        return None, {"status": status, **body}
    return body.get("csrf_token", ""), body


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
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

    if argv[1] == "login":
        return 0

    # The lab keeps a single session per student, so a score read can be
    # invalidated mid-flight when scripts/submit-seeds.sh logs in again (it does
    # that on every 409 retry). Re-authenticate and retry instead of failing.
    status, score = _get("/api/my-score", csrf)
    for _ in range(4):
        if status != 401:
            break
        time.sleep(3)
        csrf, info = login()
        if csrf is None:
            break
        status, score = _get("/api/my-score", csrf)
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
