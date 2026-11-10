#!/usr/bin/env bash
# Submit one or more seed files to the central evaluator.
#
#   FLAB_USER=u1234 FLAB_PASSWORD='<your password from passwords.csv>' \
#     ./scripts/submit-seeds.sh cjson out/crash-* out/cov-*
#
# Environment:
#   FLAB_URL       base URL of the lab website
#                  (default https://comp3355-fuzzing.lantern.cool)
#   FLAB_USER      your student id
#   FLAB_PASSWORD  your password
#
# Limits enforced by the server:
#   * one submission may contain as many seed files as you like, but at most
#     20 MiB in total;
#   * you submit one batch at a time: wait for your previous submission to
#     finish evaluating before you can submit again (the server answers 409
#     "still busy" until then).
set -euo pipefail

base="${FLAB_URL:-https://comp3355-fuzzing.lantern.cool}"
user="${FLAB_USER:-}"
password="${FLAB_PASSWORD:-}"
slug="${1:-}"
shift || true

if [[ -z "$slug" || $# -eq 0 ]]; then
  echo "Usage: FLAB_USER=... FLAB_PASSWORD=... $0 <slug> <seed-file> [seed-file ...]" >&2
  exit 2
fi
if [[ -z "$user" || -z "$password" ]]; then
  echo "Set FLAB_USER and FLAB_PASSWORD first." >&2
  exit 2
fi

jar="$(mktemp)"
trap 'rm -f "$jar"' EXIT

login_body="$(printf '{"student_id":"%s","password":"%s"}' "$user" "$password")"
login_response="$(curl -sS -c "$jar" -H 'Content-Type: application/json' \
  -d "$login_body" -w '\n%{http_code}' "$base/api/login")" || true
login_status="${login_response##*$'\n'}"
login_data="${login_response%$'\n'*}"
if [[ "$login_status" != "200" ]]; then
  echo "Login failed for $user at $base (HTTP $login_status): $login_data" >&2
  if [[ "$login_status" == "429" ]]; then
    echo "Too many failed attempts: wait, or ask the tutor to unlock the account." >&2
  elif [[ "$login_status" == "401" ]]; then
    echo "The password never reaches the server intact: it contains '#' and '\$'." >&2
    echo "Pass it single-quoted — FLAB_PASSWORD='<your-password>' — and never via a" >&2
    echo "double-quoted line in .env (\$3 would expand to nothing)." >&2
  fi
  # Exit 3 = "credentials/config are wrong, retrying cannot help". Callers use
  # this to stop a busy-retry loop instead of hammering the login endpoint.
  exit 3
fi

# The API is CSRF-protected: every state-changing request has to carry the
# session's token. The website gets it from the "csrf" cookie; the CLI reads it
# from the login response.
csrf="$(printf '%s' "$login_data" | python3 -c \
  'import json,sys; print(json.load(sys.stdin).get("csrf_token",""))')"
if [[ -z "$csrf" ]]; then
  echo "The server did not return a CSRF token; is it up to date?" >&2
  exit 3
fi
if printf '%s' "$login_data" | grep -q '"must_change_password": true'; then
  echo "This account still uses the password from the course roster." >&2
  echo "Sign in at $base and choose a personal password first." >&2
  exit 3
fi

args=(-b "$jar" -H "X-CSRF-Token: $csrf" -F "target=$slug")
for file in "$@"; do
  if [[ ! -f "$file" ]]; then
    echo "No such seed file: $file" >&2
    exit 1
  fi
  args+=(-F "files=@$file;filename=$(basename "$file")")
done

response="$(curl -sS -w '\n%{http_code}' "${args[@]}" "$base/api/submit")"
status="${response##*$'\n'}"
body="${response%$'\n'*}"

case "$status" in
  202)
    echo "Queued: $body"
    echo "Watch the evaluation on $base/ (My recent submissions)."
    ;;
  409)
    echo "The evaluator is still busy with your previous submission:" >&2
    echo "$body" >&2
    exit 1
    ;;
  *)
    echo "Submission failed (HTTP $status): $body" >&2
    exit 1
    ;;
esac
