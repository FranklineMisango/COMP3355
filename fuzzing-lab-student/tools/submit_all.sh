#!/usr/bin/env bash
# Submit one packed corpus per target, one target at a time.
#
#   FLAB_USER=<student id> FLAB_PASSWORD='<password>' \
#     ./tools/submit_all.sh cjson tinyxml2 pugixml
#
# Why a loop instead of three plain calls: docs/workflow.md says a student may
# only have one submission in flight. The server answers 409 ("still busy")
# until the previous batch is evaluated, so this waits and retries instead of
# failing. Everything else (login, CSRF, the 20 MiB rule) is handled by
# scripts/submit-seeds.sh, which this script calls for each target.
#
# Seeds come from work/<slug>/submission, which tools/pack_submission.sh writes.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"

if [[ -z "${FLAB_USER:-}" || -z "${FLAB_PASSWORD:-}" ]]; then
  echo "Set FLAB_USER and FLAB_PASSWORD first (see docs/lab/credentials.md)." >&2
  exit 2
fi

targets=("$@")
if [[ ${#targets[@]} -eq 0 ]]; then
  targets=(cjson)
fi

retries="${FLAB_SUBMIT_RETRIES:-40}"   # 40 x 15s = 10 min, the per-seed limit
delay="${FLAB_SUBMIT_DELAY:-15}"

for slug in "${targets[@]}"; do
  dir="work/$slug/submission"
  if [[ ! -d "$dir" ]] || [[ -z "$(ls -A "$dir" 2>/dev/null)" ]]; then
    echo "== $slug: packing work/$slug/final"
    ./tools/pack_submission.sh "$slug" "work/$slug/final" --dry-run >/dev/null
    # pack_submission.sh writes work/<slug>/submission as a side effect
  fi
  count=$(ls -1 "$dir" | wc -l)
  bytes=$(du -sb "$dir" | cut -f1)
  echo "== $slug: submitting $count seed(s), $bytes bytes"

  attempt=1
  while true; do
    rc=0
    ./scripts/submit-seeds.sh "$slug" "$dir"/* || rc=$?
    if (( rc == 0 )); then
      echo "== $slug: queued"
      break
    fi
    if (( rc == 3 )); then
      # Bad credentials or an account that still needs a password change:
      # retrying only hides the real error behind ten minutes of "still busy".
      echo "== $slug: login/config rejected (exit 3) — not retrying" >&2
      exit 3
    fi
    if (( attempt >= retries )); then
      echo "== $slug: giving up after $attempt attempt(s)" >&2
      exit 1
    fi
    echo "== $slug: still busy (attempt $attempt/$retries), retrying in ${delay}s"
    sleep "$delay"
    attempt=$((attempt + 1))
  done
done

echo
echo "All submissions queued. Watch them at ${FLAB_URL:-https://comp3355-fuzzing.lantern.cool}/"
echo "Each seed is evaluated once; the union over your history is what scores."
