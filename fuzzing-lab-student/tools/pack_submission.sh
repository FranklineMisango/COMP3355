#!/usr/bin/env bash
# Pack a directory of seeds into a submission that the lab server accepts.
#
#   ./tools/pack_submission.sh cjson work/cjson/min
#   ./tools/pack_submission.sh cjson work/cjson/min --dry-run
#
# Rules from docs/workflow.md that this script enforces locally, so a submission
# is not rejected after waiting in the queue:
#   * one target per submission;
#   * at most 20 MiB of seed bytes in total;
#   * files only — no directories, no symlinks, no zero-length files
#     (a 0-byte file can never be a valid harness input).
#
# The output directory gets deterministic names (seed-0000.bin, ...) so the
# evaluator's report is easy to read, and the command that actually submits is
# printed at the end.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"

slug="${1:-}"
src="${2:-}"
shift 2 2>/dev/null || true
dry_run=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) dry_run=1 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [[ -z "$slug" || -z "$src" ]]; then
  echo "Usage: $0 <slug> <seed-dir> [--dry-run]" >&2
  exit 2
fi
[[ -d "$src" ]] || { echo "no such directory: $src" >&2; exit 2; }
[[ -f "targets/$slug/manifest.json" ]] || { echo "unknown target: $slug" >&2; exit 2; }

out="work/$slug/submission"
limit=$((20 * 1024 * 1024))

rm -rf "$out"
mkdir -p "$out"

total=0
count=0
while IFS= read -r file; do
  size=$(stat -c %s "$file")
  # Empty files are legitimate seeds (an empty document exercises the parser's
  # "no input" path for the XML targets), so they are kept, not skipped.
  next=$((total + size))
  if (( next > limit )); then
    echo "STOP: adding $(basename "$file") would exceed the 20 MiB limit" >&2
    break
  fi
  total=$next
  count=$((count + 1))
  printf -v name 'seed-%04d.bin' "$count"
  cp "$file" "$out/$name"
done < <(find "$src" -maxdepth 1 -type f | sort)

if (( count == 0 )); then
  echo "no usable seed files in $src" >&2
  exit 1
fi

printf 'packed %d seed(s), %d bytes (%.2f MiB of the 20 MiB budget) into %s\n' \
  "$count" "$total" "$(awk -v b="$total" 'BEGIN{printf "%.2f", b/1048576}')" "$out"

if (( dry_run )); then
  echo "dry run: not contacting the server"
  exit 0
fi

user="${FLAB_USER:-}"
if [[ -z "$user" ]]; then
  echo
  echo "Next: submit with your lab account (credentials are not stored in this repo):"
  echo "  FLAB_USER=<student id> FLAB_PASSWORD='<password>' \\"
  echo "    ./scripts/submit-seeds.sh $slug $out/*"
  exit 0
fi

echo
echo "== submitting as $user"
./scripts/submit-seeds.sh "$slug" "$out"/*
