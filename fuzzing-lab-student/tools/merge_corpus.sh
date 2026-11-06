#!/usr/bin/env bash
# Union several seed directories into one, dropping byte-identical duplicates.
#
#   ./tools/merge_corpus.sh work/cjson/final work/cjson/min work/cjson/gen
#
# Why not `libFuzzer -merge=1`? Because libFuzzer minimises against **its own**
# edge counters, and that is not the same partition as the gcov branch arms the
# evaluator scores. It happily throws away a hand-written seed (say a UTF-16
# document) when its edges look already-covered, which measurably costs branch
# coverage. Sizes are irrelevant here (a submission may hold 20 MiB), so keep
# every distinct byte string and let the evaluator union them.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"

out="${1:-}"
shift || true
if [[ -z "$out" || $# -eq 0 ]]; then
  echo "Usage: $0 <output-dir> <seed-dir> [...]" >&2
  exit 2
fi

rm -rf "$out"
mkdir -p "$out"

python3 - "$out" "$@" <<'PY'
import hashlib
import shutil
import sys
from pathlib import Path

out = Path(sys.argv[1])
seen: dict[str, str] = {}
copied = 0
dupes = 0

for source in map(Path, sys.argv[2:]):
    if not source.is_dir():
        raise SystemExit(f"not a directory: {source}")
    for path in sorted(p for p in source.iterdir() if p.is_file()):
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen:
            dupes += 1
            continue
        seen[digest] = path.name
        shutil.copyfile(path, out / path.name)
        copied += 1

total = sum(p.stat().st_size for p in out.iterdir())
print(f"merged {copied} unique seed(s) into {out} "
      f"({total} bytes, {dupes} duplicate(s) dropped)")
PY
